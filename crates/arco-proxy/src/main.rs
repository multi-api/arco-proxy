//! arco-proxy binary: `arco-proxy --config <path>`. `arco-proxy --version` prints the version and exits.
//!
//! Bad arguments, a configuration that cannot be loaded at the start and the place of a panic are text on stderr.
//! Otherwise stdout carries the log, one JSON object per line ([`arco_proxy_core::log`]), and nothing else is written.
//! `ARCO_LOG` sets its level.
//!
//! SIGHUP reads the file again, once the proxy listens, and so does `RELOAD` in the admin console. SIGTERM or SIGINT drains and exits; a second one does not wait.
#![forbid(unsafe_code)]

mod config_file;
mod http;

use std::backtrace::{Backtrace, BacktraceStatus};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arco_proxy_core::admin;
use arco_proxy_core::config::{AdminListen, Config, ConfigDiff, ConfigError};
use arco_proxy_core::connector::UpstreamConnector;
use arco_proxy_core::log::{self, Level, Value};
use arco_proxy_core::session::{Shared, log_config_rejected, serve_client};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

/// Longest wait for the clients cut at the end of the grace time to be gone.
const CUT_LIMIT: Duration = Duration::from_secs(1);
/// Longest wait for the runtime's threads at exit.
const RUNTIME_END: Duration = Duration::from_millis(200);
/// Longest wait at exit for the log to be written out.
const LOG_FLUSH: Duration = Duration::from_secs(1);

enum Arguments {
    Config(PathBuf),
    Version,
}

fn arguments() -> Option<Arguments> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => {
            Some(Arguments::Config(PathBuf::from(path)))
        }
        (Some(flag), None, None) if flag == "--version" => Some(Arguments::Version),
        _ => None,
    }
}

/// `ARCO_LOG`, `info` when unset.
fn log_level() -> Option<Level> {
    match std::env::var_os("ARCO_LOG") {
        None => Some(Level::Info),
        Some(name) => name.to_str().and_then(Level::parse),
    }
}

/// An error after which the process exits: `reason` is a fixed word, `kind` the kind of the I/O error behind it.
fn startup_failed(reason: &str, listen: Option<SocketAddr>, e: &std::io::Error) {
    let kind = format!("{:?}", e.kind());
    let mut fields = vec![("reason", Value::Str(reason)), ("kind", Value::Str(&kind))];
    fields.extend(e.raw_os_error().map(|n| ("errno", Value::I64(n.into()))));
    fields.extend(listen.map(|addr| ("listen", Value::Addr(addr))));
    log::event(Level::Error, "startup_failed", &fields);
}

fn main() -> ExitCode {
    let path = match arguments() {
        Some(Arguments::Config(path)) => path,
        Some(Arguments::Version) => {
            println!("arco-proxy {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        None => {
            eprintln!("usage: arco-proxy --config <path> | --version");
            return ExitCode::from(2);
        }
    };
    let Some(level) = log_level() else {
        eprintln!("arco-proxy: ARCO_LOG must be error, warn, info or debug");
        return ExitCode::from(2);
    };
    log::init(level, Box::new(std::io::stdout()));
    log_panics();
    let code = start(path);
    log::flush(LOG_FLUSH);
    code
}

fn start(path: PathBuf) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            startup_failed("runtime", None, &e);
            return ExitCode::FAILURE;
        }
    };
    let ended = runtime.block_on(run(path));
    // Not a plain drop, which would wait for a lookup or a file read that hangs.
    runtime.shutdown_timeout(RUNTIME_END);
    match ended {
        Ok(cut) => {
            // Nothing is left that could log after it.
            let fields = [("cut", Value::U64(cut as u64))];
            log::event(Level::Info, "shutdown", &fields);
            ExitCode::SUCCESS
        }
        Err(Failed) => ExitCode::FAILURE,
    }
}

/// From here on a panic leaves a line in the log and one on stderr, for when nobody reads the log: where, but not its
/// message, which can carry data of a client. With `RUST_BACKTRACE` set the calls that led to it follow on stderr.
fn log_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let mut fields = vec![("reason", Value::Str("panic"))];
        if let Some(at) = panic.location() {
            fields.push(("file", Value::Str(at.file())));
            fields.push(("line", Value::U64(at.line().into())));
        }
        log::event(Level::Error, "internal", &fields);
        // Not `eprintln!`, which panics itself if stderr is closed.
        let mut stderr = std::io::stderr();
        if let Some(at) = panic.location() {
            let _ = writeln!(stderr, "arco-proxy: panic at {}:{}", at.file(), at.line());
        }
        let calls = Backtrace::capture();
        if calls.status() == BacktraceStatus::Captured {
            let _ = writeln!(stderr, "{calls}");
        }
    }));
}

/// The process could not start; the log says why, or stderr.
struct Failed;

fn catch(kind: SignalKind) -> Result<Signal, Failed> {
    signal(kind).map_err(|e| {
        startup_failed("signal", None, &e);
        Failed
    })
}

/// Serves until SIGTERM or SIGINT, then drains. Returns how many clients were cut at the end of the grace time.
async fn run(path: PathBuf) -> Result<usize, Failed> {
    // First of all: until then each of them ends the process.
    let mut terminate = catch(SignalKind::terminate())?;
    let mut interrupt = catch(SignalKind::interrupt())?;
    let _ = catch(SignalKind::hangup())?;
    let Started {
        shared,
        listener,
        listen,
        console,
        http,
    } = tokio::select! {
        started = start_up(&path) => started?,
        _ = terminate.recv() => return Ok(0),
        _ = interrupt.recv() => return Ok(0),
    };
    // Sees only what comes from now on: a SIGHUP during the start was ignored.
    let hangup = catch(SignalKind::hangup())?;
    log::event(Level::Info, "listening", &[("listen", Value::Addr(listen))]);
    let (requests, requested) = mpsc::channel(1);
    let reloads = tokio::spawn(reload_on(hangup, requested, path, shared.clone()));
    let console = console.map(|listener| {
        let reload = move || request_reload(requests.clone());
        tokio::spawn(admin::run(listener, shared.clone(), reload))
    });
    let http = http.map(|listener| http::Endpoint::start(listener, shared.clone()));
    // For the counts that rate limits hold back.
    let mut tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((socket, peer)) => {
                    // Over `max_unauthenticated`: closed here, before a byte is read or a task spawned.
                    let Some(admitted) = shared.admit(peer) else { continue };
                    let _ = socket.set_nodelay(true);
                    let shared = shared.clone();
                    // The session logs its own end.
                    tokio::spawn(serve_client(socket, peer, shared, admitted));
                }
                // Out of file descriptors and the like: back off instead of spinning.
                Err(e) => {
                    shared.accept_failed(&e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = tick.tick() => {
                shared.report_held_events(false);
                if let Some(http) = &http {
                    http.report_held_events();
                }
            }
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }

    // SIGHUP stays caught, and does nothing from now on, nor does RELOAD. A reload at work changes nothing if it has not yet done so.
    reloads.abort();
    drop(listener);
    let grace = shared.config().node.shutdown_grace;
    let counts = [
        ("clients", Value::U64(shared.clients() as u64)),
        (
            "unauthenticated",
            Value::U64(shared.unauthenticated() as u64),
        ),
    ];
    log::event(Level::Info, "shutdown_started", &counts);
    shared.begin_shutdown();
    tokio::select! {
        _ = tokio::time::timeout(grace, all_gone(&shared)) => {}
        // The operator does not want to wait.
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    // Whoever is left is cut, which waits for nobody.
    shared.end_shutdown();
    // The console was closed when the shutdown began, and only had to tell its clients.
    let gone = async {
        all_gone(&shared).await;
        if let Some(console) = console {
            let _ = console.await;
        }
    };
    let _ = tokio::time::timeout(CUT_LIMIT, gone).await;
    // Until now its health check told that the proxy is going.
    if let Some(http) = http {
        http.stop().await;
    }
    shared.registry.close_idle();
    shared.report_held_events(true);
    Ok(shared.clients_cut())
}

struct Started {
    shared: Arc<Shared<UpstreamConnector>>,
    listener: TcpListener,
    listen: SocketAddr,
    /// The admin console's, if it is configured.
    console: Option<admin::Listener>,
    /// The HTTP endpoint's, if it is configured.
    http: Option<TcpListener>,
}

/// Loads the configuration, builds the pools and opens the listeners.
async fn start_up(path: &Path) -> Result<Started, Failed> {
    let config = load(path).await.map_err(|e| {
        eprintln!("arco-proxy: {e}");
        Failed
    })?;
    let listen = config.node.listen;
    // From here on what is in force is `shared.config()`: nothing else may keep it, or replaced passwords would stay in
    // memory.
    let shared = Shared::new(Arc::new(config), UpstreamConnector)
        .await
        .map_err(|e| {
            log_config_rejected(&e);
            Failed
        })?;
    let listener = TcpListener::bind(listen).await.map_err(|e| {
        startup_failed("listen", Some(listen), &e);
        Failed
    })?;
    let admin = shared.config().admin.as_ref().map(|a| a.listen.clone());
    let console = match admin {
        Some(at) => Some(admin::Listener::bind(&at).await.map_err(|e| {
            let addr = match at {
                AdminListen::Tcp(addr) => Some(addr),
                AdminListen::Unix(_) => None,
            };
            startup_failed("admin_listen", addr, &e);
            Failed
        })?),
        None => None,
    };
    let http = shared.config().http.as_ref().map(|h| h.listen);
    let http = match http {
        Some(at) => Some(TcpListener::bind(at).await.map_err(|e| {
            startup_failed("http_listen", Some(at), &e);
            Failed
        })?),
        None => None,
    };
    Ok(Started {
        shared: Arc::new(shared),
        listener,
        listen,
        console,
        http,
    })
}

/// Reads the configuration file. That can wait for a disk or a network.
async fn load(path: &Path) -> Result<Config, ConfigError> {
    let path = path.to_path_buf();
    let read = tokio::task::spawn_blocking(move || config_file::load(&path)).await;
    read.unwrap_or(Err(ConfigError::Internal("reading the file failed")))
}

/// What came of a reload, as [`Shared::reload`] has it.
type Reloaded = Result<ConfigDiff, ConfigError>;

/// Reads the configuration file again at each SIGHUP and for each of `requests`, which gets the outcome, and puts it in
/// force. One at a time, reading included: a signal that arrives meanwhile, or several, lead to one more reload after it,
/// so the last content of the file wins.
async fn reload_on(
    mut hangup: Signal,
    mut requests: mpsc::Receiver<oneshot::Sender<Reloaded>>,
    path: PathBuf,
    shared: Arc<Shared<UpstreamConnector>>,
) {
    loop {
        let request = tokio::select! {
            signal = hangup.recv() => match signal {
                Some(()) => None,
                None => return,
            },
            Some(request) = requests.recv() => Some(request),
        };
        let outcome = survives(reload(path.clone(), shared.clone())).await;
        let outcome = outcome.unwrap_or_else(|| {
            let e = ConfigError::Internal("the reload panicked");
            shared.reject_config(&e);
            Err(e)
        });
        if let Some(request) = request {
            // Whoever asked may have left.
            let _ = request.send(outcome);
        }
    }
}

/// Asks [`reload_on`] for a reload and waits for its outcome.
async fn request_reload(requests: mpsc::Sender<oneshot::Sender<Reloaded>>) -> Reloaded {
    let (request, outcome) = oneshot::channel();
    // Without anyone to do it, `request` is dropped, which ends the wait.
    let _ = requests.send(request).await;
    let stopped = ConfigError::Internal("the proxy is shutting down");
    outcome.await.unwrap_or(Err(stopped))
}

async fn reload(path: PathBuf, shared: Arc<Shared<UpstreamConnector>>) -> Reloaded {
    match load(&path).await {
        // It logs and records the outcome itself.
        Ok(config) => shared.reload(config).await,
        Err(e) => {
            shared.reject_config(&e);
            Err(e)
        }
    }
}

/// Runs `work`; `None` if it panicked, which ends nothing else. Dropping this stops the work.
async fn survives<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> Option<T> {
    let mut task = JoinSet::new();
    task.spawn(work);
    task.join_next().await?.ok()
}

/// Waits until no client is connected and the last line of each is in the log.
async fn all_gone(shared: &Shared<UpstreamConnector>) {
    // A socket is counted as open until its session serves it, and as served until its last line is logged.
    while shared.open_sockets() > 0 || shared.serving() > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        shared.report_held_events(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// What the process logs in these tests.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A panic is in the log with the place it comes from, and its message is not: it may show data of a client.
    #[test]
    fn a_panic_is_logged_without_its_message() {
        let lines = Lines::default();
        log::init(Level::Info, Box::new(lines.clone()));
        // The other tests of this process keep theirs, which prints why one failed.
        let usual = std::panic::take_hook();
        log_panics();
        let ended = std::thread::spawn(|| panic!("hunter2")).join();
        std::panic::set_hook(usual);
        assert!(ended.is_err());
        assert!(log::flush(Duration::from_secs(5)));
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let found = text.lines().any(|line| {
            line.contains("\"event\":\"internal\",\"reason\":\"panic\"") && line.contains("main.rs")
        });
        assert!(found, "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }

    /// What a panic prints to stderr has no message either. Seen from outside, by running the test above in a process
    /// of its own.
    #[test]
    fn a_panic_prints_no_message() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::a_panic_is_logged_without_its_message"])
            .arg("--nocapture")
            .env("RUST_BACKTRACE", "1")
            .output()
            .unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "{said}");
        assert!(said.contains("arco-proxy: panic at "), "{said}");
        assert!(said.contains("main.rs:"), "{said}");
        assert!(!said.contains("hunter2"), "{said}");
    }

    #[tokio::test]
    async fn a_panic_is_noticed_and_dropping_stops_the_work() {
        assert_eq!(survives(async { 7 }).await, Some(7));
        assert_eq!(survives(async { panic!("on purpose") }).await, None::<()>);

        let (held, mut released) = tokio::sync::oneshot::channel::<()>();
        let work = survives(async move {
            let _held = held;
            std::future::pending::<()>().await
        });
        let limit = Duration::from_millis(50);
        assert!(tokio::time::timeout(limit, work).await.is_err());
        let released = tokio::time::timeout(Duration::from_secs(5), &mut released);
        assert!(released.await.expect("dropped in time").is_err());
    }
}
