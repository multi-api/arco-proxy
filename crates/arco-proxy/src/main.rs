//! arco-proxy binary: `arco-proxy --config <path>`.
//!
//! Errors before the configuration is loaded are text on stderr. From then on stdout carries the log, one JSON object
//! per line ([`arco_proxy_core::log`]), and nothing else is written. `ARCO_LOG` sets its level.
//!
//! SIGHUP reads the file again. SIGTERM or SIGINT drains and exits; a second one does not wait.
#![forbid(unsafe_code)]

mod config_file;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arco_proxy_core::config::{Config, ConfigError};
use arco_proxy_core::connector::UpstreamConnector;
use arco_proxy_core::log::{self, Level, Value};
use arco_proxy_core::session::{Shared, log_config_rejected, serve_client};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};

/// Longest wait for the clients cut at the end of the grace time to be gone.
const CUT_LIMIT: Duration = Duration::from_secs(1);
/// Longest wait for the runtime's threads at exit.
const RUNTIME_END: Duration = Duration::from_millis(200);
/// Longest wait at exit for the log to be written out.
const LOG_FLUSH: Duration = Duration::from_secs(1);

fn config_path() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => Some(PathBuf::from(path)),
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
    let Some(path) = config_path() else {
        eprintln!("usage: arco-proxy --config <path>");
        return ExitCode::from(2);
    };
    let Some(level) = log_level() else {
        eprintln!("arco-proxy: ARCO_LOG must be error, warn, info or debug");
        return ExitCode::from(2);
    };
    let config = match config_file::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("arco-proxy: {e}");
            return ExitCode::FAILURE;
        }
    };
    log::init(level, Box::new(std::io::stdout()));
    let code = start(config, path);
    log::flush(LOG_FLUSH);
    code
}

fn start(config: Config, path: PathBuf) -> ExitCode {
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
    let ended = runtime.block_on(run(config, path));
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

/// The process could not start; the log says why.
struct Failed;

struct Signals {
    hangup: Signal,
    terminate: Signal,
    interrupt: Signal,
}

impl Signals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            hangup: signal(SignalKind::hangup())?,
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }
}

/// Serves until SIGTERM or SIGINT, then drains. Returns how many clients were cut at the end of the grace time.
async fn run(config: Config, path: PathBuf) -> Result<usize, Failed> {
    // First of all: until then a SIGHUP ends the process. One that arrives before the proxy listens reloads after that.
    let Signals {
        hangup,
        mut terminate,
        mut interrupt,
    } = Signals::new().map_err(|e| {
        startup_failed("signal", None, &e);
        Failed
    })?;
    let listen = config.node.listen;
    // From here on what is in force is `shared.config()`: nothing else may keep it, or replaced passwords would stay in
    // memory.
    let shared = match Shared::new(Arc::new(config), UpstreamConnector).await {
        Ok(shared) => Arc::new(shared),
        Err(e) => {
            log_config_rejected(&e);
            return Err(Failed);
        }
    };
    let listener = TcpListener::bind(listen).await.map_err(|e| {
        startup_failed("listen", Some(listen), &e);
        Failed
    })?;
    log::event(Level::Info, "listening", &[("listen", Value::Addr(listen))]);
    let reloads = tokio::spawn(reload_on(hangup, path, shared.clone()));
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
            _ = tick.tick() => shared.report_held_events(false),
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }

    // SIGHUP stays caught, and does nothing from now on. A reload at work changes nothing if it has not yet done so.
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
    let _ = tokio::time::timeout(CUT_LIMIT, all_gone(&shared)).await;
    shared.registry.close_idle();
    shared.report_held_events(true);
    Ok(shared.clients_cut())
}

/// Reads the configuration file again at each SIGHUP and puts it in force. One at a time: a signal that arrives
/// meanwhile, or several, lead to one more reload after it, so the last content of the file wins.
async fn reload_on(mut hangup: Signal, path: PathBuf, shared: Arc<Shared<UpstreamConnector>>) {
    while hangup.recv().await.is_some() {
        let path = path.clone();
        // Reading can wait for a disk or a network.
        let read = tokio::task::spawn_blocking(move || config_file::load(&path)).await;
        match read.unwrap_or(Err(ConfigError::Internal("reading the file failed"))) {
            // It logs and records the outcome itself.
            Ok(config) => drop(shared.reload(config).await),
            Err(e) => shared.reject_config(&e),
        }
    }
}

/// Waits until no client is connected and the last line of each is in the log.
async fn all_gone(shared: &Shared<UpstreamConnector>) {
    // A socket is counted as open until its session serves it, and as served until its last line is logged.
    while shared.open_sockets() > 0 || shared.serving() > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        shared.report_held_events(false);
    }
}
