//! arco-proxy binary: `arco-proxy --config <path>`.
//!
//! Errors before the configuration is loaded are text on stderr. From then on stdout carries the log, one JSON object
//! per line ([`arco_proxy_core::log`]), and nothing else is written. `ARCO_LOG` sets its level.
#![forbid(unsafe_code)]

mod config_file;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arco_proxy_core::connector::UpstreamConnector;
use arco_proxy_core::log::{self, Level, Value};
use arco_proxy_core::session::{Shared, serve_client};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

/// After SIGTERM/SIGINT, sessions get this long to finish their transaction before the process exits.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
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
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("arco-proxy: {e}");
            return ExitCode::FAILURE;
        }
    };
    log::init(level, Box::new(std::io::stdout()));
    let code = start(config);
    log::flush(LOG_FLUSH);
    code
}

fn start(config: Arc<arco_proxy_core::config::Config>) -> ExitCode {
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
    runtime.block_on(run(config))
}

async fn run(config: Arc<arco_proxy_core::config::Config>) -> ExitCode {
    let shared = match Shared::new(config.clone(), UpstreamConnector).await {
        Ok(shared) => Arc::new(shared),
        Err(e) => {
            // The loader's and the validator's messages name settings and pools, never a value.
            let message = e.to_string();
            let fields = [("message", Value::Str(&message))];
            log::event(Level::Error, "config_rejected", &fields);
            return ExitCode::FAILURE;
        }
    };
    let loaded = [
        ("pools", Value::U64(config.pools.len() as u64)),
        ("upstreams", Value::U64(config.upstreams.len() as u64)),
    ];
    log::event(Level::Info, "config_loaded", &loaded);
    let listen = config.node.listen;
    // From here on what is in force is `shared.config()`: this one would keep replaced passwords in memory.
    drop(config);
    let listener = match TcpListener::bind(listen).await {
        Ok(listener) => listener,
        Err(e) => {
            startup_failed("listen", Some(listen), &e);
            return ExitCode::FAILURE;
        }
    };
    let signals = signal(SignalKind::terminate())
        .and_then(|term| Ok((term, signal(SignalKind::interrupt())?)));
    let (mut sigterm, mut sigint) = match signals {
        Ok(signals) => signals,
        Err(e) => {
            startup_failed("signal", None, &e);
            return ExitCode::FAILURE;
        }
    };
    log::event(Level::Info, "listening", &[("listen", Value::Addr(listen))]);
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
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }

    drop(listener);
    shared.begin_shutdown();
    let counts = [
        ("clients", Value::U64(shared.clients() as u64)),
        (
            "unauthenticated",
            Value::U64(shared.unauthenticated() as u64),
        ),
    ];
    log::event(Level::Info, "shutdown_started", &counts);
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
    // A socket is counted as open until its session serves it, and as served until its last line is logged.
    while (shared.open_sockets() > 0 || shared.serving() > 0)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
        shared.report_held_events(false);
    }
    shared.report_held_events(true);
    let left = [("open", Value::U64(shared.open_sockets() as u64))];
    log::event(Level::Info, "shutdown_done", &left);
    ExitCode::SUCCESS
}
