//! arco-proxy binary: `arco-proxy --config <path>`.
#![forbid(unsafe_code)]

mod config_file;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arco_proxy_core::connector::UpstreamConnector;
use arco_proxy_core::session::{SessionError, Shared, serve_client};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

/// After SIGTERM/SIGINT, sessions get this long to finish their transaction before the process exits.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

fn config_path() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => Some(PathBuf::from(path)),
        _ => None,
    }
}

fn main() -> ExitCode {
    let Some(path) = config_path() else {
        eprintln!("usage: arco-proxy --config <path>");
        return ExitCode::from(2);
    };
    let config = match config_file::load(&path) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("arco-proxy: {e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("arco-proxy: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) => {
            eprintln!("arco-proxy: {m}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Arc<arco_proxy_core::config::Config>) -> Result<(), String> {
    let connector = UpstreamConnector::new(config.clone());
    let shared = Arc::new(
        Shared::new(config.clone(), connector)
            .await
            .map_err(|e| e.to_string())?,
    );
    let listen = config.node.listen;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let mut sigterm = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    eprintln!("arco-proxy: listening on {listen}");

    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((socket, peer)) => {
                    // Over `max_unauthenticated`: closed here, before a byte is read or a task spawned.
                    let Some(admitted) = shared.admit() else { continue };
                    let _ = socket.set_nodelay(true);
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        if let Err(e @ SessionError::Server(_)) = serve_client(socket, peer, shared, admitted).await {
                            eprintln!("arco-proxy: client {peer}: {e}");
                        }
                    });
                }
                // Out of file descriptors and the like: back off instead of spinning.
                Err(e) => {
                    eprintln!("arco-proxy: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }

    drop(listener);
    shared.begin_shutdown();
    eprintln!(
        "arco-proxy: shutting down, {} client(s) and {} connection(s) not logged in",
        shared.clients(),
        shared.unauthenticated()
    );
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
    while shared.open_sockets() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}
