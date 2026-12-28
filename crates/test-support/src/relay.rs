//! A TCP relay in front of a test PostgreSQL, to break the connection between it and the proxy in ways the server itself
//! cannot be told to. TLS passes through it untouched.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::{TestPg, UpstreamTls, free_port};

/// How many of the first bytes of each connection are kept.
const START: usize = 16;

pub struct Relay {
    addr: SocketAddr,
    tls: UpstreamTls,
    shared: Arc<Shared>,
    /// `None` while connections are refused.
    listener: Option<JoinHandle<()>>,
}

struct Shared {
    target: (String, u16),
    /// The first bytes the proxy sent on each connection.
    starts: Mutex<Vec<Vec<u8>>>,
    /// Bytes from the server that are still passed on, on all connections together. At zero they are cut.
    left: AtomicUsize,
    /// Changed to cut every connection.
    cuts: watch::Sender<()>,
}

impl Relay {
    /// Starts one on a free port of 127.0.0.1.
    pub async fn start(pg: &TestPg) -> Self {
        Self::start_at(SocketAddr::from(([127, 0, 0, 1], free_port())), pg).await
    }

    pub async fn start_at(addr: SocketAddr, pg: &TestPg) -> Self {
        let mut relay = Self {
            addr,
            tls: pg.tls,
            shared: Arc::new(Shared {
                target: (pg.host.clone(), pg.port),
                starts: Mutex::default(),
                left: AtomicUsize::new(usize::MAX),
                cuts: watch::Sender::new(()),
            }),
            listener: None,
        };
        relay.accept().await;
        relay
    }

    /// The server as it is reached through the relay. Its certificate does not have this address, so TLS is `require`.
    pub fn pg(&self) -> TestPg {
        let tls = match self.tls {
            UpstreamTls::Disable => UpstreamTls::Disable,
            _ => UpstreamTls::Require,
        };
        TestPg::new(&self.addr.ip().to_string(), self.addr.port(), tls)
    }

    /// The first bytes, up to 16, that arrived on each connection so far.
    pub fn starts(&self) -> Vec<Vec<u8>> {
        self.shared.starts.lock().unwrap().clone()
    }

    /// Stops listening: whoever connects is refused. Open connections are not touched.
    pub async fn refuse(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.abort();
            // Until it has ended the socket is open.
            let _ = listener.await;
        }
    }

    /// Listens, again after [`Self::refuse`], on the same address.
    pub async fn accept(&mut self) {
        let listener = TcpListener::bind(self.addr).await.expect("listen");
        let shared = self.shared.clone();
        self.listener = Some(tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(pass(client, shared.clone()));
            }
        }));
    }

    /// Closes every open connection, on both sides: a plain end of the stream, without anything TLS would say.
    pub fn cut(&self) {
        self.shared.cuts.send_replace(());
    }

    /// Does so once the server has sent `bytes` more.
    pub fn cut_after(&self, bytes: usize) {
        self.shared.left.store(bytes, Ordering::SeqCst);
    }

    /// No longer cuts what comes.
    pub fn mend(&self) {
        self.shared.left.store(usize::MAX, Ordering::SeqCst);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            listener.abort();
        }
        self.cut();
    }
}

async fn pass(client: TcpStream, shared: Arc<Shared>) {
    let mut cut = shared.cuts.subscribe();
    let (host, port) = &shared.target;
    let server = TcpStream::connect((host.as_str(), *port)).await;
    let Ok(server) = server else { return };
    let _ = (client.set_nodelay(true), server.set_nodelay(true));
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    let index = {
        let mut starts = shared.starts.lock().unwrap();
        starts.push(Vec::new());
        starts.len() - 1
    };
    let up = async {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n) = from_client.read(&mut buf).await {
            if n == 0 {
                break;
            }
            {
                let start = &mut shared.starts.lock().unwrap()[index];
                let more = (START - start.len()).min(n);
                start.extend_from_slice(&buf[..more]);
            }
            if to_server.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    };
    let down = async {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n) = from_server.read(&mut buf).await {
            let take = |left: usize| (left != usize::MAX).then(|| left.saturating_sub(n));
            let left = shared
                .left
                .try_update(Ordering::SeqCst, Ordering::SeqCst, take);
            let pass = left.map_or(n, |left| left.min(n));
            if n == 0 || to_client.write_all(&buf[..pass]).await.is_err() || pass < n {
                break;
            }
        }
    };
    // Whichever ends first ends both; the sockets are closed as this returns.
    tokio::select! {
        () = up => {}
        () = down => {}
        _ = cut.changed() => {}
    }
    let _ = to_client.shutdown().await;
}
