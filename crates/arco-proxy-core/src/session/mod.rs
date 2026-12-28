//! Client sessions: startup, TLS, SCRAM authentication and transaction pooling with the simple query protocol.
//!
//! A session holds a server connection (a [`Checkout`]) only while the server reports a transaction (`T` or `E`)
//! at ReadyForQuery; in `I` the connection goes straight back to its pool.
//!
//! # Reading both sides
//!
//! Neither the codec's `read_message` nor `ServerConn::recv` is cancel-safe, so the session never races them. It
//! relays in the direction the protocol dictates, one side at a time: after a `Query` it reads the server until
//! ReadyForQuery, except during COPY FROM STDIN (after CopyInResponse), when it reads the client until CopyDone or
//! CopyFail. During copy-out the client has nothing to send. The client side is read with [`FrontendReader`], whose
//! buffer survives a cancelled read, so the only race (an idle client's next message against the shutdown signal)
//! is cancel-safe by construction.

mod limiter;
mod startup;
mod stream;

pub use limiter::AuthLimiter;

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::auth::ScramVerifier;
use crate::cancel::{CancelKey, CancelRegistry};
use crate::config::{ClientTls, Config, ConfigError, PoolKey};
use crate::pool::{Checkout, CheckoutError, Connector, Pool, Registry};
use crate::protocol::{
    CodecError, MAX_MESSAGE_LEN, Message, backend_key_data, error_response, parameter_status,
    ready_for_query, write_message,
};
use crate::server::{ServerConn, ServerError};
use stream::{ClientStream, FrontendReader};

/// Startup, TLS and authentication must finish within this time, so a stalled client holds only a socket.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound on the ROLLBACK sent for a client that left inside a transaction; past it the connection is closed.
const ROLLBACK_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on writing a final error to a client that is going away.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(5);
/// Relay output is flushed to the client at this size (and at ReadyForQuery, COPY starts, notices).
const FLUSH_AT: usize = 64 * 1024;

const UPSTREAM_UNAVAILABLE: &str = "could not open a server connection";
const SERVER_LOST: &str = "the server connection was lost";
const NO_CONNECTION: &str = "no server connection available";
const SHUTTING_DOWN: &str = "terminating connection because the proxy is shutting down";
const EXTENDED_UNSUPPORTED: &str = "extended query protocol is not supported yet";
const COPY_BOTH_UNSUPPORTED: &str = "COPY BOTH mode (replication) is not supported";

/// Why a session ended abnormally. Messages are fixed text: never a password, query or server-provided string.
#[derive(Debug)]
pub enum SessionError {
    /// The client connection failed or closed in the middle of a message.
    Client(std::io::ErrorKind),
    /// The client broke the protocol.
    Protocol(&'static str),
    /// Startup and authentication took longer than 30 s.
    StartupTimeout,
    /// The TLS handshake with the client failed.
    Tls,
    /// The client failed SCRAM authentication (wrong password or unknown database/user).
    AuthFailed,
    /// Refused before authentication: too many clients, too many failures, TLS required.
    Refused(&'static str),
    /// A server connection could not be opened, or was lost while in use.
    Server(&'static str),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(kind) => write!(f, "client connection error: {kind}"),
            Self::Protocol(m) => write!(f, "client protocol violation: {m}"),
            Self::StartupTimeout => f.write_str("client did not finish startup within 30 s"),
            Self::Tls => f.write_str("TLS handshake with the client failed"),
            Self::AuthFailed => f.write_str("client authentication failed"),
            Self::Refused(m) => write!(f, "client refused: {m}"),
            Self::Server(m) => write!(f, "server connection: {m}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<std::io::Error> for SessionError {
    fn from(e: std::io::Error) -> Self {
        Self::Client(e.kind())
    }
}

impl From<CodecError> for SessionError {
    fn from(e: CodecError) -> Self {
        match e {
            CodecError::Io(e) => Self::Client(e.kind()),
            CodecError::TooLarge { .. } => Self::Protocol("message too large"),
            CodecError::Malformed(m) => Self::Protocol(m),
        }
    }
}

/// ParameterStatus values of a pool's most recently opened server connection.
struct ServerParams {
    created_at: std::time::Instant,
    params: Vec<(String, String)>,
}

/// State shared by every session of the node.
pub struct Shared<C: Connector> {
    pub config: Arc<Config>,
    pub registry: Registry<C>,
    pub cancels: CancelRegistry,
    pub auth_limiter: AuthLimiter,
    /// One SCRAM verifier per pool, derived from the pool's password at startup.
    verifiers: HashMap<PoolKey, ScramVerifier>,
    /// Key for the salts shown to unknown (database, user) pairs; random per process, from the OS RNG.
    unknown_secret: Zeroizing<[u8; 32]>,
    tls: Option<TlsAcceptor>,
    server_params: Mutex<HashMap<PoolKey, ServerParams>>,
    clients: AtomicUsize,
    shutdown: watch::Sender<bool>,
}

impl<C: Connector> Shared<C> {
    /// Validates `config`, builds the pools and the client TLS acceptor, and derives the SCRAM verifiers on a
    /// blocking thread (4096 PBKDF2 rounds each).
    pub async fn new(config: Arc<Config>, connector: C) -> Result<Self, ConfigError> {
        let registry = Registry::new(&config, connector)?;
        let tls = config
            .node
            .client_tls
            .as_ref()
            .map(tls_acceptor)
            .transpose()?;
        let mut unknown_secret = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut unknown_secret[..]).map_err(|_| {
            ConfigError::Parse("the operating system's random number generator failed".into())
        })?;
        let cfg = config.clone();
        // Each verifier is derived once, so a pool's salt is stable for the life of the process.
        let verifiers = tokio::task::spawn_blocking(move || {
            cfg.pools
                .iter()
                .map(|p| (p.key.clone(), ScramVerifier::from_password(&p.password)))
                .collect::<HashMap<PoolKey, ScramVerifier>>()
        })
        .await
        .map_err(|_| ConfigError::Parse("deriving the SCRAM verifiers failed".into()))?;
        Ok(Self {
            config,
            registry,
            cancels: CancelRegistry::new(),
            auth_limiter: AuthLimiter::new(),
            verifiers,
            unknown_secret,
            tls,
            server_params: Mutex::new(HashMap::new()),
            clients: AtomicUsize::new(0),
            shutdown: watch::channel(false).0,
        })
    }

    /// Starts a graceful shutdown: sessions outside a transaction close with `FATAL 57P01`, the others when their
    /// transaction ends.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Client connections currently open, authenticated or not.
    pub fn clients(&self) -> usize {
        self.clients.load(Ordering::SeqCst)
    }
}

impl<C: Connector<Conn = ServerConn>> Shared<C> {
    /// Records the parameters of `conn` if it is newer than the connection they were last taken from.
    fn note_params(&self, conn: &ServerConn) {
        let mut cache = self
            .server_params
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache
            .get(conn.pool())
            .is_some_and(|p| p.created_at >= conn.created_at)
        {
            return;
        }
        cache.insert(
            conn.pool().clone(),
            ServerParams {
                created_at: conn.created_at,
                params: conn
                    .params
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            },
        );
    }

    fn cached_params(&self, key: &PoolKey) -> Option<Vec<(String, String)>> {
        self.server_params
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map(|p| p.params.clone())
    }

    /// The ParameterStatus values to show a new client of `pool`. If the pool has never connected, one connection
    /// is checked out (and opened) to learn them, then released.
    async fn client_params(
        &self,
        pool: &Arc<Pool<C>>,
    ) -> Result<Vec<(String, String)>, CheckoutError> {
        if let Some(p) = self.cached_params(pool.key()) {
            return Ok(p);
        }
        let conn = pool.checkout(self.config.node.query_wait_timeout).await?;
        self.note_params(&conn);
        conn.release();
        Ok(self.cached_params(pool.key()).unwrap_or_default())
    }
}

fn tls_acceptor(t: &ClientTls) -> Result<TlsAcceptor, ConfigError> {
    let certs = CertificateDer::pem_slice_iter(&t.cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ConfigError::Parse("node.tls.cert_file: not valid PEM".into()))?;
    if certs.is_empty() {
        return Err(ConfigError::Parse(
            "node.tls.cert_file: contains no certificate".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(t.key_pem.expose().as_bytes())
        .map_err(|_| ConfigError::Parse("node.tls.key_file: no valid PEM private key".into()))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ConfigError::Parse("node.tls: TLS setup failed".into()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| {
            ConfigError::Parse(
                "node.tls: the certificate and key do not match or are unsupported".into(),
            )
        })?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Counts a client connection for `max_clients` for as long as it lives.
struct ClientSlot<'a> {
    count: &'a AtomicUsize,
    over_limit: bool,
}

impl<'a> ClientSlot<'a> {
    fn new(count: &'a AtomicUsize, max: usize) -> Self {
        let n = count.fetch_add(1, Ordering::SeqCst) + 1;
        Self {
            count,
            over_limit: n > max,
        }
    }
}

impl Drop for ClientSlot<'_> {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::SeqCst);
    }
}

fn log_upstream(key: &PoolKey, e: &ServerError) {
    // ServerError never carries a password or query text.
    eprintln!(
        "arco-proxy: pool {}/{}: cannot open a server connection: {e}",
        key.database, key.user
    );
}

/// Serves one client connection from the startup packet to the end.
pub async fn serve_client<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    peer: SocketAddr,
    shared: Arc<Shared<impl Connector<Conn = ServerConn>>>,
) -> Result<(), SessionError> {
    let slot = ClientSlot::new(&shared.clients, shared.config.node.max_clients);
    let login = tokio::time::timeout(
        STARTUP_TIMEOUT,
        startup::login(stream, peer, &shared, slot.over_limit),
    )
    .await
    .map_err(|_| SessionError::StartupTimeout)??;
    let Some(login) = login else {
        return Ok(());
    };

    let mut session = Session {
        stream: login.stream,
        reader: login.reader,
        out: BytesMut::new(),
        shared: shared.clone(),
        pool: login.pool,
        checkout: None,
    };
    let params = match shared.client_params(&session.pool).await {
        Ok(p) => p,
        Err(CheckoutError::WaitTimeout) => {
            session.farewell("53300", NO_CONNECTION).await;
            return Err(SessionError::Server("no server connection available"));
        }
        Err(CheckoutError::Connect(e)) => {
            log_upstream(session.pool.key(), &e);
            session.farewell("08006", UPSTREAM_UNAVAILABLE).await;
            return Err(SessionError::Server("could not open a server connection"));
        }
    };
    let cancel: CancelKey = shared.cancels.register(login.key_len);
    for (name, value) in &params {
        session
            .out
            .extend_from_slice(&parameter_status(name, value));
    }
    session
        .out
        .extend_from_slice(&backend_key_data(cancel.pid(), cancel.key()));
    session.out.extend_from_slice(&ready_for_query(b'I'));
    session.flush().await?;
    let result = session.run().await;
    drop(cancel);
    drop(slot);
    result
}

struct Session<S, C: Connector> {
    stream: ClientStream<S>,
    reader: FrontendReader,
    /// Bytes waiting to be written to the client.
    out: BytesMut,
    shared: Arc<Shared<C>>,
    pool: Arc<Pool<C>>,
    /// Held only while the server reports a transaction.
    checkout: Option<Checkout<C>>,
}

enum Next {
    Message(Result<Option<Message>, CodecError>),
    Shutdown,
}

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    async fn run(&mut self) -> Result<(), SessionError> {
        let result = self.serve().await;
        self.end().await;
        result
    }

    async fn serve(&mut self) -> Result<(), SessionError> {
        let mut shutdown = self.shared.shutdown.subscribe();
        // After an extended-protocol message: everything up to the next Sync is dropped.
        let mut discarding = false;
        loop {
            let next = if self.checkout.is_none() {
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stop| *stop) => Next::Shutdown,
                    m = self.reader.read(&mut self.stream, MAX_MESSAGE_LEN) => Next::Message(m),
                }
            } else {
                // Inside a transaction: let it finish even during shutdown.
                Next::Message(self.reader.read(&mut self.stream, MAX_MESSAGE_LEN).await)
            };
            let msg = match next {
                Next::Shutdown => {
                    self.farewell("57P01", SHUTTING_DOWN).await;
                    return Ok(());
                }
                Next::Message(Ok(Some(m))) => m,
                Next::Message(Ok(None)) => return Ok(()),
                Next::Message(Err(e)) => {
                    if !matches!(e, CodecError::Io(_)) {
                        self.farewell("08P01", "invalid message from the client")
                            .await;
                    }
                    return Err(e.into());
                }
            };
            match msg.tag {
                b'X' => return Ok(()),
                b'S' => {
                    discarding = false;
                    let status = self.tx_status();
                    self.out.extend_from_slice(&ready_for_query(status));
                    self.flush().await?;
                }
                _ if discarding => {}
                b'Q' => self.query(&msg).await?,
                b'P' | b'B' | b'D' | b'E' | b'C' | b'H' => {
                    discarding = true;
                    self.out.extend_from_slice(&error_response(
                        "ERROR",
                        "0A000",
                        EXTENDED_UNSUPPORTED,
                    ));
                    self.flush().await?;
                }
                b'F' => {
                    self.out.extend_from_slice(&error_response(
                        "ERROR",
                        "0A000",
                        "function call protocol is not supported",
                    ));
                    let status = self.tx_status();
                    self.out.extend_from_slice(&ready_for_query(status));
                    self.flush().await?;
                }
                // CopyData, CopyDone and CopyFail outside COPY are ignored, as PostgreSQL does.
                b'd' | b'c' | b'f' => {}
                _ => {
                    self.farewell("08P01", "invalid frontend message type")
                        .await;
                    return Err(SessionError::Protocol("invalid frontend message type"));
                }
            }
        }
    }

    fn tx_status(&self) -> u8 {
        self.checkout.as_ref().map_or(b'I', |c| c.tx_status())
    }

    async fn flush(&mut self) -> Result<(), SessionError> {
        if !self.out.is_empty() {
            self.stream.write_all(&self.out).await?;
            self.out.clear();
        }
        self.stream.flush().await?;
        if self.out.capacity() > 4 * FLUSH_AT {
            self.out = BytesMut::new();
        }
        Ok(())
    }

    /// Sends a FATAL error and closes the client side, best effort and bounded in time.
    async fn farewell(&mut self, sqlstate: &str, message: &str) {
        self.out
            .extend_from_slice(&error_response("FATAL", sqlstate, message));
        let _ = tokio::time::timeout(FAREWELL_TIMEOUT, async {
            let _ = self.flush().await;
            let _ = self.stream.shutdown().await;
        })
        .await;
    }

    /// A simple Query: check out a connection if none is held, forward, relay the reply.
    async fn query(&mut self, msg: &Message) -> Result<(), SessionError> {
        let in_transaction = self.checkout.is_some();
        if self.checkout.is_none() {
            match self
                .pool
                .checkout(self.shared.config.node.query_wait_timeout)
                .await
            {
                Ok(conn) => {
                    self.shared.note_params(&conn);
                    self.checkout = Some(conn);
                }
                Err(CheckoutError::WaitTimeout) => {
                    self.out
                        .extend_from_slice(&error_response("ERROR", "53300", NO_CONNECTION));
                    self.out.extend_from_slice(&ready_for_query(b'I'));
                    return self.flush().await;
                }
                Err(CheckoutError::Connect(e)) => {
                    log_upstream(self.pool.key(), &e);
                    self.farewell("08006", UPSTREAM_UNAVAILABLE).await;
                    return Err(SessionError::Server("could not open a server connection"));
                }
            }
        }
        let mut framed = BytesMut::with_capacity(5 + msg.payload.len());
        write_message(&mut framed, b'Q', &msg.payload);
        let conn = self.checkout.as_mut().expect("checked out above");
        if conn.send(&framed).await.is_err() {
            return self.server_lost().await;
        }
        self.relay(in_transaction).await
    }

    /// Relays server messages to the client up to ReadyForQuery. Releases the connection there if the server is
    /// outside a transaction. `in_transaction`: the connection was already pinned when this query started.
    async fn relay(&mut self, in_transaction: bool) -> Result<(), SessionError> {
        loop {
            let conn = self.checkout.as_mut().expect("relay needs a connection");
            let msg = match conn.recv().await {
                Ok(m) => m,
                Err(_) => return self.server_lost().await,
            };
            if msg.tag == b'E' && is_fatal(&msg.payload) {
                // The server is closing this connection; its text is not passed on.
                return self.server_lost().await;
            }
            if msg.tag == b'W' {
                return self.refuse_copy_both(in_transaction).await;
            }
            write_message(&mut self.out, msg.tag, &msg.payload);
            match msg.tag {
                b'Z' => {
                    if conn.tx_status() == b'I' {
                        self.checkout.take().expect("held").release();
                    }
                    return self.flush_or_drop().await;
                }
                b'G' => {
                    self.flush_or_drop().await?;
                    self.copy_in().await?;
                }
                b'N' | b'A' => self.flush_or_drop().await?,
                _ if self.out.len() >= FLUSH_AT => self.flush_or_drop().await?,
                _ => {}
            }
        }
    }

    /// Flushes to the client. If that fails while a connection is held (the server may be mid-reply), the
    /// connection is closed rather than reused.
    async fn flush_or_drop(&mut self) -> Result<(), SessionError> {
        let r = self.flush().await;
        if r.is_err() {
            self.drop_connection();
        }
        r
    }

    /// COPY FROM STDIN: forwards CopyData until CopyDone or CopyFail. The server sends nothing in between.
    async fn copy_in(&mut self) -> Result<(), SessionError> {
        loop {
            let first = match self.reader.read(&mut self.stream, MAX_MESSAGE_LEN).await {
                Ok(Some(m)) => m,
                Ok(None) => {
                    self.drop_connection();
                    return Err(SessionError::Client(std::io::ErrorKind::UnexpectedEof));
                }
                Err(e) => {
                    self.drop_connection();
                    return Err(e.into());
                }
            };
            // Forward everything already buffered in one write.
            let mut batch = BytesMut::new();
            let mut msg = Some(first);
            let mut done = false;
            while let Some(m) = msg.take() {
                match m.tag {
                    b'd' => write_message(&mut batch, m.tag, &m.payload),
                    b'c' | b'f' => {
                        write_message(&mut batch, m.tag, &m.payload);
                        done = true;
                        break;
                    }
                    // Ignored by the server during copy-in.
                    b'H' | b'S' => {}
                    _ => {
                        self.drop_connection();
                        self.farewell("08P01", "unexpected message during COPY")
                            .await;
                        return Err(SessionError::Protocol("unexpected message during COPY"));
                    }
                }
                if batch.len() < FLUSH_AT {
                    msg = match self.reader.try_next(MAX_MESSAGE_LEN) {
                        Ok(m) => m,
                        Err(e) => {
                            self.drop_connection();
                            return Err(e.into());
                        }
                    };
                }
            }
            let conn = self.checkout.as_mut().expect("copy needs a connection");
            if conn.send(&batch).await.is_err() {
                return self.server_lost().await;
            }
            if done {
                return Ok(());
            }
        }
    }

    /// CopyBothResponse (replication streaming) cannot be relayed one side at a time: the server connection, now
    /// in COPY BOTH mode, is closed. A client that was outside a transaction lost nothing and gets `ERROR 0A000`
    /// and ReadyForQuery(I) (true: no transaction survives the closed connection). A client that was inside one
    /// has lost it, so it gets `FATAL 0A000` and is closed rather than be told it is idle.
    async fn refuse_copy_both(&mut self, in_transaction: bool) -> Result<(), SessionError> {
        self.drop_connection();
        if in_transaction {
            self.farewell("0A000", COPY_BOTH_UNSUPPORTED).await;
            return Err(SessionError::Server("COPY BOTH mode is not supported"));
        }
        self.out
            .extend_from_slice(&error_response("ERROR", "0A000", COPY_BOTH_UNSUPPORTED));
        self.out.extend_from_slice(&ready_for_query(b'I'));
        self.flush().await
    }

    fn drop_connection(&mut self) {
        if let Some(c) = self.checkout.take() {
            c.discard();
        }
    }

    async fn server_lost(&mut self) -> Result<(), SessionError> {
        self.drop_connection();
        self.farewell("08006", SERVER_LOST).await;
        Err(SessionError::Server("the server connection was lost"))
    }

    /// The client is gone (Terminate, EOF or an error). A connection still in a transaction is rolled back and
    /// returned only if that brings it back to idle; otherwise it is closed.
    async fn end(&mut self) {
        let Some(mut conn) = self.checkout.take() else {
            return;
        };
        if conn.tx_status() == b'I' {
            conn.release();
            return;
        }
        match tokio::time::timeout(ROLLBACK_TIMEOUT, conn.simple("ROLLBACK")).await {
            Ok(Ok(())) if conn.tx_status() == b'I' => conn.release(),
            _ => conn.discard(),
        }
    }
}

/// Whether an ErrorResponse has severity FATAL or PANIC (the server closes the connection after it).
fn is_fatal(payload: &[u8]) -> bool {
    let mut severity: Option<&[u8]> = None;
    for field in payload.split(|b| *b == 0) {
        match field.split_first() {
            // `V` (never localized) wins over `S`.
            Some((b'V', v)) => {
                severity = Some(v);
                break;
            }
            Some((b'S', v)) if severity.is_none() => severity = Some(v),
            _ => {}
        }
    }
    matches!(severity, Some(b"FATAL") | Some(b"PANIC"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use tokio::io::DuplexStream;
    use tokio::net::TcpListener;

    use crate::auth::ScramClient;
    use crate::config::{NodeConfig, PoolConfig, Upstream, UpstreamTls};
    use crate::connector::UpstreamConnector;
    use crate::protocol::{command_complete, read_message, read_startup};
    use crate::secret::Secret;

    /// A scripted PostgreSQL: trust login; `BEGIN` opens a transaction; any other query answers CopyBothResponse
    /// and then waits for the client, as a walsender would.
    async fn copy_both_server(listener: TcpListener) {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                read_startup(&mut s).await.unwrap();
                let mut out = BytesMut::new();
                write_message(&mut out, b'R', &0i32.to_be_bytes());
                out.extend_from_slice(&parameter_status("server_version", "16.0"));
                out.extend_from_slice(&backend_key_data(1, &[0; 4]));
                out.extend_from_slice(&ready_for_query(b'I'));
                s.write_all(&out).await.unwrap();
                let mut buf = BytesMut::new();
                while let Ok(m) = read_message(&mut s, &mut buf).await {
                    let reply = match m.tag {
                        b'Q' if m.payload.starts_with(b"BEGIN") => {
                            let mut r = command_complete("BEGIN").to_vec();
                            r.extend_from_slice(&ready_for_query(b'T'));
                            r
                        }
                        b'Q' => {
                            let mut r = BytesMut::new();
                            write_message(&mut r, b'W', &[0, 0, 0]);
                            r.to_vec()
                        }
                        _ => continue,
                    };
                    if s.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    }

    fn config(port: u16) -> Config {
        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "main".to_string(),
            Upstream {
                host: "127.0.0.1".into(),
                port,
                upstream_max: 2,
                tls: UpstreamTls::Disable,
            },
        );
        Config {
            node: NodeConfig::default(),
            upstreams,
            pools: vec![PoolConfig {
                key: PoolKey {
                    database: "d".into(),
                    user: "u".into(),
                },
                upstream: "main".into(),
                upstream_database: "d".into(),
                password: Secret::new("pw".into()),
                pool_size: 1,
            }],
        }
    }

    async fn send(c: &mut DuplexStream, tag: u8, payload: &[u8]) {
        let mut out = BytesMut::new();
        write_message(&mut out, tag, payload);
        c.write_all(&out).await.unwrap();
    }

    async fn recv(c: &mut DuplexStream) -> Message {
        read_message(c, &mut BytesMut::new()).await.unwrap()
    }

    /// (severity, SQLSTATE) of an ErrorResponse.
    fn error_of(m: &Message) -> (String, String) {
        assert_eq!(m.tag, b'E', "expected ErrorResponse, got {m:?}");
        let (mut sev, mut code) = (String::new(), String::new());
        for f in m.payload.split(|b| *b == 0) {
            match f.split_first() {
                Some((b'S', v)) => sev = String::from_utf8_lossy(v).into(),
                Some((b'C', v)) => code = String::from_utf8_lossy(v).into(),
                _ => {}
            }
        }
        (sev, code)
    }

    async fn login(c: &mut DuplexStream) {
        let mut body = 196_608u32.to_be_bytes().to_vec();
        body.extend_from_slice(b"user\0u\0database\0d\0\0");
        let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        packet.extend_from_slice(&body);
        c.write_all(&packet).await.unwrap();
        assert_eq!(recv(c).await.tag, b'R');
        let mut scram = ScramClient::new(&Secret::new("pw".into()));
        let first = scram.client_first();
        let mut p = b"SCRAM-SHA-256\0".to_vec();
        p.extend_from_slice(&(first.len() as i32).to_be_bytes());
        p.extend_from_slice(&first);
        send(c, b'p', &p).await;
        let m = recv(c).await;
        let fin = scram.handle_server_first(&m.payload[4..]).unwrap();
        send(c, b'p', &fin).await;
        loop {
            if recv(c).await.tag == b'Z' {
                return;
            }
        }
    }

    #[tokio::test]
    async fn copy_both_is_refused_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(copy_both_server(listener));
        let cfg = Arc::new(config(port));
        let shared = Arc::new(
            Shared::new(cfg.clone(), UpstreamConnector::new(cfg))
                .await
                .unwrap(),
        );
        let pool = shared
            .registry
            .pool(&PoolKey {
                database: "d".into(),
                user: "u".into(),
            })
            .unwrap();
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        let session = tokio::spawn(serve_client(
            server_side,
            "127.0.0.1:1".parse().unwrap(),
            shared.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(10), async {
            login(&mut c).await;

            // Outside a transaction: ERROR, the connection is dropped, the client stays.
            send(&mut c, b'Q', b"START_REPLICATION\0").await;
            assert_eq!(
                error_of(&recv(&mut c).await),
                ("ERROR".into(), "0A000".into())
            );
            let z = recv(&mut c).await;
            assert_eq!((z.tag, &z.payload[..]), (b'Z', &b"I"[..]));
            assert_eq!(
                pool.stats().active + pool.stats().idle,
                0,
                "connection discarded"
            );

            // Inside a transaction the transaction is lost with the connection: FATAL, client closed.
            send(&mut c, b'Q', b"BEGIN\0").await;
            assert_eq!(recv(&mut c).await.tag, b'C');
            assert_eq!(&recv(&mut c).await.payload[..], b"T");
            send(&mut c, b'Q', b"START_REPLICATION\0").await;
            assert_eq!(
                error_of(&recv(&mut c).await),
                ("FATAL".into(), "0A000".into())
            );
            assert!(
                read_message(&mut c, &mut BytesMut::new()).await.is_err(),
                "closed"
            );
        })
        .await
        .expect("the session must not hang on CopyBothResponse");
        let _ = session.await.unwrap();
        assert_eq!(pool.stats().active + pool.stats().idle, 0);
    }

    #[test]
    fn fatal_errors_are_recognised() {
        let fatal = error_response("FATAL", "57P01", "terminating");
        assert!(is_fatal(&fatal[5..]));
        let error = error_response("ERROR", "22012", "division by zero");
        assert!(!is_fatal(&error[5..]));
        // Localized S with a non-localized V.
        let mut p = b"SFATALE\0VFATAL\0C57P01\0Mx\0\0".to_vec();
        assert!(is_fatal(&p));
        p = b"SERREUR\0VERROR\0C22012\0Mx\0\0".to_vec();
        assert!(!is_fatal(&p));
    }

    #[test]
    fn session_error_display_is_fixed_text() {
        let e = SessionError::Server("the server connection was lost");
        assert_eq!(
            e.to_string(),
            "server connection: the server connection was lost"
        );
    }
}
