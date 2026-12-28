//! Client sessions: startup, TLS, SCRAM authentication and transaction pooling with the simple and the extended
//! query protocol.
//!
//! A session holds a server connection (a [`Checkout`]) only while the server reports a transaction (`T` or `E`)
//! at ReadyForQuery, or while extended-protocol messages sent to it await a `Sync`; at ReadyForQuery `I` the
//! connection goes straight back to its pool.
//!
//! # Extended protocol
//!
//! Extended-protocol messages are buffered until `Sync` or `Flush` (or a simple `Query` in their midst). Then a
//! connection is checked out if none is held, the batch is planned against the client's and the connection's
//! prepared statements ([`extended`]), sent, and the replies are put back in the order PostgreSQL would have sent
//! them. A batch that ends with `Flush` keeps the connection until a later `Sync` is answered.
//!
//! # Memory
//!
//! What a client makes the proxy hold is reserved in the node's `memory_limit`, of which its pool has at most half
//! ([`crate::memory`]):
//! - a message longer than [`stream::LARGE_MESSAGE`], with its announced length as soon as its header is read. It has a
//!   buffer of its own, which every later use shares, and the reservation goes where the buffer goes: with a simple Query
//!   until it is written to the server, with a message of a batch into the batch's. It has to arrive in a time that follows
//!   from its length ([`stream::Late`]);
//! - the messages of a batch, each in a buffer of its own, until it is written and will not be sent again
//!   ([`extended::memory_cost`]); the reply slots until they are answered;
//! - named statements, until they are closed.
//!
//! What does not fit is dropped and answered `ERROR 53200`, and the rest up to `Sync` is skipped, as after any error. A large
//! message is then read to its end and thrown away as it comes: nothing is told or done before that, so the refusal takes the
//! place of the message in the stream, and what follows is read from the right place. CopyData is passed on in pieces and
//! never held.
//!
//! Not reserved: messages up to that length outside a batch, the output buffer (at most [`FLUSH_AT`] bytes whenever no server
//! connection is held) and the session parameters, all bounded for each client; and one message of a server for each server
//! connection, of up to `max_server_message`, with its copy in the output buffer. A longer one is refused by its header: the
//! connection is closed, as one that was lost, and the client told why.
//!
//! # Statements that went stale
//!
//! A batch that a shared statement fails with `0A000` after a schema change is sent once more, with the statement
//! prepared again, if nothing of it can have run and the client learns of the change: it started outside a transaction,
//! ends with `Sync`, no `Execute` was answered before the error, and it asks for the statement's description before its
//! first `Execute` (see [`Retry`]). No reply is held back for this: replies are written to the client in
//! chunks or at ReadyForQuery anyway, and the first write ends the chance of a second send. In every other case the
//! client gets the error and the connection is closed when its transaction ends.
//!
//! # Bounds on the client
//!
//! While a connection is held, a client that does not accept a whole chunk of output (64 KiB, or what is left) within
//! `client_write_timeout`, or sends nothing for `idle_in_transaction_timeout`, is closed; without one,
//! `client_idle_timeout` bounds both.
//!
//! # Reading both sides
//!
//! Neither the codec's `read_message` nor `ServerConn::recv` is cancel-safe, so the session never races them. It
//! relays in the direction the protocol dictates, one side at a time: after a `Query` it reads the server until
//! ReadyForQuery, except during COPY FROM STDIN (after CopyInResponse), when it reads the client until CopyDone or
//! CopyFail. During copy-out the client has nothing to send. The client side is read with [`FrontendReader`], whose
//! buffer survives a cancelled read, so the race of an idle client's next message against the shutdown signal is
//! cancel-safe by construction; so is that of a wait for a connection. The end of a shutdown stops a session anywhere, and
//! then its server connection is closed. A batch is written with `ServerConn::send_or_recv`, which reads the server's
//! replies while the write is blocked, so a long pipeline cannot deadlock against the server.

mod events;
mod extended;
pub(crate) mod fuzzing;
mod limiter;
pub mod params;
mod startup;
pub mod statements;
mod stream;

pub use events::config_rejected as log_config_rejected;
pub use limiter::{AuthLimiter, LoginAttempt, Verdict};
pub(crate) use startup::{auth_request, negotiate, prove, write_flush};
pub(crate) use stream::FrontendReader;

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::admin;
use crate::cancel::{CancelKey, CancelRegistry};
use crate::config::{ClientTls, Config, ConfigDiff, ConfigError};
use crate::memory::{Budget, Full, OUT_OF_MEMORY, Reservation};
use crate::pool::{Checkout, CheckoutError, Connector, DERIVING_FAILED, Pool, Registry};
use crate::protocol::{
    CodecError, MAX_MESSAGE_LEN, Message, backend_key_data, command_complete, error_response,
    parameter_status, ready_for_query, write_message,
};
use crate::server::{Outgoing, ServerConn, ServerError, WritePos};
use crate::stats::{self, Refusal};
use events::Events;
use extended::{Event, IN_FAILED_TRANSACTION, Plan, RESERVED_NAME, Replies, Request, memory_cost};
use params::{PARAMS_REJECTED, RESET_SESSION, SessionParams, SetStmt};
use statements::{
    ClientStatements, Deallocate, StatementId, StatementKey, parse_deallocate, touches_server_names,
};
use stream::{Admission, Counted, Incoming, Late};

/// Bound on the ROLLBACK sent for a client that left inside a transaction; past it the connection is closed.
const ROLLBACK_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on writing a final error to a client that is going away, unless a server connection is held and
/// `client_write_timeout` is shorter.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on flushing a reply to the client before its dirty connection is reset, unless `client_write_timeout` is
/// shorter; past it the client is closed.
const RESET_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest time a socket is read, and what comes thrown away, after a client was sent away in good order.
const LINGER: Duration = Duration::from_secs(1);
/// Bound on telling a client that is cut at the end of the shutdown.
pub(crate) const CUT_TIMEOUT: Duration = Duration::from_millis(100);
/// Relay output is flushed to the client at this size (and at ReadyForQuery, COPY starts, notices).
pub(crate) const FLUSH_AT: usize = 64 * 1024;
/// Bound on the extended-protocol messages buffered until `Sync` or `Flush`: one message of the largest size the
/// codec accepts plus room for the small messages around it.
const MAX_BATCH_BYTES: usize = MAX_MESSAGE_LEN + 64 * 1024;
/// What each buffered message costs the batch budget beyond its wire size: the proxy's own bookkeeping, so that a
/// flood of empty messages is bounded as well.
const MESSAGE_OVERHEAD: usize = 64;

const UPSTREAM_UNAVAILABLE: &str = "could not open a server connection";
const SERVER_LOST: &str = "the server connection was lost";
const REPLY_TOO_LARGE: &str =
    "the server connection was closed: a message of the reply exceeds max_server_message";
const NO_CONNECTION: &str = "no server connection available";
pub(crate) const SHUTTING_DOWN: &str = "terminating connection because the proxy is shutting down";
const POOL_REMOVED: &str =
    "terminating connection because the proxy no longer serves this database";
const IDLE_IN_TRANSACTION: &str = "terminating connection due to idle-in-transaction timeout";
const IDLE_SESSION: &str = "terminating connection due to idle-session timeout";
const MESSAGE_LATE: &str = "terminating connection because a message took too long to arrive";
/// The settings named by [`SessionError::ClientTimeout`].
const CLIENT_WRITE_TIMEOUT: &str = "client_write_timeout";
const IDLE_IN_TRANSACTION_TIMEOUT: &str = "idle_in_transaction_timeout";
const CLIENT_IDLE_TIMEOUT: &str = "client_idle_timeout";
/// No setting: a time that follows from the length of the message ([`stream`]).
const MESSAGE_ARRIVAL: &str = "the time for a message to arrive";
const COPY_END_TOO_LONG: &str = "the message that ends the COPY is too long";
/// Batches of more messages than this are looked through for statements that may have to be prepared again and again.
const LONG_BATCH: usize = 256;
const BATCH_TOO_LARGE: &str = "extended query batch exceeds 64 MiB before Sync or Flush";
const COPY_BOTH_UNSUPPORTED: &str = "COPY BOTH mode (replication) is not supported";
const NO_RANDOMNESS: &str = "the operating system's random number generator failed";
const FUNCTION_CALL_UNSUPPORTED: &str = "function call protocol is not supported";
const FUNCTION_CALL_IN_BATCH: &str =
    "function call protocol is not supported inside an extended query batch";

/// Why a session ended abnormally. Messages are fixed text: never a password, query or server-provided string.
#[derive(Debug)]
pub enum SessionError {
    /// The client connection failed or closed in the middle of a message.
    Client(std::io::ErrorKind),
    /// The client broke the protocol.
    Protocol(&'static str),
    /// Startup and authentication took longer than `startup_timeout`.
    StartupTimeout,
    /// The client did not accept a whole chunk of output (at most 64 KiB), or sent nothing, within the time the named
    /// setting allows, or a long message did not arrive in time.
    ClientTimeout(&'static str),
    /// The TLS handshake with the client failed.
    Tls,
    /// The client failed SCRAM authentication (wrong password or unknown database/user).
    AuthFailed,
    /// Refused at login: too many clients, too many failures, TLS required, an unsupported startup parameter.
    Refused(&'static str),
    /// A server connection could not be opened, or was lost while in use.
    Server(&'static str),
    /// The client's pool was removed from the configuration.
    PoolRemoved,
    /// The proxy is shutting down.
    ShuttingDown,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(kind) => write!(f, "client connection error: {kind}"),
            Self::Protocol(m) => write!(f, "client protocol violation: {m}"),
            Self::StartupTimeout => {
                f.write_str("client did not finish startup within startup_timeout")
            }
            Self::ClientTimeout(setting) => write!(f, "client closed after {setting}"),
            Self::Tls => f.write_str("TLS handshake with the client failed"),
            Self::AuthFailed => f.write_str("client authentication failed"),
            Self::Refused(m) => write!(f, "client refused: {m}"),
            Self::Server(m) => write!(f, "server connection: {m}"),
            Self::PoolRemoved => f.write_str("the pool of the client was removed"),
            Self::ShuttingDown => f.write_str("the proxy is shutting down"),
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

/// How far the shutdown is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Serving,
    /// Clients are told to go once they are outside a transaction.
    Draining,
    /// Whoever is left is cut.
    Ending,
}

/// Waits until the shutdown is in `phase` or past it. Safe to drop at any time.
async fn reached(shutdown: &mut watch::Receiver<Phase>, phase: Phase) {
    // An error means that `Shared` is gone, which sessions hold.
    let _ = shutdown.wait_for(|now| *now >= phase).await;
}

/// What came of the configurations read so far.
#[derive(Debug, Clone)]
pub(crate) struct ConfigState {
    /// 1 for the one read at the start, one more for each reload.
    pub generation: u64,
    /// Why the last one was rejected, if it was.
    pub error: Option<String>,
}

/// State shared by every session of the node.
pub struct Shared<C: Connector> {
    /// The pools and the configuration in force.
    pub registry: Registry<C>,
    pub cancels: CancelRegistry,
    pub auth_limiter: AuthLimiter,
    /// Key for the salts shown to unknown (database, user) pairs; random per process, from the OS RNG.
    unknown_secret: Zeroizing<[u8; 32]>,
    /// Key of the server-side statement names; random per process, from the OS RNG.
    statement_key: StatementKey,
    tls: Option<TlsAcceptor>,
    /// Sockets that have not finished authentication, and authenticated clients. A socket is in one of them; while it
    /// moves it is in both, never in neither.
    unauthenticated: Arc<AtomicUsize>,
    clients: Arc<AtomicUsize>,
    /// `memory_limit`: what the clients of all pools make the node hold.
    memory: Budget,
    /// The smallest `prepared_cache_size` there has been. A server connection keeps the size it was opened with.
    smallest_cache: AtomicUsize,
    pub(crate) stats: Arc<stats::Node>,
    events: Events,
    /// Connections being served, from their first step until their last line is in the log.
    serving: Arc<AtomicUsize>,
    shutdown: watch::Sender<Phase>,
    /// Clients cut because the shutdown did not wait for them any longer.
    cut: AtomicUsize,
    /// Held by the one [`Self::reload`] at work.
    reloading: tokio::sync::Mutex<()>,
    config_state: Mutex<ConfigState>,
    pub(crate) admin: admin::State,
}

impl<C: Connector> Shared<C> {
    /// Validates `config`, builds the pools and the client TLS acceptor, and derives the SCRAM verifiers on a
    /// blocking thread (4096 PBKDF2 rounds each).
    pub async fn new(config: Arc<Config>, connector: C) -> Result<Self, ConfigError> {
        config.check()?;
        let tls = config
            .node
            .client_tls
            .as_ref()
            .map(tls_acceptor)
            .transpose()?;
        let mut unknown_secret = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut unknown_secret[..])
            .map_err(|_| ConfigError::Internal(NO_RANDOMNESS))?;
        let statement_key = StatementKey::random().ok_or(ConfigError::Internal(NO_RANDOMNESS))?;
        let stats = Arc::new(stats::Node::new());
        // Each verifier is derived once, so a pool's salt is stable for as long as its password is.
        let registry = tokio::task::spawn_blocking(move || Registry::new(&config, connector))
            .await
            .map_err(|_| ConfigError::Internal(DERIVING_FAILED))??;
        let cache = registry.config().node.prepared_cache_size;
        events::config_loaded(&registry.config());
        Ok(Self {
            registry,
            cancels: CancelRegistry::new(),
            auth_limiter: AuthLimiter::new(),
            unknown_secret,
            statement_key,
            tls,
            unauthenticated: Arc::default(),
            clients: Arc::default(),
            memory: Budget::new(),
            smallest_cache: AtomicUsize::new(cache),
            events: Events::new(stats.clone()),
            stats,
            serving: Arc::default(),
            shutdown: watch::Sender::new(Phase::Serving),
            cut: AtomicUsize::new(0),
            reloading: tokio::sync::Mutex::default(),
            config_state: Mutex::new(ConfigState {
                generation: 1,
                error: None,
            }),
            admin: admin::State::default(),
        })
    }

    /// Reserves `bytes` for the data of a client of `pool`, if they fit in `memory_limit` and in the pool's share of it.
    fn reserve(&self, pool: &stats::Pool, bytes: usize) -> Result<Reservation, Full> {
        let limit = self.config().node.memory_limit;
        self.memory.reserve(&pool.memory, bytes, limit)
    }

    /// The configuration in force. A limit or timeout is read here each time it is needed: it may have changed
    /// by the next time. Not to be held while waiting for a client, or a replaced configuration stays in memory with its
    /// passwords.
    pub fn config(&self) -> Arc<Config> {
        self.registry.config()
    }

    /// Puts `new` in force (see [`Registry::apply`]) and returns what changed. If it is not valid, nothing changes and
    /// the reason is kept for [`Self::snapshot`]. Either way the log says so. Reloads run one after the other, in the
    /// order of the calls: the last one wins. Dropping the future before it is done changes nothing.
    ///
    /// Whoever reads configurations from a file has to do so in turns as well, or an older content may come last.
    pub async fn reload(&self, new: Config) -> Result<ConfigDiff, ConfigError> {
        let _one = self.reloading.lock().await;
        let applied = self.apply(Arc::new(new)).await;
        match &applied {
            Ok(diff) => {
                let generation = {
                    let mut state = self.lock_config_state();
                    state.generation += 1;
                    state.error = None;
                    state.generation
                };
                events::config_reloaded(generation, &self.config(), diff);
            }
            Err(e) => self.reject_config(e),
        }
        applied
    }

    async fn apply(&self, new: Arc<Config>) -> Result<ConfigDiff, ConfigError> {
        new.check()?;
        let diff = self.config().diff(&new);
        // The running certificate stays, but the file must be one the proxy can be restarted with.
        if let Some(tls) = &new.node.client_tls {
            tls_acceptor(tls)?;
        }
        // Before any connection has it.
        let cache = new.node.prepared_cache_size;
        self.smallest_cache.fetch_min(cache, Ordering::Relaxed);
        self.registry.apply(new, &diff).await?;
        Ok(diff)
    }

    /// Records and logs that a configuration was not even fit to be given to [`Self::reload`].
    pub fn reject_config(&self, e: &ConfigError) {
        self.lock_config_state().error = Some(e.to_string());
        events::config_rejected(e);
    }

    fn lock_config_state(&self) -> std::sync::MutexGuard<'_, ConfigState> {
        let state = self.config_state.lock();
        state.unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn config_state(&self) -> ConfigState {
        self.lock_config_state().clone()
    }

    /// Starts a graceful shutdown. Clients outside a transaction, those waiting for a server connection included, get
    /// `FATAL 57P01` now and the others when their transaction ends. A login in progress is let finish, within its
    /// `startup_timeout`, and its client told then.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(Phase::Draining);
    }

    /// Ends it: the clients that are left are cut, and their server connections closed with `Terminate`.
    pub fn end_shutdown(&self) {
        self.shutdown.send_replace(Phase::Ending);
    }

    /// Whether a shutdown has begun.
    pub fn shutting_down(&self) -> bool {
        *self.shutdown.borrow() >= Phase::Draining
    }

    /// Waits until a shutdown begins.
    pub(crate) fn shutdown_begun(&self) -> impl Future<Output = ()> + Send + use<C> {
        let mut shutdown = self.shutdown.subscribe();
        async move { reached(&mut shutdown, Phase::Draining).await }
    }

    /// Clients cut by [`Self::end_shutdown`].
    pub fn clients_cut(&self) -> usize {
        self.cut.load(Ordering::SeqCst)
    }

    /// Counts the socket just accepted from `peer` against `max_unauthenticated` and starts its `startup_timeout`.
    /// `None`: the cap is reached and the socket is to be closed at once.
    pub fn admit(&self, peer: SocketAddr) -> Option<Unauthenticated> {
        let max = self.config().node.max_unauthenticated;
        let Some(place) = Place::take(&self.unauthenticated, max) else {
            self.events.refused(Refusal::MaxUnauthenticated, peer);
            return None;
        };
        Some(Unauthenticated {
            _place: place,
            since: Instant::now(),
        })
    }

    /// Authenticated clients.
    pub fn clients(&self) -> usize {
        self.clients.load(Ordering::SeqCst)
    }

    /// Sockets that have not finished authentication.
    pub fn unauthenticated(&self) -> usize {
        self.unauthenticated.load(Ordering::SeqCst)
    }

    /// Bytes of client data reserved against `memory_limit`.
    pub fn memory_used(&self) -> usize {
        self.memory.used()
    }

    /// Logs the counts that the rate limits of repeated events are holding back: those whose window has ended, or
    /// `all` of them. To be called about once a second, and with `all` before the process ends.
    pub fn report_held_events(&self, all: bool) {
        self.events.report_held(all);
        self.admin.report_held(all);
    }

    /// Logs that accepting a connection failed.
    pub fn accept_failed(&self, e: &std::io::Error) {
        self.events.accept_failed(e);
    }

    /// Connections whose [`serve_client`] has started and not yet logged its end. A socket leaves
    /// [`Self::open_sockets`] before that line, so a shutdown waits for both to be zero.
    pub fn serving(&self) -> usize {
        self.serving.load(Ordering::SeqCst)
    }

    /// Client sockets, authenticated or not. Zero only if there is none: one that logs in between the two reads is
    /// counted twice, not missed, because the count it leaves is read first.
    pub fn open_sockets(&self) -> usize {
        let unauthenticated = self.unauthenticated();
        unauthenticated + self.clients()
    }
}

const CERT_FILE: &str = "node.tls.cert_file";

fn tls_acceptor(t: &ClientTls) -> Result<TlsAcceptor, ConfigError> {
    let certs = CertificateDer::pem_slice_iter(&t.cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ConfigError::setting(CERT_FILE, "not valid PEM"))?;
    if certs.is_empty() {
        return Err(ConfigError::setting(CERT_FILE, "contains no certificate"));
    }
    let key = PrivateKeyDer::from_pem_slice(t.key_pem.expose().as_bytes())
        .map_err(|_| ConfigError::setting("node.tls.key_file", "no valid PEM private key"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ConfigError::setting("node.tls", "TLS setup failed"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| {
            ConfigError::setting(
                "node.tls",
                "the certificate and key do not match or are unsupported",
            )
        })?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// One place in a capped count, given back on drop.
pub(crate) struct Place(Arc<AtomicUsize>);

impl Place {
    /// Checks the cap and takes the place in one step, so that a burst cannot exceed it.
    pub(crate) fn take(count: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(count.clone()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An accepted socket that has not finished authentication, counted against `max_unauthenticated` until this is
/// dropped. From [`Shared::admit`].
pub struct Unauthenticated {
    _place: Place,
    /// When the socket was accepted.
    since: Instant,
}

/// Serves one client connection from the startup packet to the end. `admitted` is from [`Shared::admit`], called when
/// the socket was accepted.
pub async fn serve_client<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    peer: SocketAddr,
    shared: Arc<Shared<impl Connector<Conn = ServerConn>>>,
    admitted: Unauthenticated,
) -> Result<(), SessionError> {
    // Counted before anything gives back the socket's place, and until the last line is queued.
    let _serving = Place::take(&shared.serving, usize::MAX);
    let mut pool = None;
    let result = session(stream, peer, &shared, admitted, &mut pool).await;
    shared.events.client_ended(peer, pool.as_deref(), &result);
    result
}

/// [`serve_client`] without its last line in the log. Sets `pool` once the client has logged in.
async fn session<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    peer: SocketAddr,
    shared: &Arc<Shared<impl Connector<Conn = ServerConn>>>,
    admitted: Unauthenticated,
    pool: &mut Option<Arc<stats::Pool>>,
) -> Result<(), SessionError> {
    let accepted = admitted.since;
    let deadline = accepted + shared.config().node.startup_timeout;
    let mut shutdown = shared.shutdown.subscribe();
    let login = startup::login(stream, peer, shared, admitted);
    let login = tokio::select! {
        biased;
        login = tokio::time::timeout_at(deadline, login) => {
            login.map_err(|_| SessionError::StartupTimeout)??
        }
        // Until then a login goes on, and once it is done the client is told.
        () = reached(&mut shutdown, Phase::Ending) => return Err(SessionError::ShuttingDown),
    };
    let Some(login) = login else {
        return Ok(());
    };
    let place = login.place;
    let counters = login.pool.counters().clone();
    *pool = Some(counters.clone());
    shared.events.client_connected(peer, login.pool.key());
    let tls = login.stream.is_tls();
    let client = Arc::new(stats::Client::new(counters.clone(), peer, tls, accepted));
    let cancel: CancelKey = shared.cancels.register(login.key_len, client.clone());

    let startup_params = params::startup_state(&login.params);
    let mut session = Session {
        stream: Counted::new(login.stream, counters),
        reader: login.reader,
        out: BytesMut::new(),
        shared: shared.clone(),
        pool: login.pool,
        checkout: None,
        statements: ClientStatements::new(),
        batch: Vec::new(),
        batch_bytes: 0,
        batch_memory: None,
        replies_memory: None,
        replies: Replies::default(),
        retry: None,
        unsynced: false,
        poisoned: false,
        params: SessionParams::new(startup_params.clone().unwrap_or_default()),
        cancel_pid: cancel.pid(),
        client,
        peer,
        shutdown: shared.shutdown.subscribe(),
    };
    let served = async {
        session.greet(startup_params.err(), &cancel).await?;
        Ok(session.serve().await)
    };
    let served = tokio::select! {
        biased;
        served = served => served,
        () = reached(&mut shutdown, Phase::Ending) => {
            shared.cut.fetch_add(1, Ordering::SeqCst);
            session.cut().await;
            return Err(SessionError::ShuttingDown);
        }
    };
    let result = match served {
        Ok(result) => {
            // The client is gone or was told to go: nobody is cut if this takes too long, but the connection is closed.
            tokio::select! {
                biased;
                () = session.end() => {}
                () = reached(&mut shutdown, Phase::Ending) => {}
            }
            result
        }
        Err(e) => Err(e),
    };
    drop(cancel);
    if let Err(SessionError::PoolRemoved | SessionError::ShuttingDown) = result {
        let stream = session.into_stream();
        // Neither a client in the counts nor one to wait for.
        drop(place);
        tokio::select! {
            () = linger(stream) => {}
            () = reached(&mut shutdown, Phase::Ending) => {}
        }
    }
    result
}

/// Reads and drops what a client that was sent away still sends, until it closes the connection or for [`LINGER`]. A
/// socket closed with unread bytes is reset, and then the client may never get the end of what it was sent: the reply to
/// its last transaction.
pub(crate) async fn linger<S: AsyncRead + Unpin>(mut stream: S) {
    let mut sink = [0; 4096];
    let gone = async { while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {} };
    let _ = tokio::time::timeout(LINGER, gone).await;
}

struct Session<S, C: Connector> {
    stream: Counted<S>,
    reader: FrontendReader,
    /// Bytes waiting to be written to the client.
    out: BytesMut,
    shared: Arc<Shared<C>>,
    pool: Arc<Pool<C>>,
    /// Held only while the server reports a transaction or extended-protocol messages await a `Sync`.
    checkout: Option<Checkout<C>>,
    /// The client's named prepared statements.
    statements: ClientStatements,
    /// Extended-protocol messages read since the last `Sync` or `Flush`, and their size on the wire.
    batch: Vec<Message>,
    batch_bytes: usize,
    /// The batch's bytes in the node's memory budget.
    batch_memory: Option<Reservation>,
    /// Replies still owed for what was sent, and whether the server skips to the next `Sync`.
    replies: Replies,
    /// Their share of the budget.
    replies_memory: Option<ReplyMemory>,
    /// The batch being answered, while it may still have to be sent again.
    retry: Option<Retry>,
    /// Extended-protocol messages reached the server after its last ReadyForQuery.
    unsynced: bool,
    /// The held connection's prepared statements are not what the proxy recorded: discard it instead of releasing
    /// it when its transaction ends.
    poisoned: bool,
    /// The client's session parameters, replayed on each connection it checks out.
    params: SessionParams,
    /// The client's cancel pid, linked to the held connection.
    cancel_pid: i32,
    /// What snapshots show of the client.
    client: Arc<stats::Client>,
    peer: SocketAddr,
    shutdown: watch::Receiver<Phase>,
}

/// A batch that was sent and may be sent once more: nothing of it has run yet as far as the replies tell, and none of
/// its replies was written to the client. Dropped as soon as that is no longer so.
struct Retry {
    reqs: Vec<Request>,
    /// What each `Execute` does to session parameters.
    sets: Vec<Option<Arc<SetStmt>>>,
    /// Shared with [`Session::exchange`], which holds the messages as well until they are written: the bytes are given
    /// back when both are done.
    memory: Option<Arc<Reservation>>,
    /// Where the batch's replies start in `Session::out`.
    start: usize,
    stale: Option<Stale>,
}

/// The bytes in the node's memory budget of what is held of batches until they are answered.
struct ReplyMemory {
    /// Of their named statements, which the slots can keep when the client has none of that name any more. Shared with the
    /// client's entries for them, which keep them when the batch is done.
    statements: Vec<Arc<Reservation>>,
    /// Of the reply slots.
    rest: Reservation,
}

/// The error that found a shared statement stale, withheld from the client.
struct Stale {
    statement: StatementId,
    error: Message,
    /// Where the error belongs in `Session::out`: the batch's earlier replies end here.
    at: usize,
    /// The ReadyForQuery that ended the failed batch, once it came.
    ready: Option<Message>,
}

enum Next {
    Message(Result<Option<Incoming>, CodecError>),
    Shutdown,
    PoolRemoved,
}

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// What follows authentication, up to the first ReadyForQuery. `refused`: what is wrong with the startup parameters.
    async fn greet(
        &mut self,
        refused: Option<&'static str>,
        cancel: &CancelKey,
    ) -> Result<(), SessionError> {
        if let Some(message) = refused {
            self.shared.events.refused(Refusal::Protocol, self.peer);
            self.farewell("0A000", message).await;
            return Err(SessionError::Refused(message));
        }
        let params = if self.params.has_startup() {
            self.login_params().await?
        } else {
            match self.pool_params().await {
                Ok(p) => p,
                Err(e) => return Err(self.login_checkout_failed(e).await),
            }
        };
        self.params.told_at_login(&params);
        for (name, value) in &params {
            self.out.extend_from_slice(&parameter_status(name, value));
        }
        self.out
            .extend_from_slice(&backend_key_data(cancel.pid(), cancel.key()));
        self.out.extend_from_slice(&ready_for_query(b'I'));
        self.flush().await
    }

    /// The end of the shutdown came first: whatever the session was doing was dropped, and may have been anything. The
    /// server connection is closed. The client is told if nothing was being written to it.
    async fn cut(&mut self) {
        if let Some(conn) = self.end_transaction() {
            drop(self.shared.cancels.unlink(self.cancel_pid));
            conn.close();
        }
        if self.out.is_empty() {
            let told = self.farewell("57P01", SHUTTING_DOWN);
            let _ = tokio::time::timeout(CUT_TIMEOUT, told).await;
        }
    }

    /// Drops everything but the client's stream.
    fn into_stream(self) -> Counted<S> {
        self.stream
    }

    /// Serves the client until it goes or is told to. [`Self::end`] is to follow.
    async fn serve(&mut self) -> Result<(), SessionError> {
        let shared = self.shared.clone();
        let counters = self.pool.counters().clone();
        let mut retired = std::pin::pin!(self.pool.until_retired());
        loop {
            // What is ignored anyway is not counted, nor kept.
            let (skipping, idle) = (self.replies.discarding(), self.extended_idle());
            let admit = |tag, size| {
                let ignored = match tag {
                    b'S' => false,
                    b'd' | b'c' | b'f' => skipping || idle,
                    _ => skipping,
                };
                if ignored {
                    return Admission::Drop(None);
                }
                let memory = shared.reserve(&counters, size);
                memory.map_or_else(|full| Admission::Drop(Some(full)), Admission::Keep)
            };
            // Each read has its own clock: time in the pool's queue or waiting for the server is not client silence.
            let read = if self.checkout.is_none() {
                let limit = shared.config().node.client_idle_timeout;
                tokio::select! {
                    biased;
                    () = reached(&mut self.shutdown, Phase::Draining) => Ok(Next::Shutdown),
                    () = &mut retired => Ok(Next::PoolRemoved),
                    m = self.reader.read_within(&mut self.stream, MAX_MESSAGE_LEN, limit, admit) => {
                        m.map(Next::Message)
                    }
                }
            } else {
                // Inside a transaction: let it finish even during shutdown.
                let limit = shared.config().node.idle_in_transaction_timeout;
                self.reader
                    .read_within(&mut self.stream, MAX_MESSAGE_LEN, limit, admit)
                    .await
                    .map(Next::Message)
            };
            let next = match read {
                Ok(next) => next,
                Err(late) => return self.client_late(late).await,
            };
            let incoming = match next {
                Next::Shutdown => return self.shutting_down().await,
                Next::PoolRemoved => return self.pool_removed().await,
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
            match incoming.msg.tag {
                b'X' => return Ok(()),
                b'Q' if idle && incoming.dropped => {
                    self.refuse_for_memory(b'Q', incoming.full).await?
                }
                b'Q' if idle => self.query(incoming).await?,
                b'P' | b'B' | b'D' | b'E' | b'C' => self.buffer(incoming).await?,
                b'S' | b'H' | b'Q' => {
                    self.buffer(incoming).await?;
                    self.flush_batch().await?;
                }
                // Inside a batch they go along: a COPY in it may read them.
                b'd' | b'c' | b'f' if !idle => self.buffer(incoming).await?,
                // A ReadyForQuery now would tell the client its batch was answered: close the session instead.
                b'F' if !idle => {
                    self.farewell("0A000", FUNCTION_CALL_IN_BATCH).await;
                    return Err(SessionError::Protocol(
                        "function call inside an extended query batch",
                    ));
                }
                b'F' => {
                    self.out.extend_from_slice(&error_response(
                        "ERROR",
                        "0A000",
                        FUNCTION_CALL_UNSUPPORTED,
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

    /// The client's pool is no more, and it is outside a transaction: FATAL, then the session ends.
    async fn pool_removed(&mut self) -> Result<(), SessionError> {
        self.farewell("57P01", POOL_REMOVED).await;
        Err(SessionError::PoolRemoved)
    }

    /// The proxy is shutting down, and the client is outside a transaction: FATAL, then the session ends.
    async fn shutting_down(&mut self) -> Result<(), SessionError> {
        self.farewell("57P01", SHUTTING_DOWN).await;
        Err(SessionError::ShuttingDown)
    }

    fn tx_status(&self) -> u8 {
        self.checkout.as_ref().map_or(b'I', |c| c.tx_status())
    }

    /// No extended-protocol message is buffered, unanswered or being skipped.
    fn extended_idle(&self) -> bool {
        self.batch.is_empty() && !self.unsynced && !self.replies.discarding()
    }

    /// Writes what waits for the client. With a connection held, a client that does not accept a whole chunk of
    /// [`FLUSH_AT`] bytes (or what is left) within `client_write_timeout` loses it, even if it accepted a part: the
    /// connection is closed, as the rest of its reply is unread. Without one, the client only occupies its slot and
    /// `client_idle_timeout` applies. After either the client must not be written to again, since it may have got half
    /// a message.
    async fn flush(&mut self) -> Result<(), SessionError> {
        let (limit, setting) = {
            let config = self.shared.config();
            if self.checkout.is_some() {
                let limit = config.node.client_write_timeout;
                (Some(limit), CLIENT_WRITE_TIMEOUT)
            } else {
                (config.node.client_idle_timeout, CLIENT_IDLE_TIMEOUT)
            }
        };
        let written = self.write_out(limit, setting).await;
        if matches!(written, Err(SessionError::ClientTimeout(_))) {
            self.drop_connection();
        }
        written
    }

    /// The write behind [`Self::flush`]. `limit` bounds the wait for each [`FLUSH_AT`] bytes, so a very large message
    /// is not cut short for a client that keeps reading it.
    async fn write_out(
        &mut self,
        limit: Option<Duration>,
        setting: &'static str,
    ) -> Result<(), SessionError> {
        // What the client was sent cannot be taken back.
        self.end_retry();
        for chunk in self.out.chunks(FLUSH_AT) {
            within(limit, setting, self.stream.write_all(chunk)).await?;
        }
        self.out.clear();
        within(limit, setting, self.stream.flush()).await?;
        if self.out.capacity() > 4 * FLUSH_AT {
            self.out = BytesMut::new();
        }
        Ok(())
    }

    /// The client sent nothing for as long as it may: FATAL, then the session ends.
    async fn client_late(&mut self, late: Late) -> Result<(), SessionError> {
        let (sqlstate, message, setting) = if self.checkout.is_some() {
            ("25P03", IDLE_IN_TRANSACTION, IDLE_IN_TRANSACTION_TIMEOUT)
        } else {
            ("57P05", IDLE_SESSION, CLIENT_IDLE_TIMEOUT)
        };
        let (message, setting) = why_late(late, (message, setting));
        self.farewell(sqlstate, message).await;
        Err(SessionError::ClientTimeout(setting))
    }

    /// Sends a FATAL error and closes the client side, best effort and bounded by [`FAREWELL_TIMEOUT`], or by
    /// `client_write_timeout` if that is shorter and a server connection waits for it.
    async fn farewell(&mut self, sqlstate: &str, message: &str) {
        let mut limit = FAREWELL_TIMEOUT;
        if self.checkout.is_some() {
            limit = limit.min(self.shared.config().node.client_write_timeout);
        }
        self.out
            .extend_from_slice(&error_response("FATAL", sqlstate, message));
        let _ = tokio::time::timeout(limit, async {
            let _ = self.write_out(None, "").await;
            let _ = self.stream.shutdown().await;
        })
        .await;
    }

    /// Takes a connection from the pool. The client is shown as waiting meanwhile, and then as holding it: whoever
    /// gives it back says when the client is idle again. A shutdown ends the wait.
    async fn take_connection(&mut self) -> Result<Checkout<C>, CheckoutError> {
        let limit = self.shared.config().node.query_wait_timeout;
        let start = Instant::now();
        self.client.waiting(start);
        let mut taken = tokio::select! {
            biased;
            taken = self.pool.checkout_from(start, limit) => taken,
            () = reached(&mut self.shutdown, Phase::Draining) => Err(CheckoutError::ShuttingDown),
        };
        match &mut taken {
            Ok(conn) => {
                // Each time: a reload changes it for the connections that are open as well, and cuts no transaction.
                conn.set_max_message(self.shared.config().node.max_server_message);
                self.client.active(conn.since());
            }
            Err(_) => self.client.idle(Instant::now()),
        }
        taken
    }

    /// The ParameterStatus values to show a new client that sets none. If none are known of the server the pool connects
    /// to now (it has never connected, or only elsewhere), one connection is checked out (and opened) to learn them, then
    /// released.
    async fn pool_params(&mut self) -> Result<Vec<(String, String)>, CheckoutError> {
        if let Some(p) = self.pool.cached_params() {
            return Ok(p);
        }
        let conn = self.take_connection().await?;
        note_params(&self.pool, &conn);
        let params = reported(&conn);
        self.client.idle(conn.release());
        Ok(params)
    }

    /// The held connection, whose transaction is over or will be with the connection. Replies still owed will not come:
    /// their slots go with the bytes counted for them, and not when the client has read why.
    fn end_transaction(&mut self) -> Option<Checkout<C>> {
        let conn = self.checkout.take()?;
        self.answered();
        self.pool.counters().transactions.inc();
        Some(conn)
    }

    /// Takes a connection from the pool. On a wait timeout writes `ERROR 53300` (nothing else) and returns false.
    async fn checkout(&mut self) -> Result<bool, SessionError> {
        match self.take_connection().await {
            Ok(conn) => {
                note_params(&self.pool, &conn);
                self.checkout = Some(conn);
                self.replay_params().await?;
                // Linked once the client's own statements are next: a cancel cannot hit the replay.
                let target = self.checkout.as_ref().expect("checked out").cancel_target();
                self.shared.cancels.link(self.cancel_pid, target);
                Ok(true)
            }
            Err(CheckoutError::WaitTimeout) => {
                self.shared.events.wait_timeout(self.pool.counters());
                self.out
                    .extend_from_slice(&error_response("ERROR", "53300", NO_CONNECTION));
                Ok(false)
            }
            Err(CheckoutError::Connect(e)) => {
                self.connect_failed(&e);
                self.farewell("08006", UPSTREAM_UNAVAILABLE).await;
                Err(SessionError::Server("could not open a server connection"))
            }
            Err(CheckoutError::Removed) => self.pool_removed().await.map(|()| false),
            Err(CheckoutError::ShuttingDown) => self.shutting_down().await.map(|()| false),
        }
    }

    /// Brings the connection just checked out to the client's session parameters, before anything of the client's
    /// runs on it: one simple query whose replies are not relayed. If the server rejects it (a startup parameter it
    /// does not accept), the client is closed with FATAL and the server's SQLSTATE, as PostgreSQL refuses such a
    /// startup packet; the connection is reset before it goes back to its pool.
    /// The client is then told every reported value of the connection that differs from what it was told.
    async fn replay_params(&mut self) -> Result<(), SessionError> {
        let conn = self.checkout.as_mut().expect("replay needs a connection");
        match replay(&self.params, conn).await {
            Ok(()) => {
                self.params.report_differences(&conn.params, &mut self.out);
                Ok(())
            }
            Err(e) => {
                let conn = self.checkout.take().expect("replay needs a connection");
                self.replay_failed(conn, e).await
            }
        }
    }

    /// Login of a client whose startup packet sets parameters: a connection is checked out and brought to them, and
    /// its reported values are what the client is told at login. A rejected replay closes the client as at
    /// checkout. No client statement runs here, so no cancel link is needed.
    async fn login_params(&mut self) -> Result<Vec<(String, String)>, SessionError> {
        let mut conn = match self.take_connection().await {
            Ok(c) => c,
            Err(e) => return Err(self.login_checkout_failed(e).await),
        };
        note_params(&self.pool, &conn);
        match replay(&self.params, &mut conn).await {
            Ok(()) => {
                let reported = reported(&conn);
                self.client.idle(put_back(conn).await);
                Ok(reported)
            }
            Err(e) => self.replay_failed(conn, e).await.map(|()| Vec::new()),
        }
    }

    /// No connection could be had at login: FATAL, as for the first ParameterStatus set.
    async fn login_checkout_failed(&mut self, e: CheckoutError) -> SessionError {
        match e {
            CheckoutError::WaitTimeout => {
                self.shared.events.wait_timeout(self.pool.counters());
                self.farewell("53300", NO_CONNECTION).await;
                SessionError::Server("no server connection available")
            }
            CheckoutError::Connect(e) => {
                self.connect_failed(&e);
                self.farewell("08006", UPSTREAM_UNAVAILABLE).await;
                SessionError::Server("could not open a server connection")
            }
            CheckoutError::Removed => {
                self.farewell("57P01", POOL_REMOVED).await;
                SessionError::PoolRemoved
            }
            CheckoutError::ShuttingDown => {
                self.farewell("57P01", SHUTTING_DOWN).await;
                SessionError::ShuttingDown
            }
        }
    }

    fn connect_failed(&self, e: &ServerError) {
        let config = self.pool.config();
        self.shared
            .events
            .connect_failed(self.pool.counters(), &config.upstream, e);
    }

    /// The replay failed on `conn` (no longer held): always an error. A server that rejected it gets the
    /// connection back after a reset; the client gets FATAL with the server's SQLSTATE and fixed text.
    async fn replay_failed(
        &mut self,
        mut conn: Checkout<C>,
        e: ServerError,
    ) -> Result<(), SessionError> {
        let sqlstate = match e {
            ServerError::Fatal { sqlstate } => sqlstate,
            e => {
                conn.discard();
                self.client.idle(Instant::now());
                return self.server_failed(&e).await;
            }
        };
        conn.session_mut().mark_dirty();
        self.client.idle(put_back(conn).await);
        self.shared.events.refused(Refusal::Protocol, self.peer);
        let valid = sqlstate.len() == 5 && sqlstate.bytes().all(|c| c.is_ascii_alphanumeric());
        self.farewell(if valid { &sqlstate } else { "XX000" }, PARAMS_REJECTED)
            .await;
        Err(SessionError::Server(PARAMS_REJECTED))
    }

    /// A simple Query: check out a connection if none is held, forward, relay the reply. A query that is exactly a
    /// `DEALLOCATE` is answered here unless it is about what SQL prepared, and SQL that would touch the proxy's shared
    /// statement names is refused. The text is there once, up to where it has been written to the server.
    async fn query(&mut self, incoming: Incoming) -> Result<(), SessionError> {
        let Incoming { msg, memory, .. } = incoming;
        let sql = extended::query_text(&msg);
        if touches_server_names(sql) {
            return self.refuse("42939", RESERVED_NAME).await;
        }
        if let Some(d) = parse_deallocate(sql)
            && !self.is_for_the_server(&d)
        {
            return self.deallocate(d).await;
        }
        let in_transaction = self.checkout.is_some();
        if self.checkout.is_none() && !self.checkout().await? {
            self.out.extend_from_slice(&ready_for_query(b'I'));
            return self.flush().await;
        }
        self.params.start_query(sql);
        let mut out = Outgoing::new();
        out.message(b'Q', &msg.payload);
        let out = out.finish();
        drop(msg);
        self.pool.counters().queries.inc();
        let conn = self.checkout.as_mut().expect("checked out above");
        if conn.send_out(&out).await.is_err() {
            return self.server_lost().await;
        }
        drop((out, memory));
        self.relay(in_transaction).await
    }

    /// Whether `d` can be about a statement that SQL `PREPARE` made: within a transaction those are on the connection
    /// the client holds, and only the server knows them. `ALL` frees the shared statements of the connection too: its
    /// record is cleared with the reply, and what is missing is prepared again when it is used.
    fn is_for_the_server(&self, d: &Deallocate) -> bool {
        self.checkout.is_some()
            && match d {
                Deallocate::All => true,
                Deallocate::Name(name) => !self.statements.contains(name),
            }
    }

    /// Answers `DEALLOCATE name` and `DEALLOCATE ALL` without forwarding them, as PostgreSQL would: the client's
    /// statements are all the proxy's (prepared statements are not transactional). An unknown name is an error, and
    /// in a failed transaction every `DEALLOCATE` is.
    async fn deallocate(&mut self, d: Deallocate) -> Result<(), SessionError> {
        let status = self.tx_status();
        if status == b'E' {
            return self.refuse("25P02", IN_FAILED_TRANSACTION).await;
        }
        let tag = match d {
            Deallocate::All => {
                self.statements.clear();
                "DEALLOCATE ALL"
            }
            Deallocate::Name(name) if self.statements.remove(&name) => "DEALLOCATE",
            Deallocate::Name(name) => {
                let message = format!(
                    "prepared statement \"{}\" does not exist",
                    extended::shown(&name)
                );
                return self.refuse("26000", &message).await;
            }
        };
        self.out.extend_from_slice(&command_complete(tag));
        self.out.extend_from_slice(&ready_for_query(status));
        self.flush().await
    }

    /// Fails a simple Query with `ERROR sqlstate message` without running it. Outside a transaction that is answered
    /// here; inside one the server must fail too (the transaction is aborted, as for any error), so a probe is sent
    /// in its place.
    async fn refuse(&mut self, sqlstate: &str, message: &str) -> Result<(), SessionError> {
        if self.checkout.is_none() {
            self.out
                .extend_from_slice(&error_response("ERROR", sqlstate, message));
            self.out.extend_from_slice(&ready_for_query(b'I'));
            return self.flush().await;
        }
        let plan = extended::refuse_query(sqlstate, message);
        self.send_plan(plan, None).await
    }

    /// Relays server messages to the client up to ReadyForQuery. Releases the connection there if the server is
    /// outside a transaction. `in_transaction`: the connection was already pinned when this query started.
    async fn relay(&mut self, in_transaction: bool) -> Result<(), SessionError> {
        loop {
            let conn = self.checkout.as_mut().expect("relay needs a connection");
            let msg = match conn.recv().await {
                Ok(m) => m,
                Err(e) => return self.server_failed(&e).await,
            };
            if clears_statements(&msg) {
                self.statements.clear();
                conn.statements_mut().clear();
            }
            if msg.tag == b'E' && is_fatal(&msg.payload) {
                // The server is closing this connection; its text is not passed on.
                return self.server_lost().await;
            }
            self.params.on_query_reply(&msg, conn.session_mut());
            if msg.tag == b'S' {
                self.params.relay_status(&msg, &mut self.out);
                // What a client is slow to read keeps the connection, and `client_write_timeout` runs.
                if self.out.len() >= FLUSH_AT {
                    self.flush_or_drop().await?;
                }
                continue;
            }
            if msg.tag == b'W' {
                return self.refuse_copy_both(in_transaction).await;
            }
            if msg.tag == b'Z' && conn.tx_status() == b'I' {
                self.params.tell_restored(&mut self.out);
            }
            write_message(&mut self.out, msg.tag, &msg.payload);
            match msg.tag {
                b'Z' => {
                    if conn.tx_status() == b'I' {
                        return self.release_and_flush().await;
                    }
                    self.client.in_transaction();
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

    /// Adds an extended-protocol message to the batch, unless the batch already failed here or at the server: then
    /// everything up to `Sync` is skipped, and only the `Sync` is kept.
    async fn buffer(&mut self, incoming: Incoming) -> Result<(), SessionError> {
        let Incoming {
            mut msg,
            memory,
            dropped,
            full,
        } = incoming;
        if self.replies.discarding() && msg.tag != b'S' {
            return Ok(());
        }
        if dropped {
            return self.refuse_for_memory(msg.tag, full).await;
        }
        self.batch_bytes += batch_cost(&msg);
        if self.batch_bytes > MAX_BATCH_BYTES {
            self.batch = Vec::new();
            // A transaction the client believes intact cannot go on without these messages: close the session.
            self.farewell("54000", BATCH_TOO_LARGE).await;
            return Err(SessionError::Protocol("extended query batch too large"));
        }
        // A bare Sync or Flush sends the batch at once and holds nothing: never refused for memory.
        if !(matches!(msg.tag, b'S' | b'H') && msg.payload.is_empty()) {
            // What was reserved to read it counts.
            let read = memory.as_ref().map_or(0, Reservation::bytes);
            let large = memory.is_some();
            let more = memory_cost(&msg) - read;
            let more = match self.shared.reserve(self.pool.counters(), more) {
                Ok(more) => more,
                Err(full) => {
                    let tag = msg.tag;
                    drop((msg, memory));
                    return self.refuse_for_memory(tag, Some(full)).await;
                }
            };
            for memory in memory.into_iter().chain([more]) {
                Reservation::add(&mut self.batch_memory, memory);
            }
            if !large {
                msg = extended::detached(msg);
            }
        }
        self.batch.push(msg);
        Ok(())
    }

    /// The message `tag`, or a batch that ends with it, does not fit in `memory_limit`: the batch is dropped and
    /// `ERROR 53200` reported. A simple Query ends with ReadyForQuery, as any failed one, and so does a batch that ended
    /// with Sync; otherwise what follows is skipped up to `Sync`. A held connection is made to fail as well, so that its
    /// transaction is aborted. `full`: what had no room.
    async fn refuse_for_memory(&mut self, tag: u8, full: Option<Full>) -> Result<(), SessionError> {
        let events = &self.shared.events;
        events.memory_limit(self.pool.counters(), full);
        self.batch = Vec::new();
        self.batch_bytes = 0;
        self.batch_memory = None;
        if matches!(tag, b'Q' | b'S') {
            if self.checkout.is_none() {
                self.replies.synced();
            }
            return self.refuse("53200", OUT_OF_MEMORY).await;
        }
        if self.checkout.is_some() {
            let plan = extended::refuse_batch("53200", OUT_OF_MEMORY);
            return self.send_plan(plan, None).await;
        }
        self.out
            .extend_from_slice(&error_response("ERROR", "53200", OUT_OF_MEMORY));
        self.replies.start_discarding();
        self.flush().await
    }

    /// Sends the buffered batch (it ends with Sync, Flush or Query) and relays the replies.
    async fn flush_batch(&mut self) -> Result<(), SessionError> {
        // Nothing was kept: the message that ends the batch was skipped or refused.
        if self.batch.is_empty() {
            return self.flush().await;
        }
        self.batch_bytes = 0;
        // Only a connection checked out for this batch is known to have no transaction, explicit or implicit.
        let fresh = self.checkout.is_none();
        // Kept until the batch is written to the server and will not be sent again, or dropped on the way.
        let mut memory = self.batch_memory.take();
        let mut statements = Vec::new();
        let mut reqs = Vec::with_capacity(self.batch.len());
        let last = self.batch.last().expect("not empty").tag;
        let key = &self.shared.statement_key;
        let search_path = self.params.search_path();
        let search_path = search_path.map(|p| key.path(p).into_owned());
        let mut refused = None;
        for msg in std::mem::take(&mut self.batch) {
            match extended::decode(msg, &self.shared.statement_key, search_path.as_deref()) {
                Ok(mut r) => {
                    if let Some(batch) = &mut memory {
                        let more = r.effect_cost();
                        if more > 0 {
                            match self.shared.reserve(self.pool.counters(), more) {
                                Ok(more) => batch.absorb(more),
                                Err(full) => {
                                    refused = Some(full);
                                    break;
                                }
                            }
                        }
                        statements.extend(r.take_memory(batch));
                    }
                    reqs.push(r);
                }
                Err(_) => {
                    self.farewell("08P01", "invalid message from the client")
                        .await;
                    return Err(SessionError::Protocol("malformed extended query message"));
                }
            }
        }
        if refused.is_some() {
            drop((reqs, statements, memory));
            return self.refuse_for_memory(last, refused).await;
        }
        let mut unanswered = extended::unanswered_cost(&reqs);
        if reqs.len() > LONG_BATCH {
            let cache = self.shared.smallest_cache.load(Ordering::Relaxed);
            let more = extended::repreparing_cost(&reqs, &self.statements, cache);
            unanswered += more.unanswered;
            let more = match self.shared.reserve(self.pool.counters(), more.all) {
                Ok(more) => more,
                Err(full) => {
                    drop((reqs, statements, memory));
                    return self.refuse_for_memory(last, Some(full)).await;
                }
            };
            Reservation::add(&mut memory, more);
        }
        let owed = memory.as_mut().map(|m| ReplyMemory {
            statements,
            rest: m.split(unanswered),
        });
        let memory = memory.map(Arc::new);
        if self.checkout.is_none() {
            if self.replies.discarding() {
                // An earlier batch failed before reaching a server: skip to the Sync, as PostgreSQL would.
                if reqs.iter().any(Request::is_sync) {
                    self.replies.synced();
                    self.out.extend_from_slice(&ready_for_query(b'I'));
                }
                return self.flush().await;
            }
            if extended::answer_locally(&reqs, &mut self.statements, &mut self.out) {
                return self.flush().await;
            }
            if !self.checkout().await? {
                // The error stands at the first message; the rest is skipped up to Sync.
                if reqs.iter().any(Request::is_sync) {
                    self.out.extend_from_slice(&ready_for_query(b'I'));
                } else {
                    self.replies.start_discarding();
                }
                return self.flush().await;
            }
        }
        let conn = self.checkout.as_mut().expect("checked out above");
        let failed_tx = conn.tx_status() == b'E';
        let sets = self.params.tag_batch(&reqs, &self.statements);
        let may_repeat = fresh && extended::repeatable(&reqs);
        let mut plan = extended::plan(
            &reqs,
            &mut self.statements,
            conn.statements_mut(),
            failed_tx,
            may_repeat,
        );
        if let Some(mut owed) = owed {
            // One that was refused is held by its request only, besides here. What an `Execute` keeps of its `SET` is
            // bounded for each batch, not counted.
            owed.statements.retain(|s| Arc::strong_count(s) > 2);
            match &mut self.replies_memory {
                Some(held) => {
                    held.statements.append(&mut owed.statements);
                    held.rest.absorb(owed.rest);
                }
                None => self.replies_memory = Some(owed),
            }
        }
        // Here and not where a batch is sent: it may be sent twice.
        self.pool.counters().queries.add(plan.queries);
        if plan.described.is_empty() {
            plan.tag_executes(sets);
            drop(reqs);
            return self.send_plan(plan, memory).await;
        }
        plan.tag_executes(sets.iter().cloned());
        self.replies.arm(std::mem::take(&mut plan.described));
        self.retry = Some(Retry {
            reqs,
            sets,
            memory: memory.clone(),
            start: self.out.len(),
            stale: None,
        });
        self.send_plan(plan, memory).await?;
        match self.retry.take() {
            Some(retry) => self.send_again(retry).await,
            None => Ok(()),
        }
    }

    /// The batch being answered will not be sent again.
    fn end_retry(&mut self) {
        self.replies.disarm();
        self.retry = None;
    }

    /// The first send of the batch failed on a stale statement and was answered to ReadyForQuery: closes the statement
    /// on the server and sends the batch once more on the same connection, this time without a way back. If that
    /// cannot be done the client gets the error.
    async fn send_again(&mut self, retry: Retry) -> Result<(), SessionError> {
        let Retry {
            reqs,
            sets,
            memory,
            start,
            stale,
        } = retry;
        let Some(Stale {
            statement,
            error,
            at,
            ready: Some(ready),
        }) = stale
        else {
            return self.desync().await;
        };
        let idle = ready.payload.first() == Some(&b'I');
        if !idle || !self.close_statement(statement).await? {
            drop((reqs, memory));
            return self.give_up(error, at, ready).await;
        }
        let conn = self.checkout.as_mut().expect("a retry needs a connection");
        let server = conn.statements_mut();
        server.remove(statement);
        if self.replies.rewind(&mut self.statements, server).is_err() {
            return self.desync().await;
        }
        // The first send's replies go; notices and parameter values that came after them stay.
        let later = self.out.split_off(at);
        self.out.truncate(start);
        self.out.unsplit(later);
        let mut plan = extended::plan(
            &reqs,
            &mut self.statements,
            conn.statements_mut(),
            false,
            false,
        );
        plan.tag_executes(sets);
        drop(reqs);
        self.pool.counters().reprepared.inc();
        self.send_plan(plan, memory).await
    }

    /// Closes a server-side statement between two batches. Returns false if the server answered with an error.
    async fn close_statement(&mut self, statement: StatementId) -> Result<bool, SessionError> {
        let mut target = vec![b'S'];
        target.extend_from_slice(statement.server_name().as_bytes());
        target.push(0);
        let mut close = BytesMut::new();
        write_message(&mut close, b'C', &target);
        write_message(&mut close, b'S', &[]);
        let conn = self.checkout.as_mut().expect("a retry needs a connection");
        if conn.send(&close).await.is_err() {
            return self.server_lost().await.map(|()| false);
        }
        let mut closed = false;
        loop {
            let msg = match conn.recv().await {
                Ok(m) => m,
                Err(e) => return self.server_failed(&e).await.map(|()| false),
            };
            match msg.tag {
                b'3' => closed = true,
                b'E' if is_fatal(&msg.payload) => {
                    return self.server_lost().await.map(|()| false);
                }
                b'E' => closed = false,
                b'S' => self.params.relay_status(&msg, &mut self.out),
                b'N' | b'A' => write_message(&mut self.out, msg.tag, &msg.payload),
                b'Z' if conn.tx_status() == b'I' => return Ok(closed),
                _ => return self.desync().await.map(|()| false),
            }
        }
    }

    /// The batch cannot be sent again: the client gets the withheld `error` in its place, as if no second send had
    /// been considered, and the connection is closed when its transaction ends.
    async fn give_up(
        &mut self,
        error: Message,
        at: usize,
        ready: Message,
    ) -> Result<(), SessionError> {
        self.replies.disarm();
        self.poisoned = true;
        let later = self.out.split_off(at);
        write_message(&mut self.out, error.tag, &error.payload);
        self.out.unsplit(later);
        let conn = self.checkout.as_mut().expect("a retry needs a connection");
        self.params
            .on_batch_reply(&error, conn.session_mut(), &self.replies);
        self.on_server(ready).await.map(drop)
    }

    /// Sends a planned batch on the held connection and relays the replies. `memory`: the budget held by the client
    /// messages in the plan.
    async fn send_plan(
        &mut self,
        plan: Plan,
        memory: Option<Arc<Reservation>>,
    ) -> Result<(), SessionError> {
        let conn = self.checkout.as_mut().expect("a plan needs a connection");
        self.unsynced = true;
        self.replies.push(plan.slots);
        self.replies
            .advance(&mut self.out, &mut self.statements, conn.statements_mut());
        self.exchange(plan.out, memory).await
    }

    /// Writes `batch` to the server while relaying its replies, then relays the rest of them. If the batch failed on a
    /// stale statement and may be sent again, returns at its ReadyForQuery with `retry` still set.
    async fn exchange(
        &mut self,
        batch: Outgoing,
        memory: Option<Arc<Reservation>>,
    ) -> Result<(), SessionError> {
        let mut pos = WritePos::default();
        let mut client_copy = false;
        // A ReadyForQuery that releases the connection can only follow the last byte, but stop if it did.
        while let Some(conn) = self.checkout.as_mut() {
            match conn.send_or_recv(&batch, &mut pos).await {
                Ok(Some(msg)) => client_copy |= self.on_server(msg).await?,
                Ok(None) => break,
                Err(e) => return self.server_failed(&e).await,
            }
        }
        // Written: the client's messages are freed now, however long the replies take.
        drop(batch);
        drop(memory);
        loop {
            if client_copy {
                client_copy = false;
                self.copy_in().await?;
            }
            if let Some(Retry {
                stale: Some(Stale { ready: Some(_), .. }),
                ..
            }) = &self.retry
            {
                return Ok(());
            }
            // The server sends nothing more before the client's next Sync or Flush (after a COPY fed by the client).
            if !self.replies.awaiting() {
                if self.replies.is_empty() {
                    self.answered();
                }
                return self.flush_or_drop().await;
            }
            let Some(conn) = self.checkout.as_mut() else {
                return self.desync().await;
            };
            let msg = match conn.recv().await {
                Ok(m) => m,
                Err(e) => return self.server_failed(&e).await,
            };
            client_copy |= self.on_server(msg).await?;
        }
    }

    /// Passes one server message through the reply slots, unless it belongs to a batch that is to be sent again. Returns
    /// whether COPY data must now come from the client.
    async fn on_server(&mut self, msg: Message) -> Result<bool, SessionError> {
        if msg.tag == b'E' && is_fatal(&msg.payload) {
            return self.server_lost().await.map(|()| false);
        }
        if msg.tag == b'S' {
            // As for a simple Query; the reply slots let ParameterStatus through anywhere. It is not part of the
            // batch's replies, so the client must get it even if they are taken back.
            if self.retry.as_ref().is_some_and(|r| r.stale.is_none()) {
                self.end_retry();
            }
            self.params.relay_status(&msg, &mut self.out);
            // Not between a batch's failure and its second send.
            if self.out.len() >= FLUSH_AT && self.retry.is_none() {
                self.flush_or_drop().await?;
            }
            return Ok(false);
        }
        if let Some(stale) = self.retry.as_mut().and_then(|r| r.stale.as_mut()) {
            // The failed batch runs out: nothing but its ReadyForQuery is left.
            match msg.tag {
                b'N' | b'A' => write_message(&mut self.out, msg.tag, &msg.payload),
                b'Z' if stale.ready.is_none() => stale.ready = Some(msg),
                _ => return self.desync().await.map(|()| false),
            }
            return Ok(false);
        }
        let conn = self.checkout.as_mut().expect("a reply needs a connection");
        if let Some(retry) = &mut self.retry {
            let server = conn.statements_mut();
            if let Some(statement) = self.replies.stale(&msg, &mut self.statements, server) {
                self.pool.counters().stale_statements.inc();
                retry.stale = Some(Stale {
                    statement,
                    error: msg,
                    at: self.out.len(),
                    ready: None,
                });
                return Ok(false);
            }
        }
        if clears_statements(&msg) {
            self.statements.clear();
            conn.statements_mut().clear();
        }
        self.params
            .on_batch_reply(&msg, conn.session_mut(), &self.replies);
        if msg.tag == b'Z' && conn.tx_status() == b'I' {
            self.params.tell_restored(&mut self.out);
        }
        let event = self.replies.on_server(
            &msg,
            &mut self.out,
            &mut self.statements,
            conn.statements_mut(),
        );
        if self.replies.take_poisoned() {
            self.poisoned = true;
        }
        if self.replies.take_stale_reported() {
            self.pool.counters().stale_statements.inc();
        }
        if !self.replies.armed() {
            self.retry = None;
        }
        match event {
            Err(_) => self.desync().await.map(|()| false),
            Ok(Event::Relayed) => {
                if self.out.len() >= FLUSH_AT || matches!(msg.tag, b'N' | b'A') {
                    self.flush_or_drop().await?;
                }
                Ok(false)
            }
            Ok(Event::CopyIn) => {
                self.flush_or_drop().await?;
                match self.replies.copy_in_started() {
                    Ok(from_client) => Ok(from_client),
                    Err(_) => {
                        self.drop_connection();
                        self.farewell("08P01", "unexpected message during COPY")
                            .await;
                        Err(SessionError::Protocol("unexpected message during COPY"))
                    }
                }
            }
            // The client may be inside a batch it believes intact: close the session.
            Ok(Event::CopyBoth) => self.refuse_copy_both(true).await.map(|()| false),
            Ok(Event::Ready(_)) => {
                self.unsynced = false;
                if !self.replies.is_empty() {
                    return self.desync().await.map(|()| false);
                }
                let idle = conn.tx_status() == b'I';
                self.answered();
                if idle {
                    self.release_and_flush().await?;
                } else {
                    self.client.in_transaction();
                    self.flush_or_drop().await?;
                }
                Ok(false)
            }
        }
    }

    /// Nothing is owed any more for what was sent. Whether the server skips to the next `Sync` stays known.
    fn answered(&mut self) {
        self.replies.free();
        self.replies_memory = None;
    }

    /// The server sent a reply the batch does not allow: the connection is out of step and is closed.
    async fn desync(&mut self) -> Result<(), SessionError> {
        self.lose_server("unexpected_reply", SERVER_LOST).await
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

    /// COPY FROM STDIN: forwards CopyData until CopyDone or CopyFail. The server sends nothing in between. The boundaries
    /// of CopyData mean nothing to it, so a large one is passed on in pieces as they come, and none is held whole.
    async fn copy_in(&mut self) -> Result<(), SessionError> {
        let admit = |tag, _| match tag {
            b'd' => Admission::Pieces,
            _ => Admission::Drop(None),
        };
        loop {
            let silence = self.shared.config().node.idle_in_transaction_timeout;
            let read = self
                .reader
                .read_within(&mut self.stream, MAX_MESSAGE_LEN, silence, admit)
                .await;
            let read = match read {
                Ok(read) => read,
                Err(late) => {
                    // In the middle of a COPY the connection cannot be reused: closed, which also aborts the COPY.
                    self.drop_connection();
                    let silent = (IDLE_IN_TRANSACTION, IDLE_IN_TRANSACTION_TIMEOUT);
                    let (message, setting) = why_late(late, silent);
                    self.farewell("25P03", message).await;
                    return Err(SessionError::ClientTimeout(setting));
                }
            };
            let first = match read {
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
            while let Some(Incoming {
                msg: m, dropped, ..
            }) = msg.take()
            {
                match m.tag {
                    // The COPY ends as the client wants, or with an error it gets, but not with this message.
                    b'c' | b'f' if dropped => {
                        let why = [COPY_END_TOO_LONG.as_bytes(), &[0]].concat();
                        write_message(&mut batch, b'f', &why);
                        done = true;
                        break;
                    }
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
                    msg = match self.reader.try_incoming(MAX_MESSAGE_LEN, admit) {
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
        self.shared
            .events
            .server_lost(self.pool.counters(), "copy_both");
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
        self.poisoned = false;
        self.params.forget_transaction();
        if let Some(c) = self.end_transaction() {
            // Closed, so no one else can get this backend: no need to wait for cancels in flight.
            drop(self.shared.cancels.unlink(self.cancel_pid));
            c.discard();
            self.client.idle(Instant::now());
        }
    }

    /// Ends a cycle that left the connection idle. A connection that needs no reset goes back to its pool whether or not
    /// the client takes its reply, so one that does not read never holds it, and the reply is written whether or not the
    /// connection can go back yet: a cancel in flight to it may take a while. A dirty one is reset only once the client has
    /// its reply (ParameterStatus included), and that flush is bounded by [`RESET_FLUSH_TIMEOUT`], or by
    /// `client_write_timeout` if that is shorter: if it fails or expires the client is closed, and the connection is
    /// still reset and returned. Either way the reply, with the ParameterStatus values told, is already in the
    /// client's output buffer.
    async fn release_and_flush(&mut self) -> Result<(), SessionError> {
        let dirty = self.checkout.as_mut().is_some_and(|conn| {
            conn.compare_session();
            conn.session().is_dirty()
        });
        if !dirty {
            let released = self.release();
            return tokio::join!(released, self.flush()).1;
        }
        // Not `flush`: its timeout would close the connection, whose reply is read to the end here.
        let limit = RESET_FLUSH_TIMEOUT.min(self.shared.config().node.client_write_timeout);
        let flushed = match tokio::time::timeout(limit, self.write_out(None, "")).await {
            Ok(r) => r,
            Err(_) => Err(SessionError::ClientTimeout(CLIENT_WRITE_TIMEOUT)),
        };
        self.release().await;
        flushed
    }

    /// Returns the held connection to its pool at the end of a transaction (see [`put_back`]) once the client's cancels
    /// in flight to it have completed, or closes it if they do not within 2 s or if its prepared statements are out of
    /// step with the proxy's record or went stale.
    ///
    /// The session no longer has the connection when this returns; the future does the rest.
    fn release(&mut self) -> impl Future<Output = ()> + Send + use<S, C> {
        let held = self.end_transaction().map(|conn| {
            let poisoned = std::mem::take(&mut self.poisoned);
            if poisoned {
                self.shared
                    .events
                    .server_lost(self.pool.counters(), "statements_changed");
            }
            (conn, self.shared.cancels.unlink(self.cancel_pid), poisoned)
        });
        let client = self.client.clone();
        async move {
            let Some((conn, unlinked, poisoned)) = held else {
                return;
            };
            if !poisoned && unlinked.settled().await {
                client.idle(put_back(conn).await);
                return;
            }
            // If not poisoned, a cancel of this client may still land on it: nobody else may get it.
            conn.discard();
            client.idle(Instant::now());
        }
    }

    async fn server_lost(&mut self) -> Result<(), SessionError> {
        self.lose_server("connection_failed", SERVER_LOST).await
    }

    /// Reading from the held connection failed, or a batch could not be written to it.
    async fn server_failed(&mut self, e: &ServerError) -> Result<(), SessionError> {
        match e {
            ServerError::ReplyTooLarge => {
                self.lose_server("reply_too_large", REPLY_TOO_LARGE).await
            }
            _ => self.server_lost().await,
        }
    }

    /// Closes the held connection for `reason`; the client gets FATAL with `message` and its session ends.
    async fn lose_server(
        &mut self,
        reason: &'static str,
        message: &str,
    ) -> Result<(), SessionError> {
        self.shared.events.server_lost(self.pool.counters(), reason);
        self.drop_connection();
        self.farewell("08006", message).await;
        Err(SessionError::Server("the server connection was lost"))
    }

    /// The client is gone (Terminate, EOF or an error). Its cancels in flight are waited for as in [`Self::release`].
    /// A connection still in a transaction is rolled back and returned only if that brings it back to idle; otherwise
    /// it is closed.
    async fn end(&mut self) {
        let Some(mut conn) = self.end_transaction() else {
            return;
        };
        self.params.abandon(conn.session_mut());
        let unlinked = self.shared.cancels.unlink(self.cancel_pid);
        if std::mem::take(&mut self.poisoned) {
            self.shared
                .events
                .server_lost(self.pool.counters(), "statements_changed");
            conn.discard();
            return;
        }
        if !unlinked.settled().await {
            conn.discard();
            return;
        }
        if self.unsynced {
            // Extended-protocol messages ran without a Sync: their implicit transaction is still open (a Sync now
            // would commit it). ROLLBACK aborts it; after an error the server only listens for Sync, which then
            // ends the already failed transaction.
            let discarding = self.replies.discarding();
            let settled = tokio::time::timeout(ROLLBACK_TIMEOUT, async {
                if discarding {
                    sync(&mut conn).await
                } else {
                    conn.simple("ROLLBACK").await
                }
            })
            .await;
            if !matches!(settled, Ok(Ok(()))) {
                conn.discard();
                return;
            }
        }
        if conn.tx_status() == b'I' {
            self.client.idle(put_back(conn).await);
            return;
        }
        match tokio::time::timeout(ROLLBACK_TIMEOUT, conn.simple("ROLLBACK")).await {
            Ok(Ok(())) if conn.tx_status() == b'I' => self.client.idle(put_back(conn).await),
            _ => conn.discard(),
        }
    }
}

/// Runs a write to the client for at most `limit` (`None`: no limit), which `setting` configures.
async fn within(
    limit: Option<Duration>,
    setting: &'static str,
    write: impl Future<Output = std::io::Result<()>>,
) -> Result<(), SessionError> {
    match limit {
        None => Ok(write.await?),
        Some(limit) => match tokio::time::timeout(limit, write).await {
            Ok(r) => Ok(r?),
            Err(_) => Err(SessionError::ClientTimeout(setting)),
        },
    }
}

/// The parameters the server has reported on `conn`.
fn reported(conn: &ServerConn) -> Vec<(String, String)> {
    let params = conn.params.iter();
    params.map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Records the parameters `conn` was opened with for the clients of its pool that log in next. To be called at each
/// checkout, before anything is run on it.
fn note_params<C: Connector<Conn = ServerConn>>(pool: &Pool<C>, conn: &Checkout<C>) {
    pool.note_params(conn.target(), conn.created_at, || conn.params.clone());
}

/// Brings `conn` to the client's session parameters: [`SessionParams::diff_sql`] as one simple query whose replies
/// are read and dropped (ParameterStatus values stay recorded on the connection).
async fn replay(params: &SessionParams, conn: &mut ServerConn) -> Result<(), ServerError> {
    if let Some(sql) = params.diff_sql(conn.session()) {
        conn.simple(&sql).await?;
        params.replayed(conn.session_mut());
    }
    Ok(())
}

/// Returns an idle connection to its pool, the only way back for one that anything was run on. One whose session
/// parameters the proxy lost track of (dirty), or whose reported values are not those of its record, runs
/// [`RESET_SESSION`] first, in one round trip, and is closed if that fails. Returns when it was given back.
async fn put_back<C: Connector<Conn = ServerConn>>(mut conn: Checkout<C>) -> Instant {
    conn.compare_session();
    if conn.session().is_dirty() {
        match tokio::time::timeout(ROLLBACK_TIMEOUT, conn.simple(RESET_SESSION)).await {
            Ok(Ok(())) if conn.tx_status() == b'I' => conn.session_mut().clear(),
            _ => {
                conn.discard();
                return Instant::now();
            }
        }
    }
    let target = conn.target();
    if let Some((at, value)) = conn.take_standby_report() {
        let value = value.to_string();
        conn.pool().note_standby(target, at, &value);
    }
    conn.release()
}

/// What the client is told and the setting that ended its session: `silent` if it was that.
fn why_late(late: Late, silent: (&'static str, &'static str)) -> (&'static str, &'static str) {
    match late {
        Late::Silent => silent,
        Late::Message => (MESSAGE_LATE, MESSAGE_ARRIVAL),
    }
}

/// What a buffered extended-protocol message counts against [`MAX_BATCH_BYTES`]: its size on the wire plus
/// [`MESSAGE_OVERHEAD`]. What it counts against `memory_limit` is [`memory_cost`].
fn batch_cost(msg: &Message) -> usize {
    5 + msg.payload.len() + MESSAGE_OVERHEAD
}

/// Sends Sync and reads up to ReadyForQuery.
async fn sync(conn: &mut ServerConn) -> Result<(), ServerError> {
    let mut out = BytesMut::new();
    write_message(&mut out, b'S', &[]);
    conn.send(&out).await?;
    while conn.recv().await?.tag != b'Z' {}
    Ok(())
}

/// CommandComplete of a statement after which the server has no prepared statements left.
fn clears_statements(msg: &Message) -> bool {
    msg.tag == b'C' && matches!(&msg.payload[..], b"DISCARD ALL\0" | b"DEALLOCATE ALL\0")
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
    use std::sync::Mutex;

    use tokio::io::DuplexStream;
    use tokio::net::TcpListener;

    use crate::auth::ScramClient;
    use crate::config::{NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls};
    use crate::connector::UpstreamConnector;
    use crate::protocol::{command_complete, read_message, read_startup};
    use crate::secret::Secret;
    use crate::session::statements::STATEMENT_OVERHEAD;
    use crate::stats::{ClientState, PoolSnapshot, ServerState, Snapshot};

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
            admin: None,
            http: None,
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
        let proof = login_until_proof(c).await;
        send(c, b'p', &proof).await;
        loop {
            if recv(c).await.tag == b'Z' {
                return;
            }
        }
    }

    /// Logs in up to the server's challenge; returns the client-final message that answers it.
    async fn login_until_proof(c: &mut DuplexStream) -> Vec<u8> {
        login_until_proof_of(c, "pw", "").await
    }

    /// `params`: more of the startup packet, as `name NUL value NUL`.
    async fn login_until_proof_of(c: &mut DuplexStream, password: &str, params: &str) -> Vec<u8> {
        let mut body = 196_608u32.to_be_bytes().to_vec();
        body.extend_from_slice(b"user\0u\0database\0d\0");
        body.extend_from_slice(params.as_bytes());
        body.push(0);
        let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        packet.extend_from_slice(&body);
        c.write_all(&packet).await.unwrap();
        assert_eq!(recv(c).await.tag, b'R');
        let mut scram = ScramClient::new(&Secret::new(password.into()));
        let first = scram.client_first();
        let mut p = b"SCRAM-SHA-256\0".to_vec();
        p.extend_from_slice(&(first.len() as i32).to_be_bytes());
        p.extend_from_slice(&first);
        send(c, b'p', &p).await;
        let m = recv(c).await;
        scram.handle_server_first(&m.payload[4..]).unwrap()
    }

    #[tokio::test]
    async fn copy_both_is_refused_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(copy_both_server(listener));
        let cfg = Arc::new(config(port));
        let shared = Arc::new(Shared::new(cfg, UpstreamConnector).await.unwrap());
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
            shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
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

    /// Sockets admitted at the same moment never exceed the cap, and every place comes back.
    #[tokio::test]
    async fn admit_grants_exactly_the_cap_under_contention() {
        const CAP: usize = 7;
        const THREADS: usize = 16;
        let cfg = Arc::new(config(1));
        let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
        // Below the validated minimum, so that the threads crowd the last places.
        let few = |c: &mut Config| c.node.max_unauthenticated = CAP;
        shared.registry.force_config(few);
        for _ in 0..100 {
            let start = std::sync::Barrier::new(THREADS);
            let guards: Vec<Unauthenticated> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            (0..CAP)
                                .filter_map(|_| shared.admit("127.0.0.1:1".parse().unwrap()))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                threads
                    .into_iter()
                    .flat_map(|t| t.join().unwrap())
                    .collect()
            });
            assert_eq!(guards.len(), CAP);
            assert_eq!(shared.unauthenticated(), CAP);
            drop(guards);
            assert_eq!(shared.unauthenticated(), 0);
        }
    }

    /// A scripted PostgreSQL for the extended protocol: trust login; `Parse`, `Bind` and `Close` succeed; an
    /// `Execute` of the proxy's probe portal fails and everything up to `Sync` is skipped; `BEGIN` opens a
    /// transaction, which a failure aborts and `ROLLBACK` ends; a `SET` of a parameter of class `refused` fails.
    async fn extended_server(listener: TcpListener) {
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
                let (mut status, mut skipping) = (b'I', false);
                while let Ok(m) = read_message(&mut s, &mut buf).await {
                    let mut r = BytesMut::new();
                    match m.tag {
                        b'Q' if m.payload.starts_with(b"SET refused.") => {
                            r.extend_from_slice(&error_response("ERROR", "42704", "no such"));
                            r.extend_from_slice(&ready_for_query(status));
                        }
                        b'Q' => {
                            status = if m.payload.starts_with(b"BEGIN") {
                                b'T'
                            } else {
                                b'I'
                            };
                            r.extend_from_slice(&command_complete("OK"));
                            r.extend_from_slice(&ready_for_query(status));
                        }
                        b'S' => {
                            skipping = false;
                            r.extend_from_slice(&ready_for_query(status));
                        }
                        _ if skipping => {}
                        b'P' => write_message(&mut r, b'1', &[]),
                        b'C' => write_message(&mut r, b'3', &[]),
                        b'E' => {
                            skipping = true;
                            if status == b'T' {
                                status = b'E';
                            }
                            r.extend_from_slice(&error_response("ERROR", "34000", "no portal"));
                        }
                        _ => {}
                    }
                    if s.write_all(&r).await.is_err() {
                        break;
                    }
                }
            });
        }
    }

    /// The budget of the memory tests: far below the validated minimum, so that a few KiB fill it.
    const LIMIT: usize = 2 * SHARE;
    /// What one pool may have of it.
    const SHARE: usize = 16 * 1024;

    async fn memory_setup() -> Arc<Shared<UpstreamConnector>> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(extended_server(listener));
        let cfg = Arc::new(config(port));
        let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
        let little = |c: &mut Config| c.node.memory_limit = LIMIT;
        shared.registry.force_config(little);
        Arc::new(shared)
    }

    async fn logged_in(
        shared: &Arc<Shared<UpstreamConnector>>,
    ) -> (
        DuplexStream,
        tokio::task::JoinHandle<Result<(), SessionError>>,
    ) {
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        let session = tokio::spawn(serve_client(
            server_side,
            "127.0.0.1:1".parse().unwrap(),
            shared.clone(),
            shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
        ));
        login(&mut c).await;
        (c, session)
    }

    /// A `Parse` of `len` bytes of text.
    fn parse_payload(name: &str, len: usize) -> Vec<u8> {
        let mut p = name.as_bytes().to_vec();
        p.push(0);
        p.extend_from_slice(&vec![b'x'; len]);
        p.extend_from_slice(&[0, 0, 0]);
        p
    }

    async fn used_becomes(shared: &Shared<UpstreamConnector>, done: impl Fn(usize) -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !done(shared.memory_used()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("memory used stayed at {}", shared.memory_used()));
    }

    /// The tags of the messages up to ReadyForQuery, its status appended.
    async fn until_ready(c: &mut DuplexStream) -> String {
        let mut tags = String::new();
        loop {
            let m = recv(c).await;
            tags.push(m.tag as char);
            if m.tag == b'Z' {
                tags.push(m.payload[0] as char);
                return tags;
            }
        }
    }

    async fn expect_refusal(c: &mut DuplexStream) {
        let m = recv(c).await;
        assert_eq!(error_of(&m), ("ERROR".into(), "53200".into()));
        let text = b"Mout of memory: the proxy's memory_limit is reached\0";
        assert!(m.payload.windows(text.len()).any(|w| w == text), "{m:?}");
    }

    #[tokio::test]
    async fn a_batch_is_reserved_until_it_is_sent() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'P', &parse_payload("", 1000)).await;
        used_becomes(&shared, |n| n > 1000).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        assert_eq!(shared.memory_used(), 0);
    }

    #[tokio::test]
    async fn a_client_that_leaves_returns_its_reservations() {
        let shared = memory_setup().await;
        let (mut c, session) = logged_in(&shared).await;
        send(&mut c, b'P', &parse_payload("s", 1000)).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        let stored = shared.memory_used();
        assert!((1000..2000).contains(&stored), "{stored}");
        send(&mut c, b'P', &parse_payload("", 1000)).await;
        used_becomes(&shared, |n| n > stored + 1000).await;
        drop(c);
        let _ = session.await.unwrap();
        assert_eq!(shared.memory_used(), 0);
    }

    #[tokio::test]
    async fn closed_and_deallocated_statements_return_their_bytes() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        for name in ["a", "b", "c"] {
            send(&mut c, b'P', &parse_payload(name, 1000)).await;
        }
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "111ZI");
        let three = shared.memory_used();
        send(&mut c, b'C', b"Sa\0").await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "3ZI");
        assert_eq!(shared.memory_used(), three / 3 * 2);
        send(&mut c, b'Q', b"DEALLOCATE b\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
        assert_eq!(shared.memory_used(), three / 3);
        send(&mut c, b'Q', b"DEALLOCATE ALL\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
        assert_eq!(shared.memory_used(), 0);
    }

    /// Outside a transaction: the batch is dropped, its remaining messages are skipped without being buffered, and
    /// the client goes on. Another client keeps what it holds.
    #[tokio::test]
    async fn a_batch_over_the_limit_is_refused_and_the_client_goes_on() {
        let shared = memory_setup().await;
        let (mut other, _o) = logged_in(&shared).await;
        send(&mut other, b'P', &parse_payload("", 6000)).await;
        used_becomes(&shared, |n| n > 6000).await;
        let held = shared.memory_used();

        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'P', &parse_payload("", 1000)).await;
        send(&mut c, b'P', &parse_payload("", 4000)).await;
        expect_refusal(&mut c).await;
        assert_eq!(shared.memory_used(), held);
        send(&mut c, b'P', &parse_payload("", 500)).await;
        send(&mut c, b'H', b"").await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "ZI");
        assert_eq!(shared.memory_used(), held);
        send(&mut c, b'P', &parse_payload("", 500)).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");

        send(&mut other, b'S', b"").await;
        assert_eq!(until_ready(&mut other).await, "1ZI");
        assert_eq!(shared.memory_used(), 0);
    }

    /// A simple Query that does not fit in a batch is answered like a failed query: no `Sync` is needed.
    #[tokio::test]
    async fn a_query_over_the_limit_ends_with_ready_for_query() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'P', &parse_payload("", 1000)).await;
        send(&mut c, b'Q', &[b'x'; LIMIT]).await;
        expect_refusal(&mut c).await;
        assert_eq!(until_ready(&mut c).await, "ZI");
        assert_eq!(shared.memory_used(), 0);
    }

    /// Inside a transaction the server fails too, so the transaction is aborted as by any error.
    #[tokio::test]
    async fn a_refusal_in_a_transaction_aborts_it() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut c).await, "CZT");
        send(&mut c, b'P', &parse_payload("", LIMIT)).await;
        expect_refusal(&mut c).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "ZE");
        send(&mut c, b'Q', b"ROLLBACK\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
        assert_eq!(shared.memory_used(), 0);
    }

    /// The refusal of a Query inside a transaction leaves no batch open behind it: a FunctionCall next is refused
    /// with a plain error, not as part of a batch.
    #[tokio::test]
    async fn a_query_refused_in_a_transaction_closes_the_batch() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut c).await, "CZT");
        send(&mut c, b'P', &parse_payload("", 1000)).await;
        send(&mut c, b'Q', &[b'x'; LIMIT]).await;
        expect_refusal(&mut c).await;
        assert_eq!(until_ready(&mut c).await, "ZE");
        send(&mut c, b'F', b"").await;
        assert_eq!(
            error_of(&recv(&mut c).await),
            ("ERROR".into(), "0A000".into())
        );
        assert_eq!(until_ready(&mut c).await, "ZE");
    }

    /// The bytes of a statement pass from its batch to the store: it needs them once.
    #[tokio::test]
    async fn a_statement_is_counted_once() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        const LEN: usize = SHARE - 1300;
        send(&mut c, b'P', &parse_payload("big", LEN)).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        // Name, text with its NUL, and the number of parameters.
        assert_eq!(shared.memory_used(), 3 + LEN + 3 + STATEMENT_OVERHEAD);
        send(&mut c, b'P', &parse_payload("more", 200)).await;
        expect_refusal(&mut c).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "ZI");
        send(&mut c, b'C', b"Sbig\0").await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "3ZI");
        assert_eq!(shared.memory_used(), 0);
    }

    /// Starts a message whose body is `len` bytes long.
    async fn send_header(c: &mut DuplexStream, tag: u8, len: usize) {
        let mut header = vec![tag];
        header.extend_from_slice(&(len as u32 + 4).to_be_bytes());
        c.write_all(&header).await.unwrap();
    }

    /// The bytes of a large message are reserved before they come, and once: until the query is written to the server,
    /// or the statement is gone.
    #[tokio::test]
    async fn a_large_message_is_reserved_from_its_header() {
        const LEN: usize = 100_000;
        let shared = memory_setup().await;
        let more = |c: &mut Config| c.node.memory_limit = 2 * (LEN + 1500);
        shared.registry.force_config(more);
        let (mut c, _session) = logged_in(&shared).await;
        send_header(&mut c, b'Q', LEN).await;
        used_becomes(&shared, |n| n == LEN + 5).await;
        // Another client gets nothing of that size meanwhile.
        let (mut other, _other) = logged_in(&shared).await;
        send(&mut other, b'Q', &[b'x'; LEN]).await;
        expect_refusal(&mut other).await;
        assert_eq!(until_ready(&mut other).await, "ZI");
        c.write_all(&[b'x'; LEN]).await.unwrap();
        assert_eq!(until_ready(&mut c).await, "CZI");
        assert_eq!(shared.memory_used(), 0);

        let parse = parse_payload("big", LEN - 7);
        assert_eq!(parse.len(), LEN);
        send_header(&mut c, b'P', LEN).await;
        used_becomes(&shared, |n| n == LEN + 5).await;
        c.write_all(&parse).await.unwrap();
        used_becomes(&shared, |n| n > LEN + 5).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        // Its text and name without their NUL, and what it takes to keep it.
        assert_eq!(shared.memory_used(), LEN - 1 + STATEMENT_OVERHEAD);
        send(&mut c, b'C', b"Sbig\0").await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "3ZI");
        assert_eq!(shared.memory_used(), 0);

        // A client that leaves in the middle.
        send_header(&mut c, b'P', LEN).await;
        used_becomes(&shared, |n| n > 0).await;
        drop(c);
        used_becomes(&shared, |n| n == 0).await;
    }

    /// What there is no room for is read to its end and answered like any message that fails.
    #[tokio::test]
    async fn a_large_message_that_does_not_fit_fails_like_any_other() {
        const LEN: usize = 200_000;
        let shared = memory_setup().await;
        let refusals = || shared.stats.memory_refusals.get();
        let (mut c, _session) = logged_in(&shared).await;
        let big = [b'x'; LEN];
        send(&mut c, b'Q', &big).await;
        expect_refusal(&mut c).await;
        assert_eq!(until_ready(&mut c).await, "ZI");

        // In a batch: what follows up to Sync is skipped, and no matter how large, not counted.
        send(&mut c, b'P', &parse_payload("", 100)).await;
        send(&mut c, b'P', &parse_payload("", LEN)).await;
        expect_refusal(&mut c).await;
        assert_eq!(refusals(), 2);
        assert_eq!(shared.memory_used(), 0);
        for tag in *b"PBQd" {
            send(&mut c, tag, &big).await;
        }
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "ZI");
        assert_eq!(refusals(), 2);
        // Outside a COPY its data is ignored, as ever.
        send(&mut c, b'd', &big).await;
        send(&mut c, b'Q', b"select 1\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
        assert_eq!(refusals(), 2);

        for (tag, sync) in [(b'Q', false), (b'P', true), (b'S', false)] {
            send(&mut c, b'Q', b"BEGIN\0").await;
            assert_eq!(until_ready(&mut c).await, "CZT");
            send(&mut c, tag, &big).await;
            expect_refusal(&mut c).await;
            if sync {
                send(&mut c, b'S', b"").await;
            }
            assert_eq!(until_ready(&mut c).await, "ZE", "{}", tag as char);
            send(&mut c, b'Q', b"ROLLBACK\0").await;
            assert_eq!(until_ready(&mut c).await, "CZI");
        }
        assert_eq!(shared.memory_used(), 0);
    }

    /// A long batch can make the proxy send the text of a statement again at each message. That has to fit as well.
    #[tokio::test]
    async fn a_batch_that_may_prepare_statements_over_and_over_is_counted() {
        const BINDS: usize = LONG_BATCH + 1;
        let shared = memory_setup().await;
        // Enough for the messages, not for a statement prepared at each.
        let some = |c: &mut Config| c.node.memory_limit = 1000 * BINDS;
        shared.registry.force_config(some);
        shared.smallest_cache.store(1, Ordering::Relaxed);
        let (mut c, _session) = logged_in(&shared).await;
        // Two texts, or it would be one statement.
        for (name, len) in [("0", 1000), ("1", 1001)] {
            send(&mut c, b'P', &parse_payload(name, len)).await;
        }
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "11ZI");
        let stored = shared.memory_used();
        let statuses = [(false, b'S'), (false, b'H'), (true, b'S'), (true, b'H')];
        for (in_transaction, last) in statuses {
            if in_transaction {
                send(&mut c, b'Q', b"BEGIN\0").await;
                assert_eq!(until_ready(&mut c).await, "CZT");
            }
            for i in 0..BINDS {
                let bind = [&b"\0"[..], &[b'0' + (i % 2) as u8], &[0; 7]].concat();
                send(&mut c, b'B', &bind).await;
            }
            send(&mut c, last, b"").await;
            expect_refusal(&mut c).await;
            if last == b'H' {
                send(&mut c, b'S', b"").await;
            }
            let end = if in_transaction { "ZE" } else { "ZI" };
            assert_eq!(until_ready(&mut c).await, end);
            if in_transaction {
                send(&mut c, b'Q', b"ROLLBACK\0").await;
                assert_eq!(until_ready(&mut c).await, "CZI");
            }
            assert_eq!(shared.memory_used(), stored);
        }
    }

    /// Connections opened before a reload keep their size, so the smallest there has been counts.
    #[tokio::test]
    async fn the_smallest_statement_cache_is_remembered() {
        let shared = memory_setup().await;
        let smallest = || shared.smallest_cache.load(Ordering::Relaxed);
        assert_eq!(smallest(), NodeConfig::default().prepared_cache_size);
        for size in [5, 300] {
            let mut new = (*shared.config()).clone();
            new.node.memory_limit = 64 * 1024 * 1024;
            new.node.prepared_cache_size = size;
            shared.reload(new).await.unwrap();
            assert_eq!(smallest(), 5);
        }
    }

    /// A client that announces a long message and does not send it is cut, and what it had is given back, whether the
    /// message was admitted or refused, and however long it may be silent.
    #[tokio::test]
    async fn a_client_that_does_not_send_what_it_announced_is_cut() {
        const LEN: usize = 100_000;
        for (in_transaction, fits) in [(false, true), (false, false), (true, true)] {
            let shared = memory_setup().await;
            shared.registry.force_config(|c| {
                c.node.client_idle_timeout = None;
                c.node.idle_in_transaction_timeout = None;
                if fits {
                    c.node.memory_limit = 3 * LEN;
                }
            });
            let (mut c, session) = logged_in(&shared).await;
            if in_transaction {
                send(&mut c, b'Q', b"BEGIN\0").await;
                assert_eq!(until_ready(&mut c).await, "CZT");
            }
            send_header(&mut c, b'Q', LEN).await;
            c.write_all(b"select").await.unwrap();
            if fits {
                used_becomes(&shared, |n| n == LEN + 5).await;
                assert_eq!(pool_now(&shared).pool_memory_bytes, LEN + 5);
            }
            tokio::time::pause();
            let start = Instant::now();
            let told = error_of(&recv(&mut c).await);
            let code = if in_transaction { "25P03" } else { "57P05" };
            assert_eq!(told, ("FATAL".into(), code.into()));
            let waited = start.elapsed();
            assert!((29..=31).contains(&waited.as_secs()), "{waited:?}");
            tokio::time::resume();
            let ended = session.await.unwrap();
            assert!(matches!(
                ended,
                Err(SessionError::ClientTimeout(MESSAGE_ARRIVAL))
            ));
            assert_eq!(shared.memory_used(), 0);
            let pool = pool_now(&shared);
            assert_eq!(pool.pool_memory_bytes, 0);
            assert_eq!(pool.client_timeouts_total[3], ("message", 1));
        }
    }

    /// What [`stale_server`] does around the error for a stale statement.
    #[derive(Clone, Copy, PartialEq)]
    enum Quirk {
        None,
        /// A ParameterStatus comes just before the error.
        StatusBefore,
        /// A ParameterStatus and a notice come between the error and ReadyForQuery.
        StatusAfter,
        /// The ReadyForQuery after the error reports a failed transaction.
        NotIdle,
        /// The `Close` of the stale statement fails.
        CloseFails,
        /// No statement is stale; each `Execute` is followed by a notice.
        Fresh,
    }

    struct StaleServer {
        quirk: Quirk,
        /// The tags of all messages received after login.
        log: Mutex<String>,
        /// Each `Bind` takes a permit before it is answered.
        binds: tokio::sync::Semaphore,
    }

    /// A scripted PostgreSQL on which the first `Bind` finds its statement stale, and every one after it until the
    /// statement is closed.
    async fn stale_server(listener: TcpListener, server: Arc<StaleServer>) {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let server = server.clone();
            tokio::spawn(async move {
                read_startup(&mut s).await.unwrap();
                let mut out = BytesMut::new();
                write_message(&mut out, b'R', &0i32.to_be_bytes());
                out.extend_from_slice(&parameter_status("server_version", "16.0"));
                out.extend_from_slice(&backend_key_data(1, &[0; 4]));
                out.extend_from_slice(&ready_for_query(b'I'));
                s.write_all(&out).await.unwrap();
                let mut buf = BytesMut::new();
                let fresh = server.quirk == Quirk::Fresh;
                let (mut stale, mut skipping, mut status) = (!fresh, false, b'I');
                while let Ok(m) = read_message(&mut s, &mut buf).await {
                    server.log.lock().unwrap().push(m.tag as char);
                    let mut r = BytesMut::new();
                    match m.tag {
                        b'S' => {
                            skipping = false;
                            r.extend_from_slice(&ready_for_query(status));
                        }
                        _ if skipping => {}
                        b'P' => write_message(&mut r, b'1', &[]),
                        b'B' => {
                            server.binds.acquire().await.unwrap().forget();
                            if !stale {
                                write_message(&mut r, b'2', &[]);
                            } else {
                                if server.quirk == Quirk::StatusBefore {
                                    r.extend_from_slice(&parameter_status("a", "1"));
                                }
                                r.extend_from_slice(&error_response("ERROR", "0A000", "stale"));
                                if server.quirk == Quirk::StatusAfter {
                                    r.extend_from_slice(&parameter_status("a", "1"));
                                    write_message(&mut r, b'N', b"SNOTICE\0\0");
                                }
                                if server.quirk == Quirk::NotIdle {
                                    status = b'E';
                                }
                                skipping = true;
                            }
                        }
                        b'C' if server.quirk == Quirk::CloseFails => {
                            r.extend_from_slice(&error_response("ERROR", "57014", "canceled"));
                            skipping = true;
                        }
                        b'C' => {
                            stale = false;
                            write_message(&mut r, b'3', &[]);
                        }
                        b'D' => write_message(&mut r, b'n', &[]),
                        b'E' => {
                            r.extend_from_slice(&command_complete("SELECT 0"));
                            if fresh {
                                write_message(&mut r, b'N', b"SNOTICE\0\0");
                            }
                        }
                        _ => {}
                    }
                    if s.write_all(&r).await.is_err() {
                        break;
                    }
                }
            });
        }
    }

    /// A client that prepared `s` on the pool's only connection, where the statement has gone stale.
    async fn stale_setup(
        quirk: Quirk,
        binds: usize,
    ) -> (
        Arc<Shared<UpstreamConnector>>,
        Arc<StaleServer>,
        DuplexStream,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Arc::new(StaleServer {
            quirk,
            log: Mutex::default(),
            binds: tokio::sync::Semaphore::new(binds),
        });
        tokio::spawn(stale_server(listener, server.clone()));
        let cfg = Arc::new(config(port));
        let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
        let shared = Arc::new(shared);
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'P', &parse_payload("s", 1000)).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        server.log.lock().unwrap().clear();
        (shared, server, c)
    }

    /// `Bind` of `s` with a parameter of `len` bytes.
    fn bind_payload(len: usize) -> Vec<u8> {
        let mut bind = b"\0s\0\0\0\0\x01".to_vec();
        bind.extend_from_slice(&(len as i32).to_be_bytes());
        bind.extend_from_slice(&vec![b'x'; len]);
        bind.extend_from_slice(&[0, 0]);
        bind
    }

    /// `Bind` of `s` with a parameter of 1000 bytes, `Describe` of its portal, `Execute`, `Sync`.
    async fn run_statement(c: &mut DuplexStream) {
        send(c, b'B', &bind_payload(1000)).await;
        send(c, b'D', b"P\0").await;
        send(c, b'E', &[0; 5]).await;
        send(c, b'S', b"").await;
    }

    fn connections(shared: &Shared<UpstreamConnector>) -> usize {
        let key = PoolKey {
            database: "d".into(),
            user: "u".into(),
        };
        let stats = shared.registry.pool(&key).unwrap().stats();
        stats.active + stats.idle
    }

    /// The batch stays reserved while it may be needed again, and is given back once.
    #[tokio::test]
    async fn a_batch_sent_again_is_reserved_until_its_outcome_is_known() {
        let (shared, server, mut c) = stale_setup(Quirk::None, 0).await;
        let stored = shared.memory_used();
        run_statement(&mut c).await;
        // The server has the whole first send and has not answered it.
        while *server.log.lock().unwrap() != "B" {
            tokio::task::yield_now().await;
        }
        assert!(shared.memory_used() > stored + 1000);
        server.binds.add_permits(2);
        assert_eq!(until_ready(&mut c).await, "2nCZI");
        assert_eq!(shared.memory_used(), stored);
        assert_eq!(*server.log.lock().unwrap(), "BDESCSPBDES");
        assert_eq!(connections(&shared), 1);
    }

    /// The first reply to an `Execute` ends the chance of a second send, but the batch is still held until it is
    /// written: it stays reserved until then.
    #[tokio::test]
    async fn a_batch_still_being_written_stays_reserved() {
        const BINDS: usize = 32;
        const LEN: usize = 1024 * 1024;
        let (shared, server, mut c) = stale_setup(Quirk::Fresh, 1).await;
        let stored = shared.memory_used();
        send(&mut c, b'D', b"Ss\0").await;
        for _ in 0..BINDS {
            send(&mut c, b'B', &bind_payload(LEN)).await;
            send(&mut c, b'E', &[0; 5]).await;
        }
        send(&mut c, b'S', b"").await;
        // The server has run the first statement and reads no further than the second.
        for tag in *b"n2CN" {
            assert_eq!(recv(&mut c).await.tag, tag);
        }
        assert!(
            server.log.lock().unwrap().len() <= 4,
            "the server went on reading"
        );
        let used = shared.memory_used();
        assert!(used > stored + BINDS * LEN, "only {used} bytes reserved");
        server.binds.add_permits(BINDS - 1);
        assert_eq!(
            until_ready(&mut c).await,
            format!("{}ZI", "2CN".repeat(BINDS - 1))
        );
        assert_eq!(shared.memory_used(), stored);
    }

    /// What the server says on its own account after the error reaches the client once.
    #[tokio::test]
    async fn notices_after_the_stale_error_are_kept() {
        let (_shared, server, mut c) = stale_setup(Quirk::StatusAfter, 2).await;
        run_statement(&mut c).await;
        assert_eq!(until_ready(&mut c).await, "SN2nCZI");
        assert_eq!(*server.log.lock().unwrap(), "BDESCSPBDES");
    }

    /// Where the second send is ruled out the client gets the error, and the connection goes.
    #[tokio::test]
    async fn a_batch_that_cannot_be_sent_again_reports_the_error() {
        for (quirk, sent, seen) in [
            (Quirk::StatusBefore, "BDES", "SEZI"),
            (Quirk::CloseFails, "BDESCS", "EZI"),
            (Quirk::NotIdle, "BDES", "EZE"),
        ] {
            let (shared, server, mut c) = stale_setup(quirk, 2).await;
            let stored = shared.memory_used();
            run_statement(&mut c).await;
            assert_eq!(until_ready(&mut c).await, seen);
            assert_eq!(*server.log.lock().unwrap(), sent);
            assert_eq!(shared.memory_used(), stored);
            let p = pool_now(&shared);
            assert_eq!((p.stale_statements_total, p.reprepared_total), (1, 0));
            assert_eq!(p.queries_total, 1);
            if quirk == Quirk::NotIdle {
                assert_eq!((p.transactions_total, p.server_lost_total), (1, 0));
                assert_eq!(connections(&shared), 1, "held by the failed transaction");
                drop(c);
            }
            tokio::time::timeout(Duration::from_secs(5), async {
                while connections(&shared) > 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the connection is discarded");
            // The `Parse` that prepared the statement was a transaction of its own.
            becomes(&shared, "counted", |s| {
                let p = &s.pools[0];
                (p.transactions_total, p.server_lost_total) == (2, 1)
            })
            .await;
        }
    }

    /// Size of the large replies of [`stall_server`]: far beyond the client buffer of [`stalled_client`], far below
    /// [`FLUSH_AT`], so the whole reply up to ReadyForQuery is buffered and first written at the release-time flush.
    const BIG: usize = 16 * 1024;

    /// A scripted PostgreSQL that logs every simple query it gets: trust login; each `;`-separated statement
    /// answers its CommandComplete, `SELECT big` after one DataRow of [`BIG`] bytes. Every reply ends idle, except
    /// that of a query starting with `BEGIN`.
    async fn stall_server(listener: TcpListener, log: Arc<Mutex<Vec<String>>>) {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let log = log.clone();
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
                    if m.tag != b'Q' {
                        continue;
                    }
                    let q = String::from_utf8_lossy(&m.payload)
                        .trim_end_matches('\0')
                        .to_string();
                    log.lock().unwrap().push(q.clone());
                    let mut r = BytesMut::new();
                    for stmt in q.split(';').map(str::trim) {
                        if stmt == "SELECT big" {
                            let mut row = 1i16.to_be_bytes().to_vec();
                            row.extend_from_slice(&(BIG as i32).to_be_bytes());
                            row.extend_from_slice(&vec![b'x'; BIG]);
                            write_message(&mut r, b'D', &row);
                            r.extend_from_slice(&command_complete("SELECT 1"));
                        } else if stmt.starts_with("SET") {
                            r.extend_from_slice(&command_complete("SET"));
                        } else if stmt.starts_with("RESET") {
                            r.extend_from_slice(&command_complete("RESET"));
                        } else {
                            r.extend_from_slice(&command_complete("SELECT 0"));
                        }
                    }
                    let in_transaction = q.starts_with("BEGIN");
                    r.extend_from_slice(&ready_for_query(if in_transaction { b'T' } else { b'I' }));
                    if s.write_all(&r).await.is_err() {
                        break;
                    }
                }
            });
        }
    }

    /// A proxy with one pool of size 1 on [`stall_server`]; returns it, the pool and the server's query log.
    async fn stall_setup() -> (
        Arc<Shared<UpstreamConnector>>,
        Arc<Pool<UpstreamConnector>>,
        Arc<Mutex<Vec<String>>>,
    ) {
        stall_setup_with(|_| {}).await
    }

    /// As [`stall_setup`] with `node` changed after validation, so that a timeout may be below its lower bound.
    async fn stall_setup_with(
        change: impl FnOnce(&mut NodeConfig),
    ) -> (
        Arc<Shared<UpstreamConnector>>,
        Arc<Pool<UpstreamConnector>>,
        Arc<Mutex<Vec<String>>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(stall_server(listener, log.clone()));
        let cfg = Arc::new(config(port));
        let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
        shared.registry.force_config(|c| change(&mut c.node));
        let shared = Arc::new(shared);
        let pool = shared
            .registry
            .pool(&PoolKey {
                database: "d".into(),
                user: "u".into(),
            })
            .unwrap();
        (shared, pool, log)
    }

    /// A logged-in client whose stream holds only a few hundred bytes and that sends `query` and never reads
    /// again: the proxy's write of a large reply never completes. Returns the client end and the session task.
    async fn stalled_client(
        shared: &Arc<Shared<UpstreamConnector>>,
        query: &[u8],
    ) -> (
        DuplexStream,
        tokio::task::JoinHandle<Result<(), SessionError>>,
    ) {
        let (mut c, server_side) = tokio::io::duplex(512);
        let session = tokio::spawn(serve_client(
            server_side,
            "127.0.0.1:1".parse().unwrap(),
            shared.clone(),
            shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
        ));
        login(&mut c).await;
        send(&mut c, b'Q', query).await;
        (c, session)
    }

    /// Logs in a second client and runs one query to its ReadyForQuery.
    async fn second_client_query(shared: &Arc<Shared<UpstreamConnector>>) {
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve_client(
            server_side,
            "127.0.0.1:2".parse().unwrap(),
            shared.clone(),
            shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
        ));
        login(&mut c).await;
        send(&mut c, b'Q', b"SELECT 1\0").await;
        loop {
            let m = recv(&mut c).await;
            assert_ne!(m.tag, b'E', "the second client's query failed");
            if m.tag == b'Z' {
                return;
            }
        }
    }

    /// The release-time flush of a connection that needs no reset must not hold it: a client that stops reading
    /// its socket keeps only its own session, never a server connection (nor the slot of a pool of size 1).
    #[tokio::test]
    async fn non_reading_client_does_not_pin_a_backend() {
        let (shared, pool, log) = stall_setup().await;
        let (_stalled, _session) = stalled_client(&shared, b"SELECT big\0").await;
        tokio::time::timeout(Duration::from_secs(3), second_client_query(&shared))
            .await
            .expect("a client that does not read must not keep the server connection");
        assert_eq!(pool.stats().active, 0);
        assert!(
            !log.lock().unwrap().iter().any(|q| q.starts_with("RESET")),
            "a clean connection is not reset"
        );
    }

    /// A dirty connection keeps the flush-then-reset order, but that flush is bounded: within about 5 s the
    /// client that does not read is closed, the connection is reset and another client gets it.
    #[tokio::test]
    async fn dirty_reset_flush_is_bounded() {
        let (shared, pool, log) = stall_setup().await;
        let start = tokio::time::Instant::now();
        let (mut stalled, session) =
            stalled_client(&shared, b"SET TIME ZONE -8; SELECT big\0").await;
        tokio::time::timeout(Duration::from_secs(8), second_client_query(&shared))
            .await
            .expect("the dirty connection must be reset and returned within the flush bound");
        assert!(
            start.elapsed() >= Duration::from_secs(4),
            "the client had its full write bound before the reset"
        );
        let queries = log.lock().unwrap().clone();
        let reset = queries
            .iter()
            .position(|q| q.starts_with("RESET"))
            .expect("reset ran");
        let second = queries
            .iter()
            .position(|q| q == "SELECT 1")
            .expect("second query ran");
        assert!(reset < second, "reset before reuse: {queries:?}");
        assert_eq!(pool.stats().active, 0);
        // The stalled session ended with an error and closed its side: draining what was buffered reaches EOF.
        let ended = tokio::time::timeout(Duration::from_secs(1), session)
            .await
            .expect("the stalled client session is closed")
            .unwrap();
        assert!(ended.is_err());
        let mut sink = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::io::AsyncReadExt::read_to_end(&mut stalled, &mut sink),
        )
        .await
        .expect("EOF after the buffered bytes")
        .unwrap();
    }

    /// Waits for the session of a client that does not read to end; the client must find the few bytes its stream
    /// holds, all from the reply it was being sent, and then the end of the stream.
    async fn assert_cut(
        mut stalled: DuplexStream,
        session: tokio::task::JoinHandle<Result<(), SessionError>>,
        timeout: &'static str,
    ) {
        let ended = tokio::time::timeout(Duration::from_secs(3), session)
            .await
            .expect("the session of a client that does not read must end")
            .unwrap();
        assert!(
            matches!(ended, Err(SessionError::ClientTimeout(t)) if t == timeout),
            "{ended:?}"
        );
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stalled, &mut got)
            .await
            .unwrap();
        assert!(got.len() <= 512, "written to after the timeout");
        assert!(got.starts_with(b"D"), "the start of the first row");
        assert!(got[20..].iter().all(|b| *b == b'x'), "only the first row");
    }

    /// A client that stops reading in the middle of a result, with the rest of the reply still to come from the
    /// server: the connection is closed, not returned nor used again, and the client is sent nothing more.
    #[tokio::test]
    async fn write_timeout_discards_the_connection_and_closes_the_session() {
        let limit = Duration::from_millis(300);
        let (shared, pool, log) = stall_setup_with(|n| n.client_write_timeout = limit).await;
        let start = tokio::time::Instant::now();
        // More than FLUSH_AT, so the relay writes to the client before it has read the whole reply.
        let query = format!("{}SELECT big\0", "SELECT big;".repeat(5));
        let (stalled, session) = stalled_client(&shared, query.as_bytes()).await;
        assert_cut(stalled, session, CLIENT_WRITE_TIMEOUT).await;
        assert!(start.elapsed() >= limit);
        let stats = pool.stats();
        assert_eq!((stats.active, stats.idle), (0, 0), "never returned");
        assert_eq!(shared.clients(), 0);
        second_client_query(&shared).await;
        let queries = log.lock().unwrap().clone();
        assert_eq!(
            queries,
            [query.trim_end_matches('\0'), "SELECT 1"],
            "nothing ran on the connection after the timeout"
        );
    }

    /// Once its connection is released, a client that never reads the reply keeps its slot no longer than an idle one.
    #[tokio::test]
    async fn unread_reply_after_release_keeps_the_slot_for_the_idle_timeout_only() {
        let (shared, pool, _log) = stall_setup_with(|n| {
            n.client_write_timeout = Duration::from_millis(100);
            n.client_idle_timeout = Some(Duration::from_millis(600));
        })
        .await;
        let start = tokio::time::Instant::now();
        let (stalled, session) = stalled_client(&shared, b"SELECT big\0").await;
        assert_cut(stalled, session, CLIENT_IDLE_TIMEOUT).await;
        assert!(start.elapsed() >= Duration::from_millis(600));
        assert_eq!(pool.stats().idle, 1, "the connection went back at once");
        assert_eq!(shared.clients(), 0);
    }

    /// The flush before the reset of a dirty connection waits for the shorter of 5 s and the write timeout.
    #[tokio::test]
    async fn dirty_reset_flush_obeys_a_shorter_write_timeout() {
        let limit = Duration::from_millis(300);
        let (shared, pool, log) = stall_setup_with(|n| n.client_write_timeout = limit).await;
        let (stalled, session) = stalled_client(&shared, b"SET TIME ZONE -8; SELECT big\0").await;
        let ended = tokio::time::timeout(Duration::from_secs(3), session)
            .await
            .expect("bounded by the write timeout")
            .unwrap();
        assert!(matches!(
            ended,
            Err(SessionError::ClientTimeout(CLIENT_WRITE_TIMEOUT))
        ));
        assert_eq!(pool.stats().idle, 1, "reset and returned");
        assert!(log.lock().unwrap().last().unwrap().starts_with("RESET"));
        drop(stalled);
    }

    /// The error for a client silent inside a transaction holds the connection no longer than the write timeout when
    /// the client does not read it.
    #[tokio::test]
    async fn idle_in_transaction_farewell_obeys_a_shorter_write_timeout() {
        let (shared, pool, _log) = stall_setup_with(|n| {
            n.idle_in_transaction_timeout = Some(Duration::from_millis(100));
            n.client_write_timeout = Duration::from_millis(300);
        })
        .await;
        let start = tokio::time::Instant::now();
        // The reply (35 CommandCompletes of 14 bytes and a ReadyForQuery) fits the client's 512 bytes; the error does
        // not fit after it.
        let query = format!("{}\0", vec!["BEGIN"; 35].join(";"));
        let (stalled, session) = stalled_client(&shared, query.as_bytes()).await;
        let ended = tokio::time::timeout(Duration::from_secs(3), session)
            .await
            .expect("bounded by the write timeout, not by 5 s")
            .unwrap();
        assert!(matches!(
            ended,
            Err(SessionError::ClientTimeout(IDLE_IN_TRANSACTION_TIMEOUT))
        ));
        assert!(
            start.elapsed() >= Duration::from_millis(400),
            "the error had its time to be read"
        );
        assert_eq!(pool.stats().idle, 1, "rolled back and returned");
        drop(stalled);
    }

    /// Two clients pass the early check for room and answer the challenge; only the first to prove its password gets
    /// the one place. Until then neither counts as a client.
    #[tokio::test]
    async fn the_place_of_a_client_is_taken_with_the_proof() {
        let (shared, _pool, _log) = stall_setup_with(|n| {
            n.max_clients = 1;
            n.max_unauthenticated = 2;
        })
        .await;
        let connect = || {
            let (c, server_side) = tokio::io::duplex(64 * 1024);
            let admitted = shared.admit("127.0.0.1:1".parse().unwrap()).unwrap();
            let peer = "127.0.0.1:1".parse().unwrap();
            let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
            (c, session)
        };
        let ((mut a, a_session), (mut b, b_session)) = (connect(), connect());
        assert!(
            shared.admit("127.0.0.1:1".parse().unwrap()).is_none(),
            "the cap is reached"
        );
        let proof_a = login_until_proof(&mut a).await;
        let proof_b = login_until_proof(&mut b).await;
        assert_eq!((shared.unauthenticated(), shared.clients()), (2, 0));

        send(&mut a, b'p', &proof_a).await;
        while recv(&mut a).await.tag != b'Z' {}
        assert_eq!((shared.unauthenticated(), shared.clients()), (1, 1));
        assert!(
            shared.admit("127.0.0.1:1".parse().unwrap()).is_some(),
            "the login made room"
        );

        send(&mut b, b'p', &proof_b).await;
        assert_eq!(
            error_of(&recv(&mut b).await),
            ("FATAL".into(), "53300".into())
        );
        let refused = b_session.await.unwrap();
        assert!(matches!(
            refused,
            Err(SessionError::Refused("too many clients"))
        ));
        assert_eq!((shared.unauthenticated(), shared.clients()), (0, 1));

        drop(a);
        a_session.await.unwrap().unwrap();
        assert_eq!(shared.open_sockets(), 0);
    }

    /// A session is counted as served after its socket's place is given back, so that a shutdown does not take the
    /// socket's end for the session's.
    #[tokio::test]
    async fn a_session_is_served_until_it_ends() {
        let (shared, _pool, _log) = stall_setup_with(|_| {}).await;
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        let admitted = shared.admit(peer).unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        let proof = login_until_proof(&mut c).await;
        send(&mut c, b'p', &proof).await;
        while recv(&mut c).await.tag != b'Z' {}
        assert_eq!((shared.open_sockets(), shared.serving()), (1, 1));
        drop(c);
        session.await.unwrap().unwrap();
        assert_eq!((shared.open_sockets(), shared.serving()), (0, 0));
    }

    /// A socket that sends nothing, one that leaves and one with a CancelRequest all give their place back.
    #[tokio::test]
    async fn a_startup_that_ends_without_a_login_gives_its_place_back() {
        let (shared, _pool, _log) =
            stall_setup_with(|n| n.startup_timeout = Duration::from_millis(200)).await;
        let cancel = [0, 0, 0, 16, 0x04, 0xD2, 0x16, 0x2E, 0, 0, 0, 1, 0, 0, 0, 1];
        for (sent, leaves) in [(&[][..], false), (&[0, 0][..], true), (&cancel[..], false)] {
            let (mut c, server_side) = tokio::io::duplex(1024);
            let admitted = shared.admit("127.0.0.1:1".parse().unwrap()).unwrap();
            assert_eq!((shared.unauthenticated(), shared.clients()), (1, 0));
            c.write_all(sent).await.unwrap();
            let client = (!leaves).then_some(c);
            let peer = "127.0.0.1:1".parse().unwrap();
            let ended = serve_client(server_side, peer, shared.clone(), admitted).await;
            match (sent.len(), &ended) {
                (0, Err(SessionError::StartupTimeout))
                | (2, Err(SessionError::Client(_)))
                | (16, Ok(())) => {}
                _ => panic!("{sent:?}: {ended:?}"),
            }
            assert_eq!(shared.open_sockets(), 0);
            drop(client);
        }
    }

    #[test]
    fn empty_messages_count_against_the_batch_budget() {
        let empty = Message {
            tag: b'H',
            payload: bytes::Bytes::new(),
        };
        assert_eq!(batch_cost(&empty), 5 + MESSAGE_OVERHEAD);
        // About a million empty messages fill the budget; each would otherwise cost only 5 bytes.
        let fit = MAX_BATCH_BYTES / batch_cost(&empty);
        assert!(fit * batch_cost(&empty) <= MAX_BATCH_BYTES);
        assert!((fit + 1) * batch_cost(&empty) > MAX_BATCH_BYTES);
        assert!(fit < MAX_BATCH_BYTES / 60);
        let big = Message {
            tag: b'B',
            payload: bytes::Bytes::from(vec![0; 1000]),
        };
        assert_eq!(batch_cost(&big), 1005 + MESSAGE_OVERHEAD);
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

    /// A node with one pool, on [`extended_server`], after `change`.
    async fn counted_setup(change: impl FnOnce(&mut Config)) -> Arc<Shared<UpstreamConnector>> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(extended_server(listener));
        let mut cfg = config(port);
        change(&mut cfg);
        let cfg = Arc::new(cfg);
        Arc::new(Shared::new(cfg, UpstreamConnector).await.unwrap())
    }

    /// The snapshot of the only pool.
    fn pool_now(shared: &Shared<UpstreamConnector>) -> PoolSnapshot {
        shared.snapshot().pools.remove(0)
    }

    async fn becomes(
        shared: &Shared<UpstreamConnector>,
        what: &str,
        done: impl Fn(&Snapshot) -> bool,
    ) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !done(&shared.snapshot()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("never {what}: {:?}", shared.snapshot()));
    }

    #[tokio::test]
    async fn counters_follow_one_transaction() {
        let shared = counted_setup(|_| {}).await;
        let (mut c, _session) = logged_in(&shared).await;
        let before = pool_now(&shared);
        assert_eq!(before.transactions_total, 0, "logging in is not one");
        assert_eq!((before.clients_active, before.clients_idle), (0, 1));

        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut c).await, "CZT");
        let during = pool_now(&shared);
        assert_eq!(during.transactions_total, 0);
        assert_eq!((during.clients_active, during.clients_idle), (1, 0));
        assert_eq!((during.servers_active, during.servers_idle), (1, 0));
        assert!(during.oldest_transaction_seconds > 0.0);
        let snapshot = shared.snapshot();
        assert_eq!(snapshot.clients[0].state, ClientState::InTransaction);
        assert_eq!(snapshot.servers[0].state, ServerState::Active);

        send(&mut c, b'Q', b"COMMIT\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
        let after = pool_now(&shared);
        assert_eq!(after.transactions_total, 1);
        assert_eq!(after.queries_total, 2);
        assert_eq!(after.wait_seconds.count, before.wait_seconds.count + 1);
        // An idle connection was there to take.
        let at_once = |p: &PoolSnapshot| p.wait_seconds.buckets[0].1;
        assert_eq!(at_once(&after), at_once(&before) + 1);
        assert_eq!(after.server_connects_total, 1);
        assert_eq!((after.servers_active, after.servers_idle), (0, 1));
        assert_eq!((after.clients_active, after.clients_idle), (0, 1));
        assert_eq!(after.oldest_transaction_seconds, 0.0);
        // The frames of "BEGIN" and "COMMIT"; two CommandComplete "OK" and two ReadyForQuery.
        assert_eq!(
            after.bytes_received_total - before.bytes_received_total,
            11 + 12
        );
        assert_eq!(
            after.bytes_sent_total - before.bytes_sent_total,
            2 * (8 + 6)
        );
        let row = &shared.snapshot().servers[0];
        assert_eq!((row.backend_pid, row.state), (1, ServerState::Idle));
    }

    /// Each `Sync` outside a transaction block ends an implicit transaction, and each `Execute` is a query.
    #[tokio::test]
    async fn batches_are_counted_by_execute_and_sync() {
        let (shared, _server, mut c) = stale_setup(Quirk::Fresh, 2).await;
        let before = pool_now(&shared);
        for _ in 0..2 {
            send(&mut c, b'B', &bind_payload(1)).await;
            send(&mut c, b'E', &[0; 5]).await;
        }
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "2CN2CNZI");
        let after = pool_now(&shared);
        assert_eq!(after.queries_total - before.queries_total, 2);
        assert_eq!(after.transactions_total - before.transactions_total, 1);
        assert_eq!(shared.snapshot().servers[0].statements, 1);
        // Answered by the proxy: nothing was forwarded.
        send(&mut c, b'Q', b"DEALLOCATE ALL\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
        assert_eq!(pool_now(&shared).queries_total, after.queries_total);
        assert_eq!(
            pool_now(&shared).transactions_total,
            after.transactions_total
        );
    }

    #[tokio::test]
    async fn a_batch_sent_again_counts_once() {
        let (shared, _server, mut c) = stale_setup(Quirk::None, 2).await;
        let before = pool_now(&shared);
        run_statement(&mut c).await;
        assert_eq!(until_ready(&mut c).await, "2nCZI");
        let after = pool_now(&shared);
        assert_eq!(after.queries_total - before.queries_total, 1);
        assert_eq!(after.transactions_total - before.transactions_total, 1);
        assert_eq!(after.stale_statements_total, 1);
        assert_eq!(after.reprepared_total, 1);
        assert_eq!(after.server_lost_total, 0);

        // Sent once, without asking for the description: the client gets the error and the connection goes.
        let (shared, _server, mut c) = stale_setup(Quirk::None, 2).await;
        send(&mut c, b'B', &bind_payload(1)).await;
        send(&mut c, b'E', &[0; 5]).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "EZI");
        let after = pool_now(&shared);
        assert_eq!(after.stale_statements_total, 1);
        assert_eq!(after.reprepared_total, 0);
        assert_eq!(after.server_lost_total, 1);
    }

    #[tokio::test]
    async fn waiting_and_timeouts_are_counted() {
        let wait = Duration::from_millis(600);
        let shared = counted_setup(|cfg| cfg.node.query_wait_timeout = wait).await;
        let (mut holder, _h) = logged_in(&shared).await;
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut holder, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut holder).await, "CZT");
        let before = pool_now(&shared);
        send(&mut c, b'Q', b"select 1\0").await;
        becomes(&shared, "waiting", |s| {
            let p = &s.pools[0];
            (p.clients_active, p.clients_waiting, p.clients_idle) == (1, 1, 0)
                && s.clients.iter().any(|c| c.state == ClientState::Waiting)
        })
        .await;
        assert_eq!(until_ready(&mut c).await, "EZI");
        let after = pool_now(&shared);
        assert_eq!(after.wait_timeouts_total, 1);
        assert_eq!((after.clients_waiting, after.clients_idle), (0, 1));
        let (before_wait, after_wait) = (before.wait_seconds, after.wait_seconds);
        assert_eq!(after_wait.count, before_wait.count + 1);
        // Above half a second, at most two.
        assert_eq!(after_wait.buckets[4].1, before_wait.buckets[4].1);
        assert!(after_wait.sum_seconds - before_wait.sum_seconds >= 0.6);
        assert_eq!(after.queries_total, before.queries_total, "not forwarded");
        assert_eq!(after.transactions_total, before.transactions_total);
    }

    /// The snapshots are taken on a thread of their own.
    #[tokio::test]
    async fn snapshot_never_blocks_the_hot_path() {
        const CLIENTS: usize = 50;
        let shared = counted_setup(|cfg| {
            cfg.upstreams.get_mut("main").unwrap().upstream_max = 5;
            cfg.pools[0].pool_size = 5;
        })
        .await;
        let mut clients = Vec::new();
        for _ in 0..CLIENTS {
            clients.push(logged_in(&shared).await);
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let running: Vec<_> = clients
            .into_iter()
            .map(|(mut c, session)| {
                let stop = stop.clone();
                tokio::spawn(async move {
                    let mut queries = 0;
                    while queries == 0 || !stop.load(Ordering::SeqCst) {
                        send(&mut c, b'Q', b"select 1\0").await;
                        assert_eq!(until_ready(&mut c).await, "CZI");
                        queries += 1;
                    }
                    send(&mut c, b'X', b"").await;
                    session.await.unwrap().unwrap();
                    queries
                })
            })
            .collect();
        let watcher = shared.clone();
        tokio::task::spawn_blocking(move || {
            for _ in 0..1000 {
                let s = watcher.snapshot();
                let p = &s.pools[0];
                assert_eq!(
                    p.clients_active + p.clients_waiting + p.clients_idle,
                    CLIENTS
                );
                assert!(p.servers_active + p.servers_idle <= 5);
                assert!(s.servers.len() <= 5);
            }
        })
        .await
        .unwrap();
        stop.store(true, Ordering::SeqCst);
        let mut queries = 0;
        for client in running {
            queries += client.await.unwrap();
        }
        let end = shared.snapshot();
        assert_eq!(end.pools[0].queries_total, queries);
        assert_eq!(end.pools[0].transactions_total, queries);
        assert!(end.clients.is_empty());
    }

    /// Sends a startup packet and, if asked for one, a wrong proof; returns the SQLSTATE of the refusal.
    async fn fail_login(shared: &Arc<Shared<UpstreamConnector>>, database: &str) -> String {
        let peer = "127.0.0.1:1".parse().unwrap();
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        let admitted = shared.admit(peer).unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        let mut body = 196_608u32.to_be_bytes().to_vec();
        body.extend_from_slice(format!("user\0u\0database\0{database}\0\0").as_bytes());
        let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        packet.extend_from_slice(&body);
        c.write_all(&packet).await.unwrap();
        let mut scram = ScramClient::new(&Secret::new("wrong".into()));
        let mut m = recv(&mut c).await;
        if m.tag == b'R' {
            let first = scram.client_first();
            let mut p = b"SCRAM-SHA-256\0".to_vec();
            p.extend_from_slice(&(first.len() as i32).to_be_bytes());
            p.extend_from_slice(&first);
            send(&mut c, b'p', &p).await;
            let challenge = recv(&mut c).await;
            let proof = scram.handle_server_first(&challenge.payload[4..]).unwrap();
            send(&mut c, b'p', &proof).await;
            m = recv(&mut c).await;
        }
        let _ = session.await.unwrap();
        error_of(&m).1
    }

    /// Every failure counts, also those whose log line is held back; those without a pool count on the node.
    #[tokio::test]
    async fn login_outcomes_are_counted() {
        let shared = counted_setup(|_| {}).await;
        for database in ["d", "marker_db"] {
            for _ in 0..10 {
                assert_eq!(fail_login(&shared, database).await, "28P01");
            }
            for _ in 0..3 {
                assert_eq!(fail_login(&shared, database).await, "53300");
            }
        }
        let s = shared.snapshot();
        assert_eq!(s.pools.len(), 1, "one per configured pool");
        assert_eq!(s.pools[0].login_failures_total, 10);
        assert_eq!(s.pools[0].login_limited_total, 3);
        assert_eq!(s.node.login_failures_unknown_total, 10);
        assert_eq!(s.node.login_limited_unknown_total, 3);
        assert!(!format!("{s:?}").contains("marker_db"));
    }

    fn refusals(shared: &Shared<UpstreamConnector>) -> [u64; 4] {
        shared.snapshot().node.refused_total.map(|(_, n)| n)
    }

    #[tokio::test]
    async fn refusals_are_counted_by_reason() {
        let shared = counted_setup(|cfg| {
            cfg.node.max_clients = 1;
            cfg.node.max_unauthenticated = 1;
        })
        .await;
        let labels = shared
            .snapshot()
            .node
            .refused_total
            .map(|(reason, _)| reason);
        assert_eq!(
            labels,
            [
                "max_clients",
                "max_unauthenticated",
                "tls_required",
                "protocol"
            ]
        );
        let (mut c, session) = logged_in(&shared).await;
        for _ in 0..2 {
            assert_eq!(fail_login(&shared, "d").await, "53300");
        }
        assert_eq!(refusals(&shared), [2, 0, 0, 0]);
        let peer = "127.0.0.1:1".parse().unwrap();
        let held = shared.admit(peer).unwrap();
        for _ in 0..3 {
            assert!(shared.admit(peer).is_none());
        }
        drop(held);
        assert_eq!(refusals(&shared), [2, 3, 0, 0]);
        send(&mut c, b'?', b"").await;
        assert_eq!(error_of(&recv(&mut c).await).1, "08P01");
        assert!(session.await.unwrap().is_err());
        assert_eq!(refusals(&shared), [2, 3, 0, 1]);
    }

    #[tokio::test]
    async fn client_timeouts_and_lost_transactions_are_counted() {
        let second = Duration::from_secs(1);
        let shared = counted_setup(|cfg| {
            cfg.node.idle_in_transaction_timeout = Some(second);
            cfg.node.startup_timeout = second;
        })
        .await;
        let (mut c, session) = logged_in(&shared).await;
        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut c).await, "CZT");
        assert!(session.await.unwrap().is_err());
        let p = pool_now(&shared);
        assert_eq!(
            p.client_timeouts_total,
            [
                ("write", 0),
                ("idle_in_transaction", 1),
                ("idle_session", 0),
                ("message", 0)
            ]
        );
        assert_eq!(p.transactions_total, 1, "rolled back");
        assert_eq!((p.clients_active, p.clients_idle), (0, 0));

        let peer = "127.0.0.1:1".parse().unwrap();
        let (_silent, server_side) = tokio::io::duplex(64);
        let admitted = shared.admit(peer).unwrap();
        let ended = serve_client(server_side, peer, shared.clone(), admitted).await;
        assert!(ended.is_err());
        assert_eq!(shared.snapshot().node.startup_timeouts_total, 1);
    }

    #[tokio::test]
    async fn failed_connects_are_counted() {
        let shared = counted_setup(|cfg| {
            // Nothing listens there.
            cfg.upstreams.get_mut("main").unwrap().port = 1;
        })
        .await;
        for _ in 0..2 {
            let (mut c, server_side) = tokio::io::duplex(64 * 1024);
            let peer = "127.0.0.1:1".parse().unwrap();
            let admitted = shared.admit(peer).unwrap();
            let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
            let proof = login_until_proof(&mut c).await;
            send(&mut c, b'p', &proof).await;
            assert!(session.await.unwrap().is_err());
        }
        let s = shared.snapshot();
        assert_eq!(s.pools[0].server_connect_errors_total, 2);
        assert_eq!(s.pools[0].server_connects_total, 0);
        assert_eq!(s.pools[0].wait_seconds.count, 2);
        assert_eq!((s.node.upstreams[0].servers, s.servers.len()), (0, 0));
    }

    /// An upstream that accepts connections and never answers shows in the wait and as a failed connect, although the
    /// checkout ends before `connect_timeout` does.
    #[tokio::test]
    async fn a_silent_upstream_is_seen_in_the_wait_and_the_connect_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let shared = counted_setup(|cfg| {
            cfg.upstreams.get_mut("main").unwrap().port = port;
            cfg.node.query_wait_timeout = Duration::from_millis(600);
        })
        .await;
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        let peer = "127.0.0.1:1".parse().unwrap();
        let admitted = shared.admit(peer).unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        let proof = login_until_proof(&mut c).await;
        send(&mut c, b'p', &proof).await;
        assert!(session.await.unwrap().is_err());
        let p = pool_now(&shared);
        // Above half a second, at most two.
        assert_eq!((p.wait_seconds.count, p.wait_seconds.buckets[4].1), (1, 0));
        assert_eq!(p.wait_seconds.buckets[5].1, 1);
        assert!(p.wait_seconds.sum_seconds >= 0.6);
        assert_eq!(p.server_connect_errors_total, 1);
        assert_eq!((p.wait_timeouts_total, p.server_connects_total), (1, 0));
    }

    /// The server connection is back in its pool before the client is told, and the client is not shown as holding it
    /// while it does not read the error.
    #[tokio::test]
    async fn a_client_whose_parameters_were_rejected_is_idle() {
        let shared = counted_setup(|_| {}).await;
        // Smaller than the error, so that the session stays in the middle of writing it.
        let (mut c, server_side) = tokio::io::duplex(16);
        let peer = "127.0.0.1:1".parse().unwrap();
        let admitted = shared.admit(peer).unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        let proof = login_until_proof_of(&mut c, "pw", "refused.name\0on\0").await;
        send(&mut c, b'p', &proof).await;
        // The end of SCRAM and AuthenticationOk.
        for _ in 0..2 {
            assert_eq!(recv(&mut c).await.tag, b'R');
        }
        becomes(&shared, "refused", |s| s.node.refused_total[3].1 == 1).await;
        let s = shared.snapshot();
        assert_eq!(s.clients[0].state, ClientState::Idle);
        let p = &s.pools[0];
        assert_eq!((p.clients_active, p.clients_idle), (0, 1));
        assert_eq!((p.servers_active, p.servers_idle), (0, 1));
        assert_eq!(
            (p.oldest_transaction_seconds, p.transactions_total),
            (0.0, 0)
        );
        assert_eq!(error_of(&recv(&mut c).await).1, "42704");
        assert!(session.await.unwrap().is_err());
    }

    /// What identifies a client is its pid; its cancel key is nowhere, nor is anything it says about itself.
    #[tokio::test]
    async fn a_snapshot_describes_node_and_clients_without_secrets() {
        let shared = memory_setup().await;
        let (mut c, _session) = logged_in(&shared).await;
        send(&mut c, b'P', &parse_payload("marker_name", 1000)).await;
        send(&mut c, b'S', b"").await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        send(&mut c, b'P', &parse_payload("", LIMIT)).await;
        expect_refusal(&mut c).await;
        let s = shared.snapshot();
        assert_eq!((s.node.clients, s.node.unauthenticated), (1, 0));
        assert_eq!(s.node.max_clients, 5000);
        assert_eq!(s.node.memory_limit, LIMIT);
        assert_eq!(s.node.memory_used, shared.memory_used());
        assert_eq!(s.node.memory_refusals_total, 1);
        assert_eq!((s.node.config_generation, &s.node.config_error), (1, &None));
        assert_eq!(s.node.version, env!("CARGO_PKG_VERSION"));
        assert!(s.node.started_at <= std::time::SystemTime::now());
        let upstream = &s.node.upstreams[0];
        assert_eq!(upstream.name, "main");
        assert_eq!((upstream.servers, upstream.upstream_max), (1, 2));
        let row = &s.clients[0];
        assert!(row.pid > 0);
        assert_eq!((row.database.as_str(), row.user.as_str()), ("d", "u"));
        assert_eq!(row.source, "127.0.0.1:1".parse().unwrap());
        assert_eq!((row.state, row.tls), (ClientState::Idle, false));
        assert!(row.connected_seconds >= row.state_seconds);
        let printed = format!("{s:?}");
        for secret in ["marker_name", "xxxx", "pw", "key"] {
            assert!(
                !printed.replace("key: PoolKey", "").contains(secret),
                "{secret}"
            );
        }
    }

    /// A scripted PostgreSQL that says who it is, as `server_version` and in each CommandComplete: trust login; `BEGIN`
    /// opens a transaction and anything else leaves it, and `PROMOTE` reports two parameters. Counts the cancel requests
    /// it gets.
    async fn named_server(name: &'static str) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancels = Arc::new(AtomicUsize::new(0));
        let seen = cancels.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let cancels = cancels.clone();
                tokio::spawn(async move {
                    if let crate::protocol::Startup::Cancel { .. } =
                        read_startup(&mut s).await.unwrap()
                    {
                        cancels.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    let mut out = BytesMut::new();
                    write_message(&mut out, b'R', &0i32.to_be_bytes());
                    out.extend_from_slice(&parameter_status("server_version", name));
                    out.extend_from_slice(&backend_key_data(1, &[0; 4]));
                    out.extend_from_slice(&ready_for_query(b'I'));
                    s.write_all(&out).await.unwrap();
                    let mut buf = BytesMut::new();
                    while let Ok(m) = read_message(&mut s, &mut buf).await {
                        if m.tag != b'Q' {
                            continue;
                        }
                        let begins = m.payload.starts_with(b"BEGIN");
                        let mut r = command_complete(name).to_vec();
                        if m.payload.starts_with(b"PROMOTE") {
                            r.extend_from_slice(&parameter_status("in_hot_standby", "off"));
                            r.extend_from_slice(&parameter_status("TimeZone", "Asia/Tokyo"));
                        }
                        r.extend_from_slice(&ready_for_query(if begins { b'T' } else { b'I' }));
                        if s.write_all(&r).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    async fn named_setup(name: &'static str) -> (Arc<Shared<UpstreamConnector>>, Arc<AtomicUsize>) {
        let (port, cancels) = named_server(name).await;
        let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
        (Arc::new(shared.await.unwrap()), cancels)
    }

    /// Puts what `change` makes of the configuration in force.
    async fn reconfigure(shared: &Shared<UpstreamConnector>, change: impl FnOnce(&mut Config)) {
        let old = shared.config();
        let mut new = Config::clone(&old);
        change(&mut new);
        let diff = old.diff(&new);
        shared.registry.apply(Arc::new(new), &diff).await.unwrap();
    }

    fn connect(
        shared: &Arc<Shared<UpstreamConnector>>,
    ) -> (
        DuplexStream,
        tokio::task::JoinHandle<Result<(), SessionError>>,
    ) {
        let (c, server_side) = tokio::io::duplex(64 * 1024);
        let peer = "127.0.0.1:1".parse().unwrap();
        let admitted = shared.admit(peer).unwrap();
        let session = serve_client(server_side, peer, shared.clone(), admitted);
        (c, tokio::spawn(session))
    }

    /// Answers the challenge with `proof`: the messages after AuthenticationOk up to ReadyForQuery, or the error.
    async fn finish_login(
        c: &mut DuplexStream,
        proof: &[u8],
    ) -> Result<Vec<Message>, (String, String)> {
        send(c, b'p', proof).await;
        let mut messages = Vec::new();
        loop {
            let m = recv(c).await;
            match m.tag {
                b'E' => return Err(error_of(&m)),
                b'R' => {}
                b'Z' => return Ok(messages),
                _ => messages.push(m),
            }
        }
    }

    async fn login_with(
        shared: &Arc<Shared<UpstreamConnector>>,
        password: &str,
    ) -> Result<(DuplexStream, Vec<Message>), (String, String)> {
        let (mut c, _session) = connect(shared);
        let proof = login_until_proof_of(&mut c, password, "").await;
        let messages = finish_login(&mut c, &proof).await?;
        Ok((c, messages))
    }

    /// Runs a query; which server answered, and the transaction status.
    async fn answer(c: &mut DuplexStream, sql: &[u8]) -> (String, u8) {
        send(c, b'Q', sql).await;
        let complete = recv(c).await;
        assert_eq!(complete.tag, b'C', "{complete:?}");
        let name = String::from_utf8_lossy(&complete.payload);
        let ready = recv(c).await;
        (name.trim_end_matches('\0').to_string(), ready.payload[0])
    }

    async fn expect_removed(c: &mut DuplexStream) {
        let told = tokio::time::timeout(Duration::from_secs(5), recv(c));
        let m = told.await.expect("told in time");
        assert_eq!(error_of(&m), ("FATAL".into(), "57P01".into()));
        let end = read_message(c, &mut BytesMut::new()).await;
        assert!(end.is_err(), "closed");
    }

    fn wrong_password() -> (String, String) {
        ("FATAL".into(), "28P01".into())
    }

    #[tokio::test]
    async fn a_new_password_is_required_at_once() {
        let (shared, _) = named_setup("one").await;
        let (mut before, _) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(answer(&mut before, b"BEGIN\0").await, ("one".into(), b'T'));
        // One has its challenge when the password changes.
        let (mut halfway, _session) = connect(&shared);
        let proof = login_until_proof(&mut halfway).await;
        reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;

        let refused = finish_login(&mut halfway, &proof).await;
        assert_eq!(refused.unwrap_err(), wrong_password());
        let refused = login_with(&shared, "pw").await;
        assert_eq!(refused.unwrap_err(), wrong_password());
        // Room for the login of `new`, which needs a connection of its own.
        assert_eq!(answer(&mut before, b"COMMIT\0").await.1, b'I');
        assert!(login_with(&shared, "new").await.is_ok());
        assert_eq!(answer(&mut before, b"SELECT\0").await, ("one".into(), b'I'));
        let pool = pool_now(&shared);
        assert_eq!(
            (pool.login_failures_total, pool.server_connects_total),
            (2, 2)
        );
    }

    /// A key at its limit of wrong passwords stays there when the password changes.
    #[tokio::test]
    async fn the_login_limit_outlives_a_password_change() {
        let (shared, _) = named_setup("one").await;
        for _ in 0..10 {
            let refused = login_with(&shared, "wrong").await;
            assert_eq!(refused.unwrap_err(), wrong_password());
        }
        reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
        // Refused before a challenge.
        let (mut c, _session) = connect(&shared);
        let mut body = 196_608u32.to_be_bytes().to_vec();
        body.extend_from_slice(b"user\0u\0database\0d\0\0");
        c.write_all(&((body.len() + 4) as u32).to_be_bytes())
            .await
            .unwrap();
        c.write_all(&body).await.unwrap();
        assert_eq!(error_of(&recv(&mut c).await).1, "53300");
    }

    #[tokio::test]
    async fn clients_of_a_removed_pool_are_closed_outside_a_transaction() {
        let (shared, _) = named_setup("one").await;
        let (mut busy, _) = login_with(&shared, "pw").await.unwrap();
        let (mut idle, _) = login_with(&shared, "pw").await.unwrap();
        let (mut waiting, _) = login_with(&shared, "pw").await.unwrap();
        let (mut halfway, _session) = connect(&shared);
        let proof = login_until_proof(&mut halfway).await;
        assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
        send(&mut waiting, b'Q', b"SELECT\0").await;
        becomes(&shared, "waiting", |s| s.pools[0].clients_waiting == 1).await;

        reconfigure(&shared, |c| c.pools.clear()).await;
        expect_removed(&mut waiting).await;
        let refused = finish_login(&mut halfway, &proof).await;
        assert_eq!(refused.unwrap_err(), wrong_password());
        let refused = login_with(&shared, "pw").await;
        assert_eq!(refused.unwrap_err(), wrong_password());
        let s = shared.snapshot();
        assert_eq!(s.node.login_failures_unknown_total, 2);
        assert_eq!(s.pools[0].login_failures_total, 0);

        // Told though it asks for nothing.
        expect_removed(&mut idle).await;

        // Inside its transaction the client goes on, and gets the reply that ends it.
        assert_eq!(answer(&mut busy, b"BEGIN again\0").await.1, b'T');
        becomes(&shared, "left by the others", |s| s.clients.len() == 1).await;
        let s = shared.snapshot();
        assert_eq!((s.pools.len(), s.pools[0].clients_active), (1, 1));
        assert_eq!(s.node.upstreams[0].servers, 1);
        assert_eq!(answer(&mut busy, b"COMMIT\0").await, ("one".into(), b'I'));
        expect_removed(&mut busy).await;
        becomes(&shared, "forgotten", |s| s.pools.is_empty()).await;
        assert_eq!(shared.snapshot().node.upstreams[0].servers, 0);
    }

    /// A pool that comes back while a client of its former self is in a transaction has one row, with the counters of
    /// both.
    #[tokio::test]
    async fn a_pool_that_comes_back_has_one_row() {
        let (shared, _) = named_setup("one").await;
        let (mut old, _) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(answer(&mut old, b"BEGIN\0").await.1, b'T');
        let whole = shared.config();
        reconfigure(&shared, |c| c.pools.clear()).await;
        reconfigure(&shared, |c| {
            *c = Config::clone(&whole);
            c.upstreams.get_mut("main").unwrap().upstream_max = 3;
        })
        .await;
        let (mut new, _) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(answer(&mut new, b"BEGIN\0").await.1, b'T');
        let s = shared.snapshot();
        assert_eq!((s.pools.len(), s.servers.len()), (1, 2));
        let row = &s.pools[0];
        assert_eq!((row.clients_active, row.servers_active), (2, 2));
        assert_eq!(row.queries_total, 2);
        assert_eq!(answer(&mut old, b"COMMIT\0").await.1, b'I');
        expect_removed(&mut old).await;
        assert_eq!(answer(&mut new, b"COMMIT\0").await.1, b'I');
        assert_eq!(answer(&mut new, b"SELECT\0").await.1, b'I');
    }

    #[tokio::test]
    async fn a_new_target_serves_the_next_transaction_and_cancels_reach_the_old_one() {
        let (shared, old_cancels) = named_setup("one").await;
        let (port, new_cancels) = named_server("two").await;
        let (mut c, messages) = login_with(&shared, "pw").await.unwrap();
        let key = messages.iter().find(|m| m.tag == b'K').unwrap().clone();
        assert_eq!(answer(&mut c, b"BEGIN\0").await, ("one".into(), b'T'));
        reconfigure(&shared, |c| {
            c.upstreams.get_mut("main").unwrap().port = port
        })
        .await;

        let mut packet = (12 + key.payload.len() as u32 - 4).to_be_bytes().to_vec();
        packet.extend_from_slice(&80_877_102u32.to_be_bytes());
        packet.extend_from_slice(&key.payload);
        let (mut cancel, _session) = connect(&shared);
        cancel.write_all(&packet).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while old_cancels.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the cancel follows the connection");

        assert_eq!(answer(&mut c, b"BEGIN\0").await, ("one".into(), b'T'));
        assert_eq!(answer(&mut c, b"COMMIT\0").await, ("one".into(), b'I'));
        // The next statement of the same client runs on the new server, and it is told what differs there.
        send(&mut c, b'Q', b"SELECT\0").await;
        let status = recv(&mut c).await;
        assert_eq!(&status.payload[..], b"server_version\0two\0");
        assert_eq!(&recv(&mut c).await.payload[..], b"two\0");
        assert_eq!(recv(&mut c).await.tag, b'Z');
        let (_later, messages) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(&messages[0].payload[..], b"server_version\0two\0");
        assert_eq!(new_cancels.load(Ordering::SeqCst), 0);
    }

    /// Nothing the old server said is told to a client that logs in after the change, even before anyone connected to
    /// the new one.
    #[tokio::test]
    async fn the_first_login_after_a_new_target_learns_from_the_new_server() {
        let (shared, _) = named_setup("one").await;
        let (port, _) = named_server("two").await;
        login_with(&shared, "pw").await.unwrap();
        reconfigure(&shared, |c| {
            c.upstreams.get_mut("main").unwrap().port = port
        })
        .await;
        let (_c, messages) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(&messages[0].payload[..], b"server_version\0two\0");
        // A new password there is not a new target.
        reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
        let (_c, messages) = login_with(&shared, "new").await.unwrap();
        assert_eq!(&messages[0].payload[..], b"server_version\0two\0");
        assert_eq!(pool_now(&shared).server_connects_total, 2);
    }

    #[tokio::test]
    async fn a_paused_pool_accepts_logins_after_its_password_changed() {
        let (shared, _) = named_setup("one").await;
        login_with(&shared, "pw").await.unwrap();
        let pool = shared.registry.pool(&shared.config().pools[0].key).unwrap();
        pool.pause().await;
        reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
        let login = tokio::time::timeout(Duration::from_secs(5), login_with(&shared, "new"));
        let (mut c, _) = login.await.expect("before the resume").unwrap();
        assert!(pool.is_paused());
        assert_eq!(pool_now(&shared).server_connects_total, 1);
        pool.resume();
        assert_eq!(answer(&mut c, b"SELECT\0").await, ("one".into(), b'I'));
    }

    /// Nothing is known of the new target and nothing can be learned: rather no login than the values of another server.
    #[tokio::test]
    async fn a_login_waits_while_a_pool_pointed_elsewhere_is_paused() {
        let (shared, _) = named_setup("one").await;
        login_with(&shared, "pw").await.unwrap();
        let pool = shared.registry.pool(&shared.config().pools[0].key).unwrap();
        pool.pause().await;
        reconfigure(&shared, |c| {
            c.pools[0].upstream_database = "d2".into();
            c.node.query_wait_timeout = Duration::from_millis(200);
        })
        .await;
        let start = Instant::now();
        let refused = login_with(&shared, "pw").await.unwrap_err();
        assert_eq!(refused, ("FATAL".into(), "53300".into()));
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert_eq!(pool_now(&shared).wait_timeouts_total, 1);
        pool.resume();
        assert!(login_with(&shared, "pw").await.is_ok());
    }

    /// A standby promoted in place says so on the connections it has: clients that look for a primary decide at login.
    /// What else changes on a connection may be the doing of its client, and is not told to others.
    #[tokio::test]
    async fn a_promotion_is_told_to_later_logins() {
        let (shared, _) = named_setup("one").await;
        let (mut c, _) = login_with(&shared, "pw").await.unwrap();
        send(&mut c, b'Q', b"PROMOTE\0").await;
        while recv(&mut c).await.tag != b'Z' {}
        let (_later, messages) = login_with(&shared, "pw").await.unwrap();
        let told: Vec<_> = messages.iter().filter(|m| m.tag == b'S').collect();
        let told: Vec<_> = told.iter().map(|m| &m.payload[..]).collect();
        let expected: [&[u8]; 2] = [b"in_hot_standby\0off\0", b"server_version\0one\0"];
        assert_eq!(told, expected);
    }

    /// A client logged in before a setting changed obeys the new value at its next wait.
    #[tokio::test]
    async fn settings_are_read_when_they_are_needed() {
        let (shared, _) = named_setup("one").await;
        let (mut busy, _) = login_with(&shared, "pw").await.unwrap();
        let (mut other, _) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
        reconfigure(&shared, |c| {
            c.node.query_wait_timeout = Duration::from_millis(100);
            c.node.idle_in_transaction_timeout = Some(Duration::from_secs(1));
            c.node.max_clients = 2;
        })
        .await;
        let start = Instant::now();
        send(&mut other, b'Q', b"SELECT\0").await;
        assert_eq!(error_of(&recv(&mut other).await).1, "53300");
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(recv(&mut other).await.tag, b'Z');
        assert_eq!(shared.snapshot().node.max_clients, 2);
        assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
        assert_eq!(error_of(&recv(&mut busy).await).1, "25P03");
    }

    #[tokio::test]
    async fn a_paused_pool_accepts_logins_and_holds_their_queries() {
        let (shared, _) = named_setup("one").await;
        login_with(&shared, "pw").await.unwrap();
        let key = shared.config().pools[0].key.clone();
        let pool = shared.registry.pool(&key).unwrap();
        pool.pause().await;
        let (mut c, _) = login_with(&shared, "pw").await.unwrap();
        send(&mut c, b'Q', b"SELECT\0").await;
        becomes(&shared, "waiting", |s| s.pools[0].clients_waiting == 1).await;
        let row = pool_now(&shared);
        assert_eq!(
            (row.paused, row.servers_active + row.servers_idle),
            (true, 0)
        );
        pool.resume();
        assert_eq!(&recv(&mut c).await.payload[..], b"one\0");
        assert!(!pool_now(&shared).paused);
    }

    /// A replaced configuration holds the old passwords: nothing may keep it, not even a client that says nothing.
    #[tokio::test]
    async fn an_idle_client_does_not_keep_a_replaced_configuration() {
        let (shared, _) = named_setup("one").await;
        let (mut idle, _) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(answer(&mut idle, b"SELECT\0").await.1, b'I');
        let old = Arc::downgrade(&shared.config());
        reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while old.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old configuration is dropped");
        assert_eq!(answer(&mut idle, b"SELECT\0").await.1, b'I');
    }

    /// Nor does a removed pool, though a client may stay in a transaction there: neither the configuration, with
    /// everyone's passwords, nor its own password.
    #[tokio::test]
    async fn a_removed_pool_does_not_keep_the_configuration() {
        let (shared, _) = named_setup("one").await;
        let (mut busy, _) = login_with(&shared, "pw").await.unwrap();
        assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
        let key = shared.config().pools[0].key.clone();
        let pool = shared.registry.pool(&key).unwrap();
        let old = Arc::downgrade(&shared.config());
        reconfigure(&shared, |c| c.pools.clear()).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while old.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old configuration is dropped");
        assert_eq!(pool.config().password.expose(), "");
        assert_eq!(answer(&mut busy, b"COMMIT\0").await.1, b'I');
        expect_removed(&mut busy).await;
    }
    #[tokio::test]
    async fn a_reload_counts_and_an_invalid_one_only_says_why() {
        let (shared, _) = named_setup("one").await;
        let state = || {
            let node = shared.snapshot().node;
            (node.config_generation, node.config_error)
        };
        let old = shared.config();
        let mut new = Config::clone(&old);
        new.pools.push(new.pools[0].clone());
        new.node.max_clients = 7;
        assert!(matches!(
            shared.reload(new.clone()).await,
            Err(ConfigError::DuplicatePool(_))
        ));
        assert_eq!(state(), (1, Some("duplicate pool d/u".into())));
        assert!(Arc::ptr_eq(&old, &shared.config()), "nothing changed");

        // The proxy could not be started with it.
        new.pools.pop();
        new.node.client_tls = Some(ClientTls {
            cert_pem: b"marker".to_vec(),
            key_pem: Secret::new("marker".into()),
            required: false,
        });
        let refused = shared.reload(new.clone()).await.unwrap_err();
        assert_eq!(refused.field(), Some("node.tls.cert_file"));
        assert!(!state().1.unwrap().contains("marker"));
        assert_eq!(shared.config().node.max_clients, 5000);

        new.node.client_tls = None;
        new.node.listen.set_port(1);
        let diff = shared.reload(new.clone()).await.unwrap();
        assert_eq!(diff.node.settings, ["max_clients"]);
        assert_eq!(diff.restart_required, ["node.listen"]);
        assert_eq!(state(), (2, None));
        assert_eq!(shared.config().node.max_clients, 7);
        // What needs a restart is reported as long as it differs.
        let diff = shared.reload(new).await.unwrap();
        assert_eq!(diff.restart_required, ["node.listen"]);
        assert!(diff.node.settings.is_empty());
        assert_eq!(state().0, 3);
    }

    /// Neither the replaced configuration nor one that was refused stays in memory with its passwords.
    #[tokio::test]
    async fn a_reload_leaves_no_old_configuration() {
        let (shared, _) = named_setup("one").await;
        let (mut idle, _) = login_with(&shared, "pw").await.unwrap();
        let old = Arc::downgrade(&shared.config());
        let mut new = Config::clone(&shared.config());
        new.pools[0].password = Secret::new("new".into());
        new.node.listen.set_port(1);
        shared.reload(new).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while old.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old configuration is dropped");
        assert_eq!(Arc::strong_count(&shared.config()), 2, "in force, and here");
        assert_eq!(answer(&mut idle, b"SELECT\0").await.1, b'I');
    }

    /// The first is still deriving verifiers when the second is asked for.
    #[tokio::test]
    async fn the_last_of_concurrent_reloads_wins() {
        let (shared, _) = named_setup("one").await;
        let mut first = Config::clone(&shared.config());
        for i in 0..20 {
            let mut pool = first.pools[0].clone();
            pool.key.user = format!("u{i}");
            first.pools.push(pool);
        }
        let mut last = Config::clone(&shared.config());
        last.node.max_clients = 7;
        let (a, b) = tokio::join!(shared.reload(first), shared.reload(last));
        assert_eq!(a.unwrap().added.len(), 20);
        assert_eq!(b.unwrap().removed.len(), 20);
        let config = shared.config();
        assert_eq!((config.pools.len(), config.node.max_clients), (1, 7));
        assert_eq!(shared.snapshot().node.config_generation, 3);
    }

    async fn expect_shutdown(c: &mut DuplexStream) {
        let m = recv(c).await;
        assert_eq!(error_of(&m), ("FATAL".into(), "57P01".into()));
        let text = String::from_utf8_lossy(&m.payload).into_owned();
        assert!(text.contains(SHUTTING_DOWN), "{text}");
        assert!(read_message(c, &mut BytesMut::new()).await.is_err());
    }

    /// One client in a transaction, one idle, one waiting for the only connection, and one that is logging in.
    #[tokio::test]
    async fn a_shutdown_waits_only_for_transactions() {
        let (shared, _) = named_setup("one").await;
        let (mut busy, busy_session) = logged_in(&shared).await;
        let (mut idle, idle_session) = logged_in(&shared).await;
        let (mut waiting, waiting_session) = logged_in(&shared).await;
        let (mut halfway, halfway_session) = connect(&shared);
        let proof = login_until_proof(&mut halfway).await;
        assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
        send(&mut waiting, b'Q', b"SELECT\0").await;
        becomes(&shared, "waiting", |s| s.pools[0].clients_waiting == 1).await;

        shared.begin_shutdown();
        expect_shutdown(&mut idle).await;
        expect_shutdown(&mut waiting).await;
        finish_login(&mut halfway, &proof).await.unwrap();
        expect_shutdown(&mut halfway).await;
        drop((idle, waiting, halfway));
        for session in [idle_session, waiting_session, halfway_session] {
            let ended = session.await.unwrap();
            assert!(matches!(ended, Err(SessionError::ShuttingDown)));
        }
        assert_eq!(shared.open_sockets(), 1);
        assert_eq!(answer(&mut busy, b"BEGIN again\0").await.1, b'T');
        assert_eq!(answer(&mut busy, b"COMMIT\0").await.1, b'I');
        expect_shutdown(&mut busy).await;
        drop(busy);
        assert!(busy_session.await.unwrap().is_err());
        assert_eq!((shared.open_sockets(), shared.clients_cut()), (0, 0));
        assert_eq!(pool_now(&shared).servers_idle, 1);
        shared.registry.close_idle();
        assert_eq!(pool_now(&shared).servers_idle, 0);
    }

    /// A scripted PostgreSQL for one connection that answers `BEGIN` and nothing else. Returns the tags of the messages
    /// it got.
    async fn stuck_server() -> (u16, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let (mut buf, mut tags) = (BytesMut::new(), String::new());
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                tags.push(m.tag as char);
                if m.payload.starts_with(b"BEGIN") {
                    let mut r = command_complete("BEGIN").to_vec();
                    r.extend_from_slice(&ready_for_query(b'T'));
                    s.write_all(&r).await.unwrap();
                }
            }
            tags
        });
        (port, server)
    }

    /// The client is told that its server connection is lost, which can take a while if it does not read. What was kept to
    /// put the replies of its batch in order goes before that: here a statement whose `Close` was not answered.
    #[tokio::test]
    async fn a_lost_batch_is_not_kept_for_the_farewell() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let mut buf = BytesMut::new();
            // The first batch is answered, the second one is not.
            while read_message(&mut s, &mut buf).await.unwrap().tag != b'S' {}
            let mut out = BytesMut::new();
            write_message(&mut out, b'1', &[]);
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            while read_message(&mut s, &mut buf).await.unwrap().tag != b'S' {}
        });
        let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
        let shared = Arc::new(shared.await.unwrap());
        // Too small for the farewell.
        let (mut c, server_side) = tokio::io::duplex(16);
        let peer = "127.0.0.1:1".parse().unwrap();
        let admitted = shared.admit(peer).unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        login(&mut c).await;
        let text = [&b"s\0select '"[..], &[b'x'; 20_000], b"'\0\0\0"].concat();
        send(&mut c, b'P', &text).await;
        send(&mut c, b'S', &[]).await;
        assert_eq!(until_ready(&mut c).await, "1ZI");
        let used = |s: &Shared<UpstreamConnector>| s.snapshot().node.memory_used;
        assert!(used(&shared) > 20_000);
        send(&mut c, b'E', &[0; 5]).await;
        send(&mut c, b'C', b"Ss\0").await;
        send(&mut c, b'S', &[]).await;
        becomes(&shared, "lost", |s| s.node.upstreams[0].servers == 0).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !session.is_finished(),
            "the client has not read the farewell"
        );
        assert_eq!(used(&shared), 0);
        assert_eq!(error_of(&recv(&mut c).await).1, "08006");
    }

    /// A client that left in a transaction is not cut, though its connection is still being rolled back.
    #[tokio::test]
    async fn a_client_that_left_is_not_counted_as_cut() {
        let (port, server) = stuck_server().await;
        let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
        let shared = Arc::new(shared.await.unwrap());
        let (mut gone, session) = logged_in(&shared).await;
        assert_eq!(answer(&mut gone, b"BEGIN\0").await.1, b'T');
        drop(gone);
        shared.begin_shutdown();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(shared.clients(), 1, "the rollback is not answered");
        shared.end_shutdown();
        assert!(session.await.unwrap().is_ok(), "it closed the connection");
        assert_eq!((shared.clients(), shared.clients_cut()), (0, 0));
        let server = tokio::time::timeout(Duration::from_secs(5), server).await;
        assert!(server.unwrap().unwrap().starts_with("QQ"));
        assert_eq!(shared.snapshot().node.upstreams[0].servers, 0);
    }

    /// A cancel in flight holds up the connection, not the reply that ended the transaction.
    #[tokio::test]
    async fn a_reply_does_not_wait_for_cancels_in_flight() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancelling = Arc::new(AtomicUsize::new(0));
        let seen = cancelling.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                if let crate::protocol::Startup::Cancel { .. } = read_startup(&mut s).await.unwrap()
                {
                    // Open for as long as the test runs.
                    held.push(s);
                    seen.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                tokio::spawn(async move {
                    let mut out = BytesMut::new();
                    write_message(&mut out, b'R', &0i32.to_be_bytes());
                    out.extend_from_slice(&backend_key_data(1, &[0; 4]));
                    out.extend_from_slice(&ready_for_query(b'I'));
                    s.write_all(&out).await.unwrap();
                    let mut buf = BytesMut::new();
                    while let Ok(m) = read_message(&mut s, &mut buf).await {
                        let begins = m.payload.starts_with(b"BEGIN");
                        let mut r = command_complete("DONE").to_vec();
                        r.extend_from_slice(&ready_for_query(if begins { b'T' } else { b'I' }));
                        if s.write_all(&r).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
        let shared = Arc::new(shared.await.unwrap());
        let (mut c, messages) = login_with(&shared, "pw").await.unwrap();
        let key = messages.iter().find(|m| m.tag == b'K').unwrap().clone();
        assert_eq!(answer(&mut c, b"BEGIN\0").await.1, b'T');
        let mut packet = (12 + key.payload.len() as u32 - 4).to_be_bytes().to_vec();
        packet.extend_from_slice(&80_877_102u32.to_be_bytes());
        packet.extend_from_slice(&key.payload);
        let (mut cancel, _session) = connect(&shared);
        cancel.write_all(&packet).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while cancelling.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the cancel reached the server");

        shared.begin_shutdown();
        send(&mut c, b'Q', b"COMMIT\0").await;
        // Before the 2 s that the cancel may take are over.
        tokio::time::sleep(Duration::from_millis(300)).await;
        shared.end_shutdown();
        let complete = recv(&mut c).await;
        assert_eq!(
            (complete.tag, &complete.payload[..]),
            (b'C', &b"DONE\0"[..])
        );
        assert_eq!(recv(&mut c).await.payload[..], b"I"[..]);
    }

    /// The server is told, and the client too unless it was in the middle of a message.
    #[tokio::test]
    async fn the_end_of_the_shutdown_cuts_who_is_left() {
        let (port, server) = stuck_server().await;
        let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
        let shared = Arc::new(shared.await.unwrap());
        let (mut busy, session) = logged_in(&shared).await;
        send(&mut busy, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut busy).await, "CZT");
        send(&mut busy, b'Q', b"SLOW\0").await;
        becomes(&shared, "sent", |s| s.pools[0].queries_total == 2).await;
        shared.begin_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(shared.clients(), 1);
        shared.end_shutdown();
        expect_shutdown(&mut busy).await;
        assert!(session.await.unwrap().is_err());
        assert_eq!((shared.clients(), shared.clients_cut()), (0, 1));
        let server = tokio::time::timeout(Duration::from_secs(5), server).await;
        assert_eq!(server.unwrap().unwrap(), "QQX");
        assert_eq!(shared.snapshot().node.upstreams[0].servers, 0);
    }
}
