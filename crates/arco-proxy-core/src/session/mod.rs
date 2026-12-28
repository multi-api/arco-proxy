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
//! connection is held) and the session parameters, all bounded for each client; and what is read of a server's reply. A
//! message of a server longer than 64 KiB is passed on in parts of at most that ([`large`]), and no part is read before the
//! client has taken the one before. Only the kinds that are read whole (a parameter report, the tag of a command) are held
//! up to 1 MiB. One that is longer, or any that is longer than `max_server_message`, is refused by its header: the
//! connection is closed, as one that was lost, and the client told why.
//!
//! # Statements that went stale
//!
//! A batch that a shared statement fails with `0A000` after a schema change is sent once more, with the statement
//! prepared again, if nothing of it can have run and the client learns of the change: it started outside a transaction,
//! ends with `Sync`, no `Execute` was answered before the error, and it asks for the statement's description before its
//! first `Execute` (see [`Retry`]). No reply is held back for this: replies are written to the client in
//! chunks or at ReadyForQuery anyway, and the first write ends the chance of a second send. So does a message longer than
//! 64 KiB, the error itself included, since it is not held. In every other case the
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
//! The codec's `read_message` is not cancel-safe, and the session does not use it. It relays in the direction the protocol
//! dictates, one side at a time: after a `Query` it reads the server until ReadyForQuery. During copy-out the client has
//! nothing to send. Only during COPY FROM STDIN (after CopyInResponse) does it wait for both sides: for the client until
//! CopyDone or CopyFail, and for the server, which can send notices or give the COPY up. The client side is read with
//! [`FrontendReader`] and the server with `ServerConn::receive`, whose buffers survive a cancelled read, so that race, and
//! the one of an idle client's next message against the shutdown signal, are cancel-safe by construction; so is that of a
//! wait for a connection. The end of a shutdown stops a session anywhere, and then its server connection is closed. A batch,
//! and the data of a COPY, are written with `ServerConn::send_or_recv`, which reads what the server sends while the write is
//! blocked, so neither can deadlock against the server.

mod batch;
mod checkout;
mod client_io;
mod copy;
mod error;
mod events;
mod extended;
pub(crate) mod fuzzing;
mod large;
mod limiter;
pub mod params;
mod shared;
mod simple;
mod startup;
pub mod statements;
mod stream;

pub(crate) use client_io::linger;
pub use error::SessionError;
pub use events::config_rejected as log_config_rejected;
pub use limiter::{AuthLimiter, LoginAttempt, Verdict};
pub(crate) use shared::Place;
pub use shared::{Shared, Unauthenticated};
pub(crate) use startup::{auth_request, negotiate, prove, write_flush};
pub(crate) use stream::FrontendReader;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::cancel::CancelKey;
use crate::memory::Reservation;
use crate::pool::{Checkout, Connector, Pool};
use crate::protocol::{
    CodecError, MAX_MESSAGE_LEN, Message, backend_key_data, error_response, parameter_status,
    ready_for_query,
};
use crate::server::ServerConn;
use crate::stats;
use crate::stats::Refusal;

use batch::{ReplyMemory, Retry};
use extended::Replies;
use params::SessionParams;
use shared::{Phase, reached};
use statements::ClientStatements;
use stream::{Admission, Counted, Incoming};

/// Bound on the ROLLBACK sent for a client that left inside a transaction, and on each reply to what the proxy asks after a
/// COPY that failed; past it the connection is closed.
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
const REPLY_TOO_LARGE: &str = "the server connection was closed: a message of the reply exceeds max_server_message, or 1 MiB \
     if it is the report of a parameter or the end of a statement";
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
    let (mut pool, mut cut_short) = (None, false);
    let result = session(stream, peer, &shared, admitted, &mut pool, &mut cut_short).await;
    let events = &shared.events;
    events.client_ended(peer, pool.as_deref(), cut_short, &result);
    result
}

/// [`serve_client`] without its last line in the log. Sets `pool` once the client has logged in, and `cut_short` at the end:
/// something the client was being sent is not written to its end.
async fn session<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    peer: SocketAddr,
    shared: &Arc<Shared<impl Connector<Conn = ServerConn>>>,
    admitted: Unauthenticated,
    pool: &mut Option<Arc<stats::Pool>>,
    cut_short: &mut bool,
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
    let places = login.places;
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
        #[cfg(test)]
        most_out: 0,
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
        mid_message: false,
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
            *cut_short = session.is_cut_short();
            return Err(SessionError::ShuttingDown);
        }
    };
    *cut_short = session.is_cut_short();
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
        drop(places);
        tokio::select! {
            () = linger(stream) => {}
            () = reached(&mut shutdown, Phase::Ending) => {}
        }
    }
    result
}

struct Session<S, C: Connector> {
    stream: Counted<S>,
    reader: FrontendReader,
    /// Bytes waiting to be written to the client.
    out: BytesMut,
    /// The most room `out` had when it was written.
    #[cfg(test)]
    most_out: usize,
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
    /// A message is partly sent: its first byte was handed to the client's write path and its last was not. From then
    /// the proxy writes nothing of its own to the client ([`Session::farewell`], [`Session::say`]).
    mid_message: bool,
    /// The client's session parameters, replayed on each connection it checks out.
    params: SessionParams,
    /// The client's cancel pid, linked to the held connection.
    cancel_pid: i32,
    /// What snapshots show of the client.
    client: Arc<stats::Client>,
    peer: SocketAddr,
    shutdown: watch::Receiver<Phase>,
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
        self.say(&ready_for_query(b'I')).await?;
        self.flush().await
    }

    /// The client has the start of a message and will not get the rest of it.
    fn is_cut_short(&self) -> bool {
        self.mid_message || !self.out.is_empty()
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
                    let refusal = error_response("ERROR", "0A000", FUNCTION_CALL_UNSUPPORTED);
                    self.say(&refusal).await?;
                    let status = self.tx_status();
                    self.say(&ready_for_query(status)).await?;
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
}

#[cfg(test)]
mod tests;
