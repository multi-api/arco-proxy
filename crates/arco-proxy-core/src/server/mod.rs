//! One connection from the proxy to an upstream PostgreSQL server: connect, TLS, authenticate, send and receive.
//!
//! [`ServerConn::send`] is not cancel-safe (a partly written message would corrupt the stream): never race it in
//! `tokio::select!` and drop the connection if it is cancelled. To write a long batch without deadlocking against a server
//! that blocks on its own output, use [`ServerConn::send_or_recv`].
//!
//! A long message is never held whole: [`ServerConn::receive`] gives one in parts ([`LargeReply`]).

mod auth;
mod outgoing;
mod tls;

use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice, Write as _};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};

pub(crate) use auth::parse_any;
use auth::{StartupResult, authenticate, parse_error, parse_parameter_status, startup_packet};
pub use outgoing::{Outgoing, WritePos};
pub(crate) use tls::{check_extra_ca, negotiate_tls};

use crate::cancel::ServerTarget;
use crate::config::{NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls};
use crate::protocol::{CodecError, MAX_MESSAGE_LEN, Message, write_message};
use crate::session::params::ServerSession;
use crate::session::statements::ServerStatements;

/// Payloads at least this large are sent by reference instead of being copied into the outgoing buffer.
pub(crate) const BY_REFERENCE: usize = 8 * 1024;
/// The most bytes copied into one buffer.
const PART: usize = 64 * 1024;
/// The text of a statement is sent by reference from this length on: a batch can have it sent at every message.
pub(crate) const SHARED_TEXT: usize = 128;
/// Buffers written with one call to the operating system or to TLS.
const SLICES: usize = 32;

/// Room made in the receive buffer when it is not known what comes. A message that announces more is received in parts
/// of at most this size.
pub(crate) const READ_CHUNK: usize = 64 * 1024;

/// Longest message of a kind the proxy reads whole (ParameterStatus, CommandComplete, ReadyForQuery, BackendKeyData).
const MAX_WHOLE: usize = 1024 * 1024;

/// What [`ServerConn::receive`] gives.
#[derive(Debug)]
pub(crate) enum Received {
    Whole(Message),
    Large(LargeReply),
}

impl Received {
    pub(crate) fn tag(&self) -> u8 {
        match self {
            Self::Whole(msg) => msg.tag,
            Self::Large(large) => large.tag,
        }
    }
}

/// The header of a message longer than [`READ_CHUNK`] (64 KiB), and its first part.
pub(crate) struct LargeReply {
    pub tag: u8,
    /// The length the header announces: that of the body, and 4.
    pub len: usize,
    /// The body up to where the message has filled a chunk. Of an error it has the severity and the SQLSTATE, which
    /// PostgreSQL sends first.
    pub first: Bytes,
}

/// What the receive buffer has.
enum Buffered {
    Next(Received),
    /// Not enough of the next message: that many bytes are needed, counted from its first.
    Needs(usize),
}

/// Without the content, as for a [`Message`].
impl fmt::Debug for LargeReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LargeReply")
            .field("tag", &(self.tag as char))
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// Why talking to an upstream server failed. Never carries a password or query text.
#[derive(Debug)]
pub enum ServerError {
    /// The upstream's host name could not be resolved.
    Resolve(io::Error),
    /// TCP connect or later I/O failure.
    Connect(io::Error),
    /// TLS could not be negotiated or the certificate was rejected.
    Tls(String),
    /// Authentication failed. The text is built here, or is the SQLSTATE and message the server gave.
    Auth(String),
    Protocol(&'static str),
    /// A message of a reply announced more than `max_server_message`, or than [`MAX_WHOLE`] if it is of a kind that is
    /// read whole. Its body was not read.
    ReplyTooLarge,
    /// The rows of a query of the proxy's own ([`ServerConn::rows`]) would take more memory than it allows, or one of
    /// them is longer than 64 KiB. The reply was read to its end: the connection stays usable.
    QueryReplyTooLarge {
        bytes: usize,
        max_bytes: usize,
    },
    /// The server answered with an ErrorResponse (after authentication). `sqlstate` is its code.
    Fatal {
        sqlstate: String,
    },
    Timeout,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve(e) => write!(f, "cannot resolve the upstream host: {e}"),
            Self::Connect(e) => write!(f, "upstream i/o error: {e}"),
            Self::Tls(m) => write!(f, "upstream TLS error: {m}"),
            Self::Auth(m) => write!(f, "upstream authentication failed: {m}"),
            Self::Protocol(m) => write!(f, "upstream protocol error: {m}"),
            Self::ReplyTooLarge => f.write_str(
                "a message of the upstream exceeds max_server_message or the limit of its kind",
            ),
            Self::QueryReplyTooLarge { bytes, max_bytes } => write!(
                f,
                "the reply of an internal query was larger than allowed: {bytes} bytes, at most {max_bytes}"
            ),
            Self::Fatal { sqlstate } => write!(f, "upstream server error {sqlstate}"),
            Self::Timeout => f.write_str("timed out connecting to the upstream server"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(e) | Self::Connect(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CodecError> for ServerError {
    fn from(e: CodecError) -> Self {
        match e {
            CodecError::Io(e) => Self::Connect(e),
            CodecError::TooLarge { .. } => Self::Protocol("server message too large"),
            CodecError::Malformed(m) => Self::Protocol(m),
        }
    }
}

/// `Terminate`: how a client says goodbye.
const TERMINATE: [u8; 5] = [b'X', 0, 0, 0, 4];

/// The stream to a server, with what the pool needs beyond reading and writing. Neither method waits.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {
    /// Whether anything waits to be read: bytes, the end of the stream or an error. Reads nothing away.
    fn has_pending(&mut self) -> bool;
    /// Sends [`TERMINATE`] if the socket takes it now.
    fn try_terminate(&mut self);
}

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

impl Io for TcpStream {
    fn has_pending(&mut self) -> bool {
        // Asks the kernel: tokio's own `try_` and `poll_` calls answer from the last readiness it was told of, which
        // on a busy runtime can be older than a close that has already arrived.
        let mut byte = [MaybeUninit::uninit()];
        match SockRef::from(&*self).peek(&mut byte) {
            Err(e) => e.kind() != io::ErrorKind::WouldBlock,
            Ok(_) => true,
        }
    }

    fn try_terminate(&mut self) {
        let _ = self.try_write(&TERMINATE);
    }
}

impl Io for TlsStream {
    fn has_pending(&mut self) -> bool {
        let (tcp, tls) = self.get_mut();
        // A TLS record still in the socket counts whatever is in it; data may also be decrypted already.
        tcp.has_pending()
            || match tls.process_new_packets() {
                Ok(state) => state.plaintext_bytes_to_read() > 0 || state.peer_has_closed(),
                Err(_) => true,
            }
    }

    fn try_terminate(&mut self) {
        let (tcp, tls) = self.get_mut();
        if tls.writer().write_all(&TERMINATE).is_err() {
            return;
        }
        while tls.wants_write() {
            match tls.write_tls(&mut TryWrite(tcp)) {
                Ok(n) if n > 0 => {}
                _ => return,
            }
        }
    }
}

/// Writes what the socket takes now; `WouldBlock` otherwise.
struct TryWrite<'a>(&'a TcpStream);

impl io::Write for TryWrite<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The parameter by which a server (14 and later) says whether it is a standby. It changes on open connections when
/// that one is promoted, and no client can set it.
pub(crate) const IN_HOT_STANDBY: &str = "in_hot_standby";

/// An authenticated connection to a server, owned by one pool for its whole life.
pub struct ServerConn {
    /// When the server last reported [`IN_HOT_STANDBY`] anew, until it is asked for.
    standby_reported: Option<Instant>,
    stream: Box<dyn Io>,
    /// Bytes read from the server that are not yet returned as messages.
    buf: BytesMut,
    /// How much of the body of a large message [`Self::receive`] and [`Self::next_part`] have not returned yet.
    large_left: usize,
    /// Set at creation, never changed: private so that nothing can move the connection to another pool.
    pool: PoolKey,
    pub backend_pid: i32,
    /// Cancel key from BackendKeyData. A secret: not part of `Debug`.
    pub backend_key: Bytes,
    /// ParameterStatus values as last reported by the server.
    pub params: BTreeMap<String, String>,
    pub created_at: Instant,
    pub last_used: Instant,
    tx_status: u8,
    /// A write was begun and not finished: what the server got may end in the middle of a message.
    writing: bool,
    /// `max_server_message` when the connection was last taken from its pool.
    max_message: usize,
    /// Prepared statements this connection has; they go away with it.
    statements: ServerStatements,
    /// Session parameters the proxy brought this connection to, and whether something unknown changed them.
    session: ServerSession,
    /// Where a CancelRequest for this connection goes.
    cancel_target: Arc<ServerTarget>,
}

impl fmt::Debug for ServerConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConn")
            .field("pool", &self.pool)
            .field("backend_pid", &self.backend_pid)
            .field("tx_status", &(self.tx_status as char))
            .finish_non_exhaustive()
    }
}

impl ServerConn {
    /// Resolves `upstream.host` (on every call), connects, negotiates TLS per `upstream.tls`, authenticates with SCRAM or
    /// MD5 as the server asks and reads up to the first ReadyForQuery. `timeout` bounds all of it.
    ///
    /// The startup packet carries `user` (the pool's user), `database` (the pool's `upstream_database`) and
    /// `startup_params`; entries of `startup_params` named `user` or `database` are ignored.
    pub async fn connect(
        upstream: &Upstream,
        pool: &PoolConfig,
        startup_params: &[(String, String)],
        timeout: Duration,
    ) -> Result<Self, ServerError> {
        let connect = Self::connect_unbounded(upstream, pool, startup_params);
        match tokio::time::timeout(timeout, connect).await {
            Ok(r) => r,
            Err(_) => Err(ServerError::Timeout),
        }
    }

    /// [`Self::connect`] for a caller that has a limit of its own.
    pub(crate) async fn connect_unbounded(
        upstream: &Upstream,
        pool: &PoolConfig,
        startup_params: &[(String, String)],
    ) -> Result<Self, ServerError> {
        let startup = startup_packet(&pool.key.user, &pool.upstream_database, startup_params)?;
        // Resolved anew for every connection, so that a host that moves is followed; in a step of its own, so that a
        // failed lookup is not mistaken for a failed connect.
        let addrs: Vec<SocketAddr> = lookup_host((upstream.host.as_str(), upstream.port))
            .await
            .map_err(ServerError::Resolve)?
            .collect();
        let tcp = TcpStream::connect(&addrs[..])
            .await
            .map_err(ServerError::Connect)?;
        let _ = tcp.set_nodelay(true);
        crate::sockopt::server(&tcp);
        let addr = tcp.peer_addr().map_err(ServerError::Connect)?;
        let mut stream: Box<dyn Io> = match &upstream.tls {
            UpstreamTls::Disable => Box::new(tcp),
            tls => Box::new(negotiate_tls(tcp, &upstream.host, tls).await?),
        };
        stream
            .write_all(&startup)
            .await
            .map_err(ServerError::Connect)?;

        let mut conn_info = StartupResult::default();
        // Its buffer reads no byte beyond the login, and is not kept: a report can have made it long.
        authenticate(&mut stream, &mut BytesMut::new(), pool, &mut conn_info).await?;
        let now = Instant::now();
        let cancel_target = Arc::new(ServerTarget {
            pool: pool.key.clone(),
            addr,
            tls: upstream.tls.clone(),
            host: upstream.host.clone(),
            backend_pid: conn_info.pid,
            backend_key: conn_info.key.clone(),
        });
        Ok(Self {
            standby_reported: None,
            stream,
            buf: BytesMut::new(),
            large_left: 0,
            pool: pool.key.clone(),
            backend_pid: conn_info.pid,
            backend_key: conn_info.key,
            params: conn_info.params,
            created_at: now,
            last_used: now,
            tx_status: conn_info.tx_status,
            writing: false,
            max_message: MAX_MESSAGE_LEN,
            statements: ServerStatements::new(NodeConfig::default().prepared_cache_size),
            session: ServerSession::default(),
            cancel_target,
        })
    }

    /// Where a CancelRequest for this connection goes: the address it is connected to, the upstream's TLS mode and
    /// the server's cancel key.
    pub fn cancel_target(&self) -> Arc<ServerTarget> {
        self.cancel_target.clone()
    }

    /// The value of [`IN_HOT_STANDBY`] and when it was reported, if that was after the connection was opened and since
    /// the last call.
    pub(crate) fn take_standby_report(&mut self) -> Option<(Instant, &str)> {
        let at = self.standby_reported.take()?;
        Some((at, self.params.get(IN_HOT_STANDBY)?))
    }

    /// Sets the size of the prepared statement cache, emptying it. For the connector, right after `connect`.
    pub(crate) fn with_statement_cache(mut self, capacity: usize) -> Self {
        self.statements = ServerStatements::new(capacity);
        self
    }

    /// The longest message accepted from the server from now on. For the session, whenever it takes the connection from
    /// its pool: nothing is under way then.
    pub(crate) fn set_max_message(&mut self, max: usize) {
        self.max_message = max;
    }

    /// The prepared statements this connection has.
    pub fn statements(&self) -> &ServerStatements {
        &self.statements
    }

    /// For the session, which keeps the cache in step with what it sends.
    pub(crate) fn statements_mut(&mut self) -> &mut ServerStatements {
        &mut self.statements
    }

    /// The session parameters this connection has, as far as the proxy knows.
    pub fn session(&self) -> &ServerSession {
        &self.session
    }

    /// For the session, which keeps the record in step with what runs on the connection.
    pub(crate) fn session_mut(&mut self) -> &mut ServerSession {
        &mut self.session
    }

    /// See [`Self::set_max_message`].
    pub(crate) fn max_message(&self) -> usize {
        self.max_message
    }

    /// Outside a transaction: marks the session parameters unless what the server last reported goes with their record.
    /// Returns the names of those that do not.
    ///
    /// The statements that were for the transaction only are forgotten. They are closed on the server with the next batch;
    /// only if they are too many is the connection marked for them, since a reset closes them as well.
    pub(crate) fn compare_session(&mut self) -> Vec<String> {
        if !self.statements.retire_unshared() {
            self.session.mark_dirty();
        }
        self.session.compare(&self.params)
    }

    /// Writes `out` to the server and flushes.
    pub(crate) async fn send_out(&mut self, out: &Outgoing) -> Result<(), ServerError> {
        self.send_rest(out, &mut WritePos::default()).await
    }

    /// Writes what is left of `out` (from `pos`) and flushes, without reading: for a server that has nothing to say.
    pub(crate) async fn send_rest(
        &mut self,
        out: &Outgoing,
        pos: &mut WritePos,
    ) -> Result<(), ServerError> {
        self.writing = true;
        poll_fn(|cx| self.poll_write(cx, out.parts(), pos)).await?;
        self.writing = false;
        Ok(())
    }

    /// Writes `bytes` (already framed messages) to the server and flushes.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), ServerError> {
        self.writing = true;
        self.stream
            .write_all(bytes)
            .await
            .map_err(ServerError::Connect)?;
        self.stream.flush().await.map_err(ServerError::Connect)?;
        self.writing = false;
        Ok(())
    }

    /// Reads the next message, one that announces more than 64 KiB only up to its first part: [`Self::next_part`] gives the
    /// rest, all of which has to be read before the next message. Keeps `params` current on ParameterStatus and
    /// `tx_status` on ReadyForQuery; the messages that takes are always whole.
    ///
    /// A message that is too long is refused by its header, before anything of it is returned. Cancel-safe.
    pub(crate) async fn receive(&mut self) -> Result<Received, ServerError> {
        loop {
            match self.take_received()? {
                Buffered::Next(received) => return Ok(received),
                Buffered::Needs(bytes) => self.fill(bytes).await?,
            }
        }
    }

    /// The next part of the large message, at most 64 KiB; None after its last. Cancel-safe.
    pub(crate) async fn next_part(&mut self) -> Result<Option<Bytes>, ServerError> {
        if self.large_left == 0 {
            return Ok(None);
        }
        self.fill(1).await?;
        let len = self.large_left.min(self.buf.len()).min(READ_CHUNK);
        self.large_left -= len;
        Ok(Some(self.buf.split_to(len).freeze()))
    }

    /// Reads the parts of the large message that are left, if any, and throws them away.
    pub(crate) async fn skip_parts(&mut self) -> Result<(), ServerError> {
        while self.next_part().await?.is_some() {}
        Ok(())
    }

    /// Reads until `need` bytes are in the buffer: never more than that or a chunk in all. Cancel-safe: what was read stays
    /// in the buffer.
    async fn fill(&mut self, need: usize) -> Result<(), ServerError> {
        while self.buf.len() < need {
            poll_fn(|cx| self.poll_fill(cx, need)).await?;
        }
        Ok(())
    }

    /// One read towards `need` bytes, which are more than the buffer has. The buffer has room for exactly a chunk, or for
    /// `need` bytes if that is more: whoever takes a message longer than a chunk gives that room back.
    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<Result<(), ServerError>> {
        let room = need.max(READ_CHUNK);
        if !self.buf.try_reclaim(room - self.buf.len()) {
            // Not `reserve`, which can double what is there.
            let mut buf = BytesMut::with_capacity(room);
            buf.extend_from_slice(&self.buf);
            self.buf = buf;
        }
        let free = room - self.buf.len();
        let mut free = (&mut self.buf).limit(free);
        let read = pin!(self.stream.read_buf(&mut free)).poll(cx);
        Poll::Ready(match ready!(read) {
            Ok(0) => Err(ServerError::Connect(io::ErrorKind::UnexpectedEof.into())),
            Ok(_) => Ok(()),
            Err(e) => Err(ServerError::Connect(e)),
        })
    }

    /// Writes what is left of `out` (from `pos`) and flushes, reading what the server sends meanwhile, so that a long
    /// batch cannot deadlock against a server that has stopped reading because its own output is not being read.
    /// Returns a message as soon as [`Self::receive`] would (call again to go on writing, once all parts of a large one are
    /// read; `pos` keeps the progress) and `None` once everything is written and flushed. Not cancel-safe, like `send`.
    pub(crate) async fn send_or_recv(
        &mut self,
        out: &Outgoing,
        pos: &mut WritePos,
    ) -> Result<Option<Received>, ServerError> {
        self.writing = true;
        loop {
            let need = match self.take_received()? {
                Buffered::Next(received) => {
                    self.writing = !pos.is_at_end(out);
                    return Ok(Some(received));
                }
                Buffered::Needs(bytes) => bytes,
            };
            if poll_fn(|cx| self.poll_write_or_read(cx, out.parts(), pos, need)).await? {
                self.writing = false;
                return Ok(None);
            }
        }
    }

    /// Writes and flushes what is left of `parts`. Many small ones go in one call.
    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        parts: &[Bytes],
        pos: &mut WritePos,
    ) -> Poll<Result<(), ServerError>> {
        loop {
            let mut slices = [IoSlice::new(&[]); SLICES];
            let mut count = 0;
            let left = parts.iter().skip(pos.part).enumerate();
            let left = left.map(|(i, p)| if i == 0 { &p[pos.offset..] } else { &p[..] });
            for (slice, part) in slices.iter_mut().zip(left.filter(|p| !p.is_empty())) {
                *slice = IoSlice::new(part);
                count += 1;
            }
            let mut stream = Pin::new(&mut self.stream);
            if count == 0 {
                return stream.poll_flush(cx).map_err(ServerError::Connect);
            }
            let written = ready!(stream.as_mut().poll_write_vectored(cx, &slices[..count]));
            match written.map_err(ServerError::Connect)? {
                0 => {
                    let none = io::ErrorKind::WriteZero.into();
                    return Poll::Ready(Err(ServerError::Connect(none)));
                }
                n => pos.advance(parts, n),
            }
        }
    }

    /// `Ready(true)`: all written and flushed. `Ready(false)`: bytes arrived. `Pending`: both directions wait.
    fn poll_write_or_read(
        &mut self,
        cx: &mut Context<'_>,
        parts: &[Bytes],
        pos: &mut WritePos,
        need: usize,
    ) -> Poll<Result<bool, ServerError>> {
        if let Poll::Ready(written) = self.poll_write(cx, parts, pos) {
            return Poll::Ready(written.map(|()| true));
        }
        self.poll_fill(cx, need).map_ok(|()| false)
    }

    /// The length word of the buffered message, once its header is complete.
    fn announced_len(&self) -> Option<usize> {
        let h = self.buf.get(..5)?;
        Some(u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize)
    }

    /// [`Self::announced_len`] of the next message, refused if it is not one the proxy takes.
    fn next_len(&self) -> Result<Option<usize>, ServerError> {
        if self.large_left > 0 {
            return Err(ServerError::Protocol(
                "the large message before was not read to its end",
            ));
        }
        match self.announced_len() {
            Some(len) if len < 4 => Err(ServerError::Protocol("message length is below 4")),
            Some(len) if len > self.max_message => Err(ServerError::ReplyTooLarge),
            len => Ok(len),
        }
    }

    /// The next message, or the first part of a large one, if the buffer has it. Reads nothing. One that is too long is
    /// refused by its header.
    fn take_received(&mut self) -> Result<Buffered, ServerError> {
        let Some(len) = self.next_len()? else {
            return Ok(Buffered::Needs(5));
        };
        let tag = self.buf[0];
        let read_whole = matches!(tag, b'S' | b'C' | b'Z' | b'K');
        if read_whole && len > MAX_WHOLE {
            return Err(ServerError::ReplyTooLarge);
        }
        let large = len > READ_CHUNK && !read_whole;
        let size = if large { READ_CHUNK } else { 1 + len };
        if self.buf.len() < size {
            return Ok(Buffered::Needs(size));
        }
        let mut frame = self.buf.split_to(size);
        frame.advance(5);
        let payload = frame.freeze();
        if large {
            self.large_left = len - 4 - payload.len();
            let first = payload;
            return Ok(Buffered::Next(Received::Large(LargeReply {
                tag,
                len,
                first,
            })));
        }
        if size > READ_CHUNK {
            // Not a byte of the room this one took is kept.
            self.buf = BytesMut::from(&self.buf[..]);
        }
        let msg = Message { tag, payload };
        self.track(&msg);
        Ok(Buffered::Next(Received::Whole(msg)))
    }

    fn track(&mut self, msg: &Message) {
        match msg.tag {
            b'S' => {
                if let Some((name, value)) = parse_parameter_status(&msg.payload) {
                    if name == IN_HOT_STANDBY {
                        self.standby_reported = Some(Instant::now());
                    }
                    let before = self.params.insert(name.clone(), value);
                    self.session.reported(name, before);
                } else {
                    self.session.reported_unreadable();
                }
            }
            b'Z' => {
                if let Some(&status) = msg.payload.first() {
                    self.tx_status = status;
                }
            }
            _ => {}
        }
    }

    /// Whether an idle connection can still serve a client: a healthy server sends nothing unasked, so any byte, the
    /// end of the stream or an error waiting to be read means it cannot. Costs one system call, sends nothing and
    /// never waits. For a connection between transactions, before it is used again.
    pub fn is_usable(&mut self) -> bool {
        self.buf.is_empty() && self.large_left == 0 && !self.stream.has_pending()
    }

    /// Closes the connection, with `goodbye` telling the server so with `Terminate` if the socket takes it at once. Does
    /// not wait. One that was left in the middle of a write is closed without a word: the server would take the bytes for
    /// the rest of the message.
    ///
    /// The future ends when the server has closed its end: PostgreSQL leaves that to the end of its process (over TLS it
    /// says so just before, when the process has given up its place among `max_connections`). An error counts as the end.
    /// What still comes is thrown away. It has no bound of its own; dropping it closes the socket.
    pub fn close(mut self, goodbye: bool) -> impl Future<Output = ()> + Send + use<> {
        if goodbye && !self.writing {
            self.stream.try_terminate();
        }
        // The rest of the connection is not needed for the wait.
        let mut stream = self.stream;
        async move {
            let mut rest = vec![0; BY_REFERENCE];
            let mut shut = false;
            poll_fn(|cx| {
                // The server sees the end of the stream, as if the socket were closed. Reading goes on meanwhile: it may
                // take nothing before its own output is read.
                shut = shut || Pin::new(&mut stream).poll_shutdown(cx).is_ready();
                loop {
                    let mut buf = ReadBuf::new(&mut rest);
                    let read = ready!(Pin::new(&mut stream).poll_read(cx, &mut buf));
                    if read.is_err() || buf.filled().is_empty() {
                        return Poll::Ready(());
                    }
                }
            })
            .await;
        }
    }

    /// The pool this connection was opened for.
    pub fn pool(&self) -> &PoolKey {
        &self.pool
    }

    /// Transaction status of the last ReadyForQuery: `b'I'` idle, `b'T'` in a transaction, `b'E'` failed transaction.
    pub fn tx_status(&self) -> u8 {
        self.tx_status
    }

    /// Runs `sql` as a simple query up to ReadyForQuery. If the server reports an error the connection is still read to
    /// ReadyForQuery (so it stays usable) and `Fatal { sqlstate }` is returned afterwards. Nothing of the reply is kept, and
    /// what is long is thrown away as it comes.
    pub async fn simple(&mut self, sql: &str) -> Result<(), ServerError> {
        self.query(sql, |_| {}).await
    }

    /// [`Self::simple`], and closes the statements that nobody can use after their transaction, in the same round trip.
    pub(crate) async fn reset(&mut self, sql: &str) -> Result<(), ServerError> {
        let mut out = BytesMut::new();
        for id in self.statements.take_closing() {
            let target = [b"S", id.server_name().as_bytes(), b"\0"].concat();
            write_message(&mut out, b'C', &target);
        }
        if !out.is_empty() {
            // The query flushes the replies, and they are passed over with its own.
            self.send(&out).await?;
        }
        self.simple(sql).await
    }

    /// Runs `sql`, a query of the proxy's own, as [`Self::simple`] does, and returns the rows of all its statements in
    /// order: each value as the server wrote it, `None` for NULL.
    ///
    /// `max_bytes` bounds what is kept: the bytes of all values, plus the size of a row for each row and of a value for
    /// each column, NULL or not. With more, as with an error of the server, what remains of the reply is read and
    /// discarded and the error returned after ReadyForQuery. A row longer than 64 KiB is always more: it is thrown away as
    /// it comes, and the rest is not returned without it. A single message over `max_server_message` is different:
    /// it yields [`ServerError::ReplyTooLarge`] at once and leaves the connection unusable.
    pub async fn rows(
        &mut self,
        sql: &str,
        max_bytes: usize,
    ) -> Result<Vec<Vec<Option<Bytes>>>, ServerError> {
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut limit = max_bytes;
        let mut malformed = false;
        self.query(sql, |reply| {
            let (columns, values, row) = match reply {
                Received::Whole(msg) => match data_row(msg.payload) {
                    Some(row) => {
                        let values = row.iter().flatten().map(Bytes::len).sum();
                        (row.len(), values, Some(row))
                    }
                    None => return malformed = true,
                },
                Received::Large(large) => match large_row(&large) {
                    Some((columns, values)) => {
                        limit = limit.min(READ_CHUNK);
                        (columns, values, None)
                    }
                    None => return malformed = true,
                },
            };
            let size = size_of::<Vec<Option<Bytes>>>()
                .saturating_add(columns.saturating_mul(size_of::<Option<Bytes>>()))
                .saturating_add(values);
            bytes = bytes.saturating_add(size);
            match row {
                Some(row) if bytes <= limit => {
                    // Copies: a slice of the read buffer would keep all of its allocation.
                    let copy = |v: Bytes| Bytes::copy_from_slice(&v);
                    rows.push(row.into_iter().map(|v| v.map(copy)).collect());
                }
                _ => rows = Vec::new(),
            }
        })
        .await?;
        if malformed {
            return Err(ServerError::Protocol("malformed DataRow"));
        }
        if bytes > limit {
            return Err(ServerError::QueryReplyTooLarge {
                bytes,
                max_bytes: limit,
            });
        }
        Ok(rows)
    }

    /// What [`Self::simple`] and [`Self::rows`] share. `data_row` is given every DataRow, a large one by its first part.
    async fn query(
        &mut self,
        sql: &str,
        mut data_row: impl FnMut(Received),
    ) -> Result<(), ServerError> {
        if sql.as_bytes().contains(&0) {
            return Err(ServerError::Protocol("query contains a NUL byte"));
        }
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        let mut out = BytesMut::new();
        write_message(&mut out, b'Q', &payload);
        self.session.forget_unnamed();
        self.send(&out).await?;
        let mut failure = None;
        loop {
            let reply = self.receive().await?;
            let (tag, start) = match &reply {
                Received::Whole(msg) => (msg.tag, &msg.payload),
                Received::Large(large) => (large.tag, &large.first),
            };
            match tag {
                b'Z' => break,
                b'D' => data_row(reply),
                b'E' if failure.is_none() => failure = Some(parse_error(start).0),
                _ => {}
            }
            self.skip_parts().await?;
        }
        match failure {
            Some(sqlstate) => Err(ServerError::Fatal { sqlstate }),
            None => Ok(()),
        }
    }
}

/// The values of a DataRow, as slices of `payload`; `None` if it is not one.
fn data_row(mut payload: Bytes) -> Option<Vec<Option<Bytes>>> {
    let count = payload.try_get_u16().ok()?;
    // No more than the payload has room for, whatever it announces.
    let mut row = Vec::with_capacity(usize::from(count).min(payload.len() / 4));
    for _ in 0..count {
        row.push(match payload.try_get_i32().ok()? {
            -1 => None,
            len => {
                let len = usize::try_from(len).ok().filter(|&n| n <= payload.len())?;
                Some(payload.split_to(len))
            }
        });
    }
    payload.is_empty().then_some(row)
}

/// The number of columns of a large DataRow and the bytes of its values, which follow from its length: before each value
/// stands a word, NULL or not. `None` if it is not one.
fn large_row(large: &LargeReply) -> Option<(usize, usize)> {
    let columns = usize::from(large.first.clone().try_get_u16().ok()?);
    let values = large.len.checked_sub(4 + 2 + 4 * columns)?;
    Some((columns, values))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{DuplexStream, duplex};

    use crate::Secret;

    impl Io for DuplexStream {
        fn has_pending(&mut self) -> bool {
            false
        }

        fn try_terminate(&mut self) {}
    }

    pub(super) fn pool() -> PoolConfig {
        PoolConfig {
            key: PoolKey {
                database: "d".into(),
                user: "u".into(),
            },
            upstream: "main".into(),
            upstream_database: "d".into(),
            password: Secret::new("pw".into()),
            pool_size: 1,
            max_clients: None,
        }
    }

    fn framed(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = BytesMut::new();
        write_message(&mut out, tag, payload);
        out.to_vec()
    }

    pub(super) fn auth(code: i32, rest: &[u8]) -> Vec<u8> {
        let mut p = code.to_be_bytes().to_vec();
        p.extend_from_slice(rest);
        framed(b'R', &p)
    }

    /// A connection to a scripted server that lets anyone in, and the server's end of it.
    async fn connected() -> (ServerConn, TcpStream) {
        connected_after(b"").await
    }

    /// [`connected`], the server sending `more` between the login and its first ReadyForQuery.
    async fn connected_after(more: &[u8]) -> (ServerConn, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Upstream {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            upstream_max: 1,
            tls: UpstreamTls::Disable,
        };
        let hello = [&auth(0, b""), more, &framed(b'Z', b"I")].concat();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            crate::protocol::read_startup(&mut s).await.unwrap();
            s.write_all(&hello).await.unwrap();
            s
        });
        let conn = ServerConn::connect(&upstream, &pool(), &[], Duration::from_secs(5))
            .await
            .unwrap();
        (conn, server.await.unwrap())
    }

    /// Waits (at most 2 s) until the kernel has delivered what the server did.
    async fn becomes_unusable(conn: &mut ServerConn) -> bool {
        for _ in 0..200 {
            if !conn.is_usable() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_quiet_connection_is_usable_and_nothing_is_sent() {
        let (mut conn, mut server) = connected().await;
        for _ in 0..3 {
            assert!(conn.is_usable());
        }
        drop(conn);
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "sent {got:?}");
    }

    #[tokio::test]
    async fn eof_or_a_pending_byte_makes_a_connection_unusable() {
        let (mut conn, server) = connected().await;
        drop(server);
        assert!(becomes_unusable(&mut conn).await, "EOF");

        let (mut conn, mut server) = connected().await;
        server.write_all(b"N").await.unwrap();
        assert!(becomes_unusable(&mut conn).await, "one byte");
        assert!(!conn.is_usable(), "the byte was not swallowed");

        // Bytes already read and not yet returned as a message count too.
        let (mut conn, _server) = connected().await;
        conn.buf.extend_from_slice(b"N");
        assert!(!conn.is_usable());
    }

    /// Every kind of message, those that come unasked included, is refused by the length it announces.
    #[tokio::test]
    async fn a_message_over_the_limit_is_refused_by_its_header() {
        const MAX: usize = 100_000;
        for &tag in b"DdENASTtGC" {
            let (mut conn, mut server) = connected().await;
            conn.set_max_message(MAX);
            let longest = framed(tag, &vec![0; MAX - 4]);
            server.write_all(&longest).await.unwrap();
            let len = match conn.receive().await.expect("just fits") {
                Received::Whole(msg) => msg.payload.len(),
                Received::Large(large) => body(&mut conn, large).await.len(),
            };
            assert_eq!(len, MAX - 4, "{}", tag as char);
            // Nothing of the body comes.
            let header = [&[tag][..], &(MAX as u32 + 1).to_be_bytes()].concat();
            server.write_all(&header).await.unwrap();
            let refused = tokio::time::timeout(Duration::from_secs(5), conn.receive()).await;
            assert!(matches!(refused, Ok(Err(ServerError::ReplyTooLarge))));
            holds_little(&mut conn);
        }
        // The other way in, while a batch is written.
        let (mut conn, mut server) = connected().await;
        conn.set_max_message(MAX);
        let header = [&b"D"[..], &(MAX as u32 + 1).to_be_bytes()].concat();
        server.write_all(&header).await.unwrap();
        let chunk = Bytes::from(vec![0u8; 64 << 20]);
        let mut out = Outgoing::new();
        out.bytes(chunk);
        let (out, mut pos) = (out.finish(), WritePos::default());
        let refused = conn.send_or_recv(&out, &mut pos).await;
        assert!(matches!(refused, Err(ServerError::ReplyTooLarge)));
    }

    /// The buffer of `conn` has no more room than a chunk, counting what `capacity` leaves out because it was split off:
    /// nothing else may hold a part of it here.
    #[track_caller]
    fn holds_little(conn: &mut ServerConn) {
        let more = (READ_CHUNK + 1).saturating_sub(conn.buf.len());
        assert!(!conn.buf.try_reclaim(more), "a longer one is kept");
    }

    /// A logged-in connection, from here on over a pipe that holds `size` bytes, and the server's end of it.
    async fn piped(size: usize) -> (ServerConn, DuplexStream) {
        let (mut conn, _) = connected().await;
        let (near, far) = duplex(size);
        conn.stream = Box::new(near);
        (conn, far)
    }

    /// `len` bytes that show where in the message each was.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    async fn large(conn: &mut ServerConn) -> LargeReply {
        match conn.receive().await {
            Ok(Received::Large(large)) => large,
            Ok(Received::Whole(msg)) => panic!("whole: {msg:?}"),
            Err(e) => panic!("{e}"),
        }
    }

    async fn whole(conn: &mut ServerConn) -> Message {
        match conn.receive().await {
            Ok(Received::Whole(msg)) => msg,
            Ok(Received::Large(large)) => panic!("in parts: {}", large.len),
            Err(e) => panic!("{e}"),
        }
    }

    /// The body of a large message, its parts put together.
    async fn body(conn: &mut ServerConn, large: LargeReply) -> Vec<u8> {
        let mut all = large.first.to_vec();
        drop(large);
        assert!(all.len() <= READ_CHUNK);
        while let Some(part) = conn.next_part().await.unwrap() {
            assert!((1..=READ_CHUNK).contains(&part.len()), "{}", part.len());
            all.extend_from_slice(&part);
            drop(part);
            holds_little(conn);
        }
        all
    }

    #[tokio::test]
    async fn a_large_message_comes_in_parts() {
        let row = pattern(10 << 20);
        // The server's bytes come in little pieces, in chunks, or more at a time than is read at once.
        for size in [1000, READ_CHUNK, 1 << 20] {
            let (mut conn, mut server) = piped(size).await;
            let sent = [framed(b'D', &row), framed(b'D', &row), framed(b'Z', b"T")].concat();
            let writer = tokio::spawn(async move {
                server.write_all(&sent).await.unwrap();
                server
            });
            for _ in 0..2 {
                let first = large(&mut conn).await;
                assert_eq!((first.tag, first.len), (b'D', row.len() + 4));
                // Enough to look into, however little has come at once.
                assert_eq!(first.first.len(), READ_CHUNK - 5);
                assert!(body(&mut conn, first).await == row, "{size}");
                assert!(conn.next_part().await.unwrap().is_none());
            }
            // What follows is read from the right place.
            assert_eq!(whole(&mut conn).await.tag, b'Z');
            assert_eq!(conn.tx_status(), b'T');
            assert!(conn.buf.is_empty());
            writer.await.unwrap();
        }
    }

    /// The length is the one the message announces, as for `max_server_message`.
    #[tokio::test]
    async fn one_byte_around_the_limit() {
        let (mut conn, mut server) = piped(1 << 20).await;
        let row = pattern(READ_CHUNK - 3);
        let sent = [framed(b'D', &row[1..]), framed(b'D', &row)].concat();
        server.write_all(&sent).await.unwrap();
        let msg = whole(&mut conn).await;
        assert!(msg.tag == b'D' && msg.payload == row[1..]);
        let first = large(&mut conn).await;
        assert_eq!(first.len, READ_CHUNK + 1);
        assert!(body(&mut conn, first).await == row);
        drop(msg);
        holds_little(&mut conn);
    }

    #[tokio::test]
    async fn a_part_dropped_halfway_is_not_lost() {
        let row = pattern(300_000);
        let sent = [framed(b'D', &row), framed(b'Z', b"I")].concat();
        let (mut conn, mut server) = piped(1 << 20).await;
        let soon = Duration::from_millis(20);
        // Within the header, the first part, a later one and the last, and right after it.
        let mut from = 0;
        for to in [3, 40_000] {
            server.write_all(&sent[from..to]).await.unwrap();
            from = to;
            let cut = tokio::time::timeout(soon, conn.receive()).await;
            assert!(cut.is_err(), "{to}");
        }
        server.write_all(&sent[from..150_000]).await.unwrap();
        from = 150_000;
        let mut got = large(&mut conn).await.first.to_vec();
        for to in [150_001, 299_000, 300_005] {
            while let Ok(part) = tokio::time::timeout(soon, conn.next_part()).await {
                match part.unwrap() {
                    Some(part) => got.extend_from_slice(&part),
                    None => panic!("ended after {}", got.len()),
                }
            }
            assert_eq!(got.len(), from - 5);
            server.write_all(&sent[from..to]).await.unwrap();
            from = to;
        }
        while let Some(part) = conn.next_part().await.unwrap() {
            got.extend_from_slice(&part);
        }
        assert!(got == row);
        let cut = tokio::time::timeout(soon, conn.receive()).await;
        assert!(cut.is_err());
        server.write_all(&sent[from..]).await.unwrap();
        assert_eq!(whole(&mut conn).await.tag, b'Z');
    }

    #[tokio::test]
    async fn too_long_is_refused_from_the_header() {
        const MAX: usize = 100_000;
        for &tag in b"DdENASTtGCKZ" {
            let (mut conn, mut server) = piped(1 << 20).await;
            conn.set_max_message(MAX);
            // Nothing of the body comes.
            let header = [&[tag][..], &(MAX as u32 + 1).to_be_bytes()].concat();
            server.write_all(&header).await.unwrap();
            let refused = tokio::time::timeout(Duration::from_secs(5), conn.receive()).await;
            assert!(matches!(refused, Ok(Err(ServerError::ReplyTooLarge))));
            assert!(conn.buf[..] == header);
            holds_little(&mut conn);
            assert!(conn.next_part().await.unwrap().is_none());
        }
        let (mut conn, mut server) = piped(1 << 20).await;
        conn.set_max_message(MAX);
        server
            .write_all(&framed(b'D', &pattern(MAX - 4)))
            .await
            .unwrap();
        assert_eq!(large(&mut conn).await.len, MAX);
    }

    #[tokio::test]
    async fn a_long_parameter_report_is_whole() {
        let (mut conn, mut server) = piped(4 << 20).await;
        let value = "v".repeat(900 * 1024);
        let report = framed(b'S', format!("app.long\0{value}\0").as_bytes());
        let sent = [report, framed(b'C', b"SET\0"), framed(b'Z', b"I")].concat();
        server.write_all(&sent).await.unwrap();
        assert_eq!(whole(&mut conn).await.tag, b'S');
        assert!(conn.params["app.long"] == value);
        assert_eq!(whole(&mut conn).await.tag, b'C');
        assert_eq!(whole(&mut conn).await.tag, b'Z');
        assert!(conn.buf.is_empty());
    }

    #[tokio::test]
    async fn the_read_buffer_shrinks_after_a_long_report() {
        let (mut conn, mut server) = piped(4 << 20).await;
        let long = [b"app.long\0", &vec![b'v'; 900 * 1024][..], b"\0"].concat();
        let sent = [framed(b'S', &long), framed(b'C', b"SET\0")].concat();
        server.write_all(&sent).await.unwrap();
        // At once, not with the next message.
        assert_eq!(whole(&mut conn).await.tag, b'S');
        holds_little(&mut conn);
        assert_eq!(whole(&mut conn).await.tag, b'C');
        holds_little(&mut conn);
    }

    /// Messages that end anywhere in the buffer do not make it grow, nor does the longest that is received whole.
    #[tokio::test]
    async fn an_idle_connection_keeps_little() {
        for lens in [&[20_000, 60_000][..], &[READ_CHUNK - 4]] {
            let (mut conn, mut server) = piped(1 << 20).await;
            let rows = lens.iter().map(|&len| framed(b'D', &pattern(len)));
            let sent = [rows.collect::<Vec<_>>().concat(), framed(b'Z', b"I")].concat();
            server.write_all(&sent).await.unwrap();
            for &len in lens {
                assert_eq!(whole(&mut conn).await.payload.len(), len);
            }
            assert_eq!(whole(&mut conn).await.tag, b'Z');
            assert!(conn.is_usable());
            holds_little(&mut conn);
        }
    }

    /// Neither the receive buffer nor the cancel key, which lives as long as the connection, keeps the room of a long
    /// report the server sent before it.
    #[tokio::test]
    async fn a_login_leaves_little_behind() {
        let long = [b"search_path\0", &vec![b'v'; 900 * 1024][..], b"\0"].concat();
        let report = framed(b'S', &long);
        let key = framed(b'K', &[1; 8]);
        let (mut conn, _server) = connected_after(&[report, key].concat()).await;
        assert_eq!(conn.params["search_path"].len(), 900 * 1024);
        assert_eq!(conn.backend_key[..], [1; 4]);
        holds_little(&mut conn);
        let key = conn.backend_key.clone();
        drop(conn);
        let key = key.try_into_mut().expect("nothing else holds it");
        assert!(key.capacity() <= 256, "{}", key.capacity());
    }

    #[tokio::test]
    async fn one_past_the_fixed_limit_is_refused() {
        for &tag in b"SCZK" {
            let (mut conn, mut server) = piped(4 << 20).await;
            let longest = framed(tag, &vec![b'I'; MAX_WHOLE - 4]);
            server.write_all(&longest).await.unwrap();
            assert_eq!(whole(&mut conn).await.payload.len(), MAX_WHOLE - 4);
            let header = [&[tag][..], &(MAX_WHOLE as u32 + 1).to_be_bytes()].concat();
            server.write_all(&header).await.unwrap();
            let refused = tokio::time::timeout(Duration::from_secs(5), conn.receive()).await;
            assert!(matches!(refused, Ok(Err(ServerError::ReplyTooLarge))));
            holds_little(&mut conn);
        }
    }

    /// Whatever else is read would be taken from the middle of the message.
    #[tokio::test]
    async fn nothing_else_is_read_before_the_last_part() {
        let (mut conn, mut server) = piped(1 << 20).await;
        server
            .write_all(&framed(b'D', &pattern(200_000)))
            .await
            .unwrap();
        let first = large(&mut conn).await;
        assert!(matches!(
            conn.receive().await,
            Err(ServerError::Protocol(_))
        ));
        let (nothing, mut pos) = (Outgoing::new().finish(), WritePos::default());
        assert!(matches!(
            conn.send_or_recv(&nothing, &mut pos).await,
            Err(ServerError::Protocol(_))
        ));
        assert!(!conn.is_usable());
        assert!(body(&mut conn, first).await == pattern(200_000));
        assert!(conn.is_usable());
    }

    /// While a batch is written a large message comes in parts as well, whether the server reads meanwhile or not, and the
    /// buffer stays small.
    #[tokio::test]
    async fn a_large_message_comes_in_parts_while_a_batch_is_written() {
        let (mut conn, mut server) = piped(READ_CHUNK).await;
        let (row, batch) = (pattern(1 << 20), Bytes::from(pattern(3 << 20)));
        let mut out = Outgoing::new();
        out.bytes(batch.clone());
        let (out, mut pos) = (out.finish(), WritePos::default());
        let sent = framed(b'D', &row);
        let scripted = tokio::spawn(async move {
            let mut got = vec![0; 3 << 20];
            for part in got.chunks_mut(1 << 20) {
                server.write_all(&sent).await.unwrap();
                server.read_exact(part).await.unwrap();
            }
            (server, got)
        });
        let mut rows = 0;
        while let Some(received) = conn.send_or_recv(&out, &mut pos).await.unwrap() {
            let Received::Large(first) = received else {
                panic!("whole");
            };
            assert!(conn.writing);
            assert!(body(&mut conn, first).await == row);
            holds_little(&mut conn);
            rows += 1;
        }
        assert_eq!(rows, 3);
        assert!(!conn.writing);
        assert!(scripted.await.unwrap().1 == batch);
    }

    /// Answers the next query with `reply`.
    async fn answers(mut server: DuplexStream, reply: Vec<u8>) -> DuplexStream {
        let query = crate::protocol::read_message(&mut server, &mut BytesMut::new()).await;
        assert_eq!(query.unwrap().tag, b'Q');
        server.write_all(&reply).await.unwrap();
        server
    }

    #[tokio::test]
    async fn own_queries_throw_large_rows_away() {
        let (mut conn, mut server) = piped(READ_CHUNK).await;
        let end = [framed(b'C', b"SELECT 1\0"), framed(b'Z', b"I")].concat();
        let value = pattern(10 << 20);
        let columns = [&2u16.to_be_bytes()[..], &(value.len() as i32).to_be_bytes()].concat();
        let null = (-1i32).to_be_bytes();
        let row = framed(b'D', &[&columns[..], &value, &null].concat());

        let reply = [row.clone(), end.clone()].concat();
        let answered = tokio::spawn(answers(server, reply));
        conn.simple("select").await.unwrap();
        assert!(conn.buf.is_empty());
        server = answered.await.unwrap();

        // Rows are refused rather than returned without it, however much is allowed.
        let small = framed(
            b'D',
            &[&1u16.to_be_bytes()[..], &1i32.to_be_bytes(), b"1"].concat(),
        );
        let reply = [small.clone(), row, small.clone(), end.clone()].concat();
        let answered = tokio::spawn(answers(server, reply));
        let refused = conn.rows("select", usize::MAX).await;
        let (a_row, a_value) = (size_of::<Vec<Option<Bytes>>>(), size_of::<Option<Bytes>>());
        let size = value.len() + 2 + 3 * a_row + 4 * a_value;
        assert!(
            matches!(
                refused,
                Err(ServerError::QueryReplyTooLarge { bytes, max_bytes: READ_CHUNK }) if bytes == size
            ),
            "{refused:?}"
        );
        assert!(conn.buf.is_empty());
        server = answered.await.unwrap();

        // Of an error the code is all that is told; a notice changes nothing.
        let long = |head: &[u8]| [head, &vec![b'x'; 10 << 20], b"\0\0"].concat();
        let error = framed(b'E', &long(b"SERROR\0VERROR\0C22012\0M"));
        let notice = framed(b'N', &long(b"SNOTICE\0VNOTICE\0C00000\0M"));
        let reply = [notice, small, end.clone()].concat();
        let answered = tokio::spawn(answers(server, reply));
        assert_eq!(conn.rows("select", 1000).await.unwrap().len(), 1);
        let reply = [error, framed(b'Z', b"I")].concat();
        let answered = tokio::spawn(answers(answered.await.unwrap(), reply));
        let failed = conn.simple("select").await;
        assert!(matches!(failed, Err(ServerError::Fatal { sqlstate }) if sqlstate == "22012"));
        assert!(conn.is_usable());
        holds_little(&mut conn);
        answered.await.unwrap();
    }

    #[tokio::test]
    async fn close_says_goodbye_and_never_waits() {
        let (conn, mut server) = connected().await;
        drop(conn.close(true));
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [b'X', 0, 0, 0, 4]);

        // A server that stopped reading, its socket full: `close` gives up at once.
        let (mut conn, server) = connected().await;
        let chunk = vec![0u8; 1 << 20];
        while tokio::time::timeout(Duration::from_millis(200), conn.stream.write_all(&chunk))
            .await
            .is_ok()
        {}
        let start = Instant::now();
        drop(conn.close(true));
        assert!(start.elapsed() < Duration::from_millis(100));
        drop(server);

        // A server that is gone.
        let (mut conn, server) = connected().await;
        drop(server);
        assert!(becomes_unusable(&mut conn).await);
        drop(conn.close(true));
    }

    /// After half a message, `Terminate` would be taken for its other half.
    #[tokio::test]
    async fn close_in_the_middle_of_a_write_says_nothing() {
        let (mut conn, mut server) = connected().await;
        // More than the socket takes.
        let chunk = vec![0u8; 64 << 20];
        let cut = tokio::time::timeout(Duration::from_millis(200), conn.send(&chunk)).await;
        assert!(cut.is_err());
        // Room for `Terminate`.
        let mut got = vec![0u8; 1 << 20];
        server.read_exact(&mut got).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(conn.close(true));
        got.clear();
        server.read_to_end(&mut got).await.unwrap();
        assert!(got.iter().all(|b| *b == 0));
    }

    /// Counts the calls made of a stream that takes all it is given.
    #[derive(Default)]
    struct Calls {
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
        reads: Arc<AtomicUsize>,
    }

    impl AsyncRead for Calls {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Poll::Pending
        }
    }

    impl AsyncWrite for Calls {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Io for Calls {
        fn has_pending(&mut self) -> bool {
            false
        }

        fn try_terminate(&mut self) {}
    }

    /// Reading at the same time costs nothing as long as the server takes what it is sent: as many calls as `send`.
    #[tokio::test]
    async fn a_write_that_does_not_wait_reads_nothing() {
        for reading in [false, true] {
            let (mut conn, _server) = connected().await;
            let calls = Calls::default();
            let (writes, flushes) = (calls.writes.clone(), calls.flushes.clone());
            let reads = calls.reads.clone();
            conn.stream = Box::new(calls);
            let data = framed(b'd', &pattern(100_000));
            if reading {
                let mut out = Outgoing::new();
                out.bytes(data.into());
                let (out, mut pos) = (out.finish(), WritePos::default());
                assert!(conn.send_or_recv(&out, &mut pos).await.unwrap().is_none());
            } else {
                conn.send(&data).await.unwrap();
            }
            let calls = [writes, flushes, reads].map(|n| n.load(Ordering::SeqCst));
            assert_eq!(calls, [1, 1, 0]);
        }
    }

    #[tokio::test]
    async fn a_finished_batch_is_not_the_middle_of_a_write() {
        let (mut conn, mut server) = connected().await;
        let mut out = Outgoing::new();
        out.message(b'S', &Bytes::new());
        let out = out.finish();
        let mut pos = WritePos::default();
        // A message is there before anything is written.
        conn.buf.extend_from_slice(&framed(b'Z', b"I"));
        let first = conn.send_or_recv(&out, &mut pos).await.unwrap();
        assert!(first.is_some() && conn.writing);
        assert!(conn.send_or_recv(&out, &mut pos).await.unwrap().is_none());
        assert!(!conn.writing);
        drop(conn.close(true));
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [b'S', 0, 0, 0, 4, b'X', 0, 0, 0, 4]);
    }
}
