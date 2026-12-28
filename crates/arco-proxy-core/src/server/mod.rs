//! One connection from the proxy to an upstream PostgreSQL server: connect, TLS, authenticate, send and receive.
//!
//! Neither [`ServerConn::send`] nor [`ServerConn::recv`] is cancel-safe (a partly read or written message would corrupt
//! the stream): never race them in `tokio::select!` and drop the connection if one of them is cancelled. To write a
//! long batch without deadlocking against a server that blocks on its own output, use [`ServerConn::send_or_recv`].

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

use bytes::{Buf, Bytes, BytesMut};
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

/// Room made in the receive buffer when it is not known what comes.
const READ_CHUNK: usize = 64 * 1024;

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
    /// A message of a reply announced more than `max_server_message`. Its body was not read.
    ReplyTooLarge,
    /// The rows of a query of the proxy's own ([`ServerConn::rows`]) would take more memory than it allows. The
    /// reply was read to its end: the connection stays usable.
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
            Self::ReplyTooLarge => {
                f.write_str("a message of the upstream exceeds max_server_message")
            }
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

        let mut buf = BytesMut::new();
        let mut conn_info = StartupResult::default();
        authenticate(&mut stream, &mut buf, pool, &mut conn_info).await?;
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
            buf,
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
        self.writing = true;
        let mut pos = WritePos::default();
        poll_fn(|cx| self.poll_write(cx, out.parts(), &mut pos)).await?;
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

    /// Reads the next message. Keeps `params` current on ParameterStatus and `tx_status` on ReadyForQuery; the message
    /// is returned unchanged either way.
    pub async fn recv(&mut self) -> Result<Message, ServerError> {
        loop {
            if let Some(msg) = self.take_message()? {
                return Ok(msg);
            }
            let want = self.read_size();
            self.buf.reserve(want);
            let n = self
                .stream
                .read_buf(&mut self.buf)
                .await
                .map_err(ServerError::Connect)?;
            if n == 0 {
                return Err(ServerError::Connect(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    /// Writes what is left of `out` (from `pos`) and flushes, reading what the server sends meanwhile, so that a long
    /// batch cannot deadlock against a server that has stopped reading because its own output is not being read.
    /// Returns a message as soon as one is complete (call again to go on writing; `pos` keeps the progress) and `None`
    /// once everything is written and flushed. Not cancel-safe, like `send`.
    pub async fn send_or_recv(
        &mut self,
        out: &Outgoing,
        pos: &mut WritePos,
    ) -> Result<Option<Message>, ServerError> {
        self.writing = true;
        loop {
            if let Some(msg) = self.take_message()? {
                self.writing = !pos.is_at_end(out);
                return Ok(Some(msg));
            }
            let want = self.read_size();
            if poll_fn(|cx| self.poll_write_or_read(cx, out.parts(), pos, want)).await? {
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
        want: usize,
    ) -> Poll<Result<bool, ServerError>> {
        if let Poll::Ready(written) = self.poll_write(cx, parts, pos) {
            return Poll::Ready(written.map(|()| true));
        }
        self.buf.reserve(want);
        let read = pin!(self.stream.read_buf(&mut self.buf)).poll(cx);
        match read {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(ServerError::Connect(
                io::ErrorKind::UnexpectedEof.into(),
            ))),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(false)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(ServerError::Connect(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    /// The length word of the buffered message, once its header is complete.
    fn announced_len(&self) -> Option<usize> {
        let h = self.buf.get(..5)?;
        Some(u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize)
    }

    /// How much room to make before the next read: for the rest of the current message, which [`Self::take_message`] has
    /// found to be no longer than allowed. All at once: a buffer that grew by steps would be copied to a larger one, and
    /// both be held. What the server has not sent yet is address space, not memory.
    fn read_size(&self) -> usize {
        match self.announced_len() {
            Some(len) => (1 + len).saturating_sub(self.buf.len()).max(1),
            None => READ_CHUNK,
        }
    }

    /// A complete message from the buffer, without reading. One that is too long is refused by its header, with no more
    /// of it read than came along.
    fn take_message(&mut self) -> Result<Option<Message>, ServerError> {
        let Some(len) = self.announced_len() else {
            return Ok(None);
        };
        if len < 4 {
            return Err(ServerError::Protocol("message length is below 4"));
        }
        if len > self.max_message {
            return Err(ServerError::ReplyTooLarge);
        }
        if self.buf.len() < 1 + len {
            return Ok(None);
        }
        let mut frame = self.buf.split_to(1 + len);
        let tag = frame[0];
        frame.advance(5);
        if self.buf.is_empty() && self.buf.capacity() > 4 * READ_CHUNK {
            self.buf = BytesMut::new();
        }
        let msg = Message {
            tag,
            payload: frame.freeze(),
        };
        self.track(&msg);
        Ok(Some(msg))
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
        self.buf.is_empty() && !self.stream.has_pending()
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
    /// ReadyForQuery (so it stays usable) and `Fatal { sqlstate }` is returned afterwards.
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
    /// discarded and the error returned after ReadyForQuery. A single message over `max_server_message` is different:
    /// it yields [`ServerError::ReplyTooLarge`] at once and leaves the connection unusable.
    pub async fn rows(
        &mut self,
        sql: &str,
        max_bytes: usize,
    ) -> Result<Vec<Vec<Option<Bytes>>>, ServerError> {
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut malformed = false;
        self.query(sql, |payload| match data_row(payload) {
            Some(row) => {
                let values: usize = row.iter().flatten().map(Bytes::len).sum();
                let size = size_of::<Vec<Option<Bytes>>>()
                    .saturating_add(row.len().saturating_mul(size_of::<Option<Bytes>>()))
                    .saturating_add(values);
                bytes = bytes.saturating_add(size);
                if bytes <= max_bytes {
                    // Copies: a slice of the read buffer would keep all of its allocation.
                    let copy = |v: Bytes| Bytes::copy_from_slice(&v);
                    rows.push(row.into_iter().map(|v| v.map(copy)).collect());
                } else {
                    rows = Vec::new();
                }
            }
            None => malformed = true,
        })
        .await?;
        if malformed {
            return Err(ServerError::Protocol("malformed DataRow"));
        }
        if bytes > max_bytes {
            return Err(ServerError::QueryReplyTooLarge { bytes, max_bytes });
        }
        Ok(rows)
    }

    /// What [`Self::simple`] and [`Self::rows`] share. `data_row` is given the payload of every DataRow.
    async fn query(
        &mut self,
        sql: &str,
        mut data_row: impl FnMut(Bytes),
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
            let msg = self.recv().await?;
            match msg.tag {
                b'Z' => break,
                b'D' => data_row(msg.payload),
                b'E' if failure.is_none() => failure = Some(parse_error(&msg.payload).0),
                _ => {}
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::Secret;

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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Upstream {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            upstream_max: 1,
            tls: UpstreamTls::Disable,
        };
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            crate::protocol::read_startup(&mut s).await.unwrap();
            let mut hello = auth(0, b"");
            hello.extend_from_slice(&framed(b'Z', b"I"));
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
            let msg = conn.recv().await.expect("just fits");
            assert_eq!((msg.tag, msg.payload.len()), (tag, MAX - 4));
            // Nothing of the body comes.
            let header = [&[tag][..], &(MAX as u32 + 1).to_be_bytes()].concat();
            server.write_all(&header).await.unwrap();
            let refused = tokio::time::timeout(Duration::from_secs(5), conn.recv()).await;
            assert!(matches!(refused, Ok(Err(ServerError::ReplyTooLarge))));
            assert!(conn.buf.capacity() <= 4 * READ_CHUNK);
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
