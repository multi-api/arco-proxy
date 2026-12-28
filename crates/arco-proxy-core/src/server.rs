//! One connection from the proxy to an upstream PostgreSQL server: connect, TLS, authenticate, send and receive.
//!
//! Neither [`ServerConn::send`] nor [`ServerConn::recv`] is cancel-safe (a partly read or written message would corrupt
//! the stream): never race them in `tokio::select!` and drop the connection if one of them is cancelled. To write a
//! long batch without deadlocking against a server that blocks on its own output, use [`ServerConn::send_or_recv`].

use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice, Write as _};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    crypto::{verify_tls12_signature, verify_tls13_signature},
};

use crate::auth::{ScramClient, md5_response};
use crate::cancel::ServerTarget;
use crate::config::{NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls};
use crate::protocol::{CodecError, MAX_MESSAGE_LEN, Message, read_message_limited, write_message};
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

/// Frontend messages to send to a server, as a list of buffers: small messages are framed into a shared buffer,
/// large payloads are kept by reference (a `Bytes` clone), so a batch is not copied a second time.
#[derive(Default)]
pub struct Outgoing {
    parts: Vec<Bytes>,
    cur: BytesMut,
}

impl Outgoing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Frames and appends one message.
    pub fn message(&mut self, tag: u8, payload: &Bytes) {
        if payload.len() < BY_REFERENCE {
            self.make_room(5 + payload.len());
            write_message(&mut self.cur, tag, payload);
            return;
        }
        self.cur.extend_from_slice(&[tag]);
        self.cur
            .extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
        self.bytes(payload.clone());
    }

    /// Appends already framed bytes.
    pub fn bytes(&mut self, b: Bytes) {
        self.append(b, BY_REFERENCE);
    }

    /// Appends the text of a stored statement: as [`Self::bytes`], but copied only if it is very short.
    pub(crate) fn text(&mut self, b: Bytes) {
        self.append(b, SHARED_TEXT);
    }

    fn append(&mut self, b: Bytes, by_reference: usize) {
        if b.len() < by_reference {
            self.make_room(b.len());
            self.cur.extend_from_slice(&b);
            return;
        }
        if !self.cur.is_empty() {
            self.parts.push(self.cur.split().freeze());
        }
        self.parts.push(b);
    }

    /// Starts another buffer rather than let one grow, by doubling, beyond [`PART`] bytes.
    fn make_room(&mut self, bytes: usize) {
        if self.cur.len() + bytes > PART {
            let full = std::mem::replace(&mut self.cur, BytesMut::with_capacity(PART));
            self.parts.push(full.freeze());
        }
    }

    /// Closes the buffer: everything appended is in [`Outgoing::parts`].
    pub fn finish(mut self) -> Self {
        if !self.cur.is_empty() {
            self.parts.push(self.cur.split().freeze());
        }
        self
    }

    pub fn parts(&self) -> &[Bytes] {
        &self.parts
    }

    pub fn len(&self) -> usize {
        self.parts.iter().map(Bytes::len).sum::<usize>() + self.cur.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How much of an [`Outgoing`] has been written.
#[derive(Default, Debug)]
pub struct WritePos {
    part: usize,
    offset: usize,
}

impl WritePos {
    /// `written` more bytes of `parts` are.
    fn advance(&mut self, parts: &[Bytes], written: usize) {
        self.offset += written;
        while let Some(part) = parts.get(self.part).filter(|p| self.offset >= p.len()) {
            self.offset -= part.len();
            self.part += 1;
        }
    }

    /// Whether every byte of `out` is written.
    fn is_at_end(&self, out: &Outgoing) -> bool {
        let mut rest = out.parts().iter().skip(self.part);
        rest.next().is_none_or(|p| self.offset == p.len()) && rest.all(Bytes::is_empty)
    }
}

/// Amazon RDS / Aurora CA bundle. It and the optional extra CA are the only trusted roots; no public roots are
/// loaded. See `NOTICE` for its source.
static RDS_CA_BUNDLE: &[u8] = include_bytes!("../certs/rds-global-bundle.pem");

/// Largest message accepted while connecting; startup-phase messages are tiny.
const MAX_STARTUP_PHASE_MESSAGE: usize = 1024 * 1024;
const PROTOCOL_3_0: u32 = 196_608;
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F];
const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";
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
        match tokio::time::timeout(timeout, Self::connect_inner(upstream, pool, startup_params))
            .await
        {
            Ok(r) => r,
            Err(_) => Err(ServerError::Timeout),
        }
    }

    async fn connect_inner(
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

    /// Outside a transaction: marks the session parameters unless what the server last reported goes with their record.
    pub(crate) fn compare_session(&mut self) {
        self.session.compare(&self.params);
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

    /// Closes a healthy connection, telling the server so with `Terminate` if the socket takes it at once. Never
    /// waits. One that was left in the middle of a write is dropped without a word: the server would take the bytes for
    /// the rest of the message.
    pub fn close(mut self) {
        if !self.writing {
            self.stream.try_terminate();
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
        if sql.as_bytes().contains(&0) {
            return Err(ServerError::Protocol("query contains a NUL byte"));
        }
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        let mut out = BytesMut::new();
        write_message(&mut out, b'Q', &payload);
        self.send(&out).await?;
        let mut failure = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'Z' => break,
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

fn startup_packet(
    user: &str,
    database: &str,
    extra: &[(String, String)],
) -> Result<Vec<u8>, ServerError> {
    let mut body = Vec::new();
    body.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
    let pairs = [("user", user), ("database", database)].into_iter().chain(
        extra
            .iter()
            .filter(|(k, _)| k != "user" && k != "database")
            .map(|(k, v)| (k.as_str(), v.as_str())),
    );
    for (k, v) in pairs {
        if k.is_empty() || k.contains('\0') || v.contains('\0') {
            return Err(ServerError::Protocol("invalid startup parameter"));
        }
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    if body.len() + 4 > crate::protocol::MAX_STARTUP_LEN {
        return Err(ServerError::Protocol("startup packet too large"));
    }
    let mut packet = Vec::with_capacity(body.len() + 4);
    packet.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    packet.extend_from_slice(&body);
    Ok(packet)
}

// ---- TLS ----

pub(crate) async fn negotiate_tls(
    mut tcp: TcpStream,
    host: &str,
    tls: &UpstreamTls,
) -> Result<TlsStream, ServerError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = match tls {
        UpstreamTls::VerifyFull { extra_ca_pem } => {
            let roots = build_roots(extra_ca_pem.as_deref())?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ServerError::Tls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        UpstreamTls::Require => ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerification(provider)))
            .with_no_client_auth(),
        UpstreamTls::Disable => return Err(ServerError::Tls("TLS is disabled".into())),
    };
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| ServerError::Tls("upstream host is not a valid TLS server name".into()))?;

    tcp.write_all(&SSL_REQUEST)
        .await
        .map_err(ServerError::Connect)?;
    // Exactly one byte is read from the unbuffered socket, so nothing the server sent in clear can leak into the
    // TLS session or the protocol stream.
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer)
        .await
        .map_err(ServerError::Connect)?;
    match answer[0] {
        b'S' => {}
        b'N' => return Err(ServerError::Tls("server does not support TLS".into())),
        _ => return Err(ServerError::Tls("unexpected answer to SSLRequest".into())),
    }
    TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| ServerError::Tls(e.to_string()))
}

/// The embedded Amazon RDS bundle, parsed once. Loading is all or nothing: a certificate that does not parse is an
/// error, never silently dropped.
fn rds_roots() -> Result<&'static RootCertStore, ServerError> {
    static ROOTS: OnceLock<Result<RootCertStore, String>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(RDS_CA_BUNDLE) {
                let cert =
                    cert.map_err(|_| "embedded RDS CA bundle is not valid PEM".to_string())?;
                roots.add(cert).map_err(|_| {
                    "embedded RDS CA bundle has an unusable certificate".to_string()
                })?;
            }
            Ok(roots)
        })
        .as_ref()
        .map_err(|m| ServerError::Tls(m.clone()))
}

fn build_roots(extra: Option<&[u8]>) -> Result<RootCertStore, ServerError> {
    let mut roots = rds_roots()?.clone();
    if let Some(pem) = extra {
        add_extra_roots(&mut roots, pem)
            .map_err(|problem| ServerError::Tls(format!("extra CA {problem}")))?;
    }
    Ok(roots)
}

/// Whether `pem` can be used as `ca_file`; if not, what is wrong with it.
pub(crate) fn check_extra_ca(pem: &[u8]) -> Result<(), &'static str> {
    add_extra_roots(&mut RootCertStore::empty(), pem)
}

fn add_extra_roots(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), &'static str> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "is not valid PEM")?;
    if certs.is_empty() {
        return Err("contains no certificate");
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| "contains an unusable certificate")?;
    }
    Ok(())
}

/// `UpstreamTls::Require`: encrypt, but accept any certificate. Handshake signatures are still checked.
#[derive(Debug)]
struct NoVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ---- authentication ----

#[derive(Default)]
struct StartupResult {
    pid: i32,
    key: Bytes,
    params: BTreeMap<String, String>,
    tx_status: u8,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum AuthState {
    Start,
    Md5Sent,
    ScramFirstSent,
    ScramFinalSent,
    ScramVerified,
    Done,
}

async fn send_password_message<S: AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> Result<(), ServerError> {
    let mut out = BytesMut::new();
    write_message(&mut out, b'p', payload);
    stream.write_all(&out).await.map_err(ServerError::Connect)
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    pool: &PoolConfig,
    out: &mut StartupResult,
) -> Result<(), ServerError> {
    let mut state = AuthState::Start;
    let mut scram: Option<ScramClient> = None;
    loop {
        let msg = read_message_limited(stream, buf, MAX_STARTUP_PHASE_MESSAGE).await?;
        let authenticated = state == AuthState::Done;
        match msg.tag {
            b'R' => {
                let p = &msg.payload;
                let Some(code) = p
                    .get(..4)
                    .map(|c| i32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                else {
                    return Err(ServerError::Protocol("short authentication message"));
                };
                match (code, state) {
                    (0, AuthState::Start | AuthState::Md5Sent | AuthState::ScramVerified) => {
                        state = AuthState::Done;
                    }
                    (0, _) => {
                        return Err(ServerError::Auth(
                            "server finished authentication before proving its identity".into(),
                        ));
                    }
                    (3, _) => {
                        return Err(ServerError::Auth(
                            "server asked for a cleartext password, which is not supported".into(),
                        ));
                    }
                    (5, AuthState::Start) => {
                        let salt: [u8; 4] = p[4..]
                            .try_into()
                            .map_err(|_| ServerError::Protocol("bad MD5 salt"))?;
                        let mut resp =
                            md5_response(&pool.key.user, &pool.password, salt).into_bytes();
                        resp.push(0);
                        send_password_message(stream, &resp).await?;
                        state = AuthState::Md5Sent;
                    }
                    (10, AuthState::Start) => {
                        if !sasl_mechanisms(&p[4..]).any(|m| m == SCRAM_MECHANISM) {
                            return Err(ServerError::Auth(
                                "server offers no supported SASL mechanism".into(),
                            ));
                        }
                        let mut client = ScramClient::new(&pool.password);
                        let first = client.client_first();
                        let mut payload = Vec::with_capacity(first.len() + 32);
                        payload.extend_from_slice(SCRAM_MECHANISM.as_bytes());
                        payload.push(0);
                        payload.extend_from_slice(&(first.len() as i32).to_be_bytes());
                        payload.extend_from_slice(&first);
                        send_password_message(stream, &payload).await?;
                        scram = Some(client);
                        state = AuthState::ScramFirstSent;
                    }
                    (11, AuthState::ScramFirstSent) => {
                        let mut client = scram
                            .take()
                            .ok_or(ServerError::Protocol("no SCRAM state"))?;
                        let server_first = p[4..].to_vec();
                        // PBKDF2 runs for a server-chosen number of rounds: keep it off the async executor.
                        let (client, result) = tokio::task::spawn_blocking(move || {
                            let r = client.handle_server_first(&server_first);
                            (client, r)
                        })
                        .await
                        .map_err(|_| ServerError::Auth("authentication task failed".into()))?;
                        let final_msg = result.map_err(|e| ServerError::Auth(e.to_string()))?;
                        send_password_message(stream, &final_msg).await?;
                        scram = Some(client);
                        state = AuthState::ScramFinalSent;
                    }
                    (12, AuthState::ScramFinalSent) => {
                        let client = scram
                            .take()
                            .ok_or(ServerError::Protocol("no SCRAM state"))?;
                        client
                            .verify_server_final(&p[4..])
                            .map_err(|e| ServerError::Auth(e.to_string()))?;
                        state = AuthState::ScramVerified;
                    }
                    (5 | 10 | 11 | 12, _) => {
                        return Err(ServerError::Protocol("authentication message out of order"));
                    }
                    _ => {
                        return Err(ServerError::Auth(
                            "server asked for an unsupported authentication method".into(),
                        ));
                    }
                }
            }
            b'E' => {
                let (sqlstate, message) = parse_error(&msg.payload);
                // Only class 28 (invalid authorization) before AuthenticationOk is a credential failure; its
                // text carries no password, only the server's code and message. Anything else (too many clients,
                // server starting up, ...) is a state of the server.
                return Err(if !authenticated && sqlstate.starts_with("28") {
                    ServerError::Auth(format!("{sqlstate}: {message}"))
                } else {
                    ServerError::Fatal { sqlstate }
                });
            }
            b'N' => {}
            b'S' if authenticated => {
                if let Some((name, value)) = parse_parameter_status(&msg.payload) {
                    out.params.insert(name, value);
                }
            }
            b'K' if authenticated => {
                if msg.payload.len() < 8 {
                    return Err(ServerError::Protocol("short BackendKeyData"));
                }
                let pid = &msg.payload[..4];
                out.pid = i32::from_be_bytes([pid[0], pid[1], pid[2], pid[3]]);
                out.key = msg.payload.slice(4..);
            }
            b'Z' if authenticated => {
                out.tx_status = *msg
                    .payload
                    .first()
                    .ok_or(ServerError::Protocol("empty ReadyForQuery"))?;
                return Ok(());
            }
            _ => return Err(ServerError::Protocol("unexpected message while connecting")),
        }
    }
}

fn sasl_mechanisms(mut data: &[u8]) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        let end = data.iter().position(|&b| b == 0)?;
        if end == 0 {
            return None;
        }
        let name = std::str::from_utf8(&data[..end]).unwrap_or("");
        data = &data[end + 1..];
        Some(name)
    })
}

fn parse_parameter_status(payload: &[u8]) -> Option<(String, String)> {
    let mut parts = payload.split(|&b| b == 0);
    let name = std::str::from_utf8(parts.next()?).ok()?;
    let value = std::str::from_utf8(parts.next()?).ok()?;
    Some((name.to_string(), value.to_string()))
}

/// For [`crate::fuzzing`]: everything that is read of a message of a server, whatever its type.
pub(crate) fn parse_any(msg: &Message) {
    sasl_mechanisms(&msg.payload).for_each(drop);
    parse_parameter_status(&msg.payload);
    parse_error(&msg.payload);
}

/// SQLSTATE (`C`) and message (`M`) of an ErrorResponse.
fn parse_error(payload: &[u8]) -> (String, String) {
    let (mut sqlstate, mut message) = (String::new(), String::new());
    let mut rest = payload;
    while let Some((&code, tail)) = rest.split_first() {
        if code == 0 {
            break;
        }
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let value = String::from_utf8_lossy(&tail[..end]).into_owned();
        match code {
            b'C' => sqlstate = value,
            b'M' => message = value,
            _ => {}
        }
        rest = tail.get(end + 1..).unwrap_or(&[]);
    }
    if sqlstate.is_empty() {
        sqlstate = "XX000".into();
    }
    (sqlstate, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use tokio::io::{DuplexStream, duplex};

    use crate::Secret;
    use crate::protocol::{error_response, read_message};

    fn bundle_len() -> usize {
        std::str::from_utf8(RDS_CA_BUNDLE)
            .unwrap()
            .matches("-----BEGIN CERTIFICATE-----")
            .count()
    }

    #[test]
    fn embedded_bundle_yields_every_certificate() {
        assert!(bundle_len() >= 114);
        let roots = build_roots(None).unwrap();
        assert_eq!(roots.len(), bundle_len());
    }

    #[test]
    fn roots_are_the_rds_bundle_plus_the_extra_ca_only() {
        // Two certificates of the bundle stand in for an extra CA of two certificates.
        let pem = std::str::from_utf8(RDS_CA_BUNDLE).unwrap();
        let end = "-----END CERTIFICATE-----";
        let first_two: String = pem
            .split_inclusive(end)
            .take(2)
            .collect::<String>()
            .trim()
            .to_string();
        let roots = build_roots(Some(first_two.as_bytes())).unwrap();
        assert_eq!(roots.len(), bundle_len() + 2);
        assert!(build_roots(Some(b"not pem")).is_err());
    }

    fn pool() -> PoolConfig {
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

    fn auth(code: i32, rest: &[u8]) -> Vec<u8> {
        let mut p = code.to_be_bytes().to_vec();
        p.extend_from_slice(rest);
        framed(b'R', &p)
    }

    /// Runs `authenticate` against a fake server that executes `script`.
    async fn run<F, Fut>(script: F) -> Result<(), ServerError>
    where
        F: FnOnce(DuplexStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let (mut client, server) = duplex(64 * 1024);
        let task = tokio::spawn(script(server));
        let mut buf = BytesMut::new();
        let mut out = StartupResult::default();
        let r = authenticate(&mut client, &mut buf, &pool(), &mut out).await;
        task.abort();
        r
    }

    /// Fake server side of SCRAM up to and including the server-first message.
    async fn scram_until_client_final(server: &mut DuplexStream) {
        let mut buf = BytesMut::new();
        server
            .write_all(&auth(10, b"SCRAM-SHA-256\0\0"))
            .await
            .unwrap();
        let first = read_message(server, &mut buf).await.unwrap();
        let data = &first.payload[first.payload.iter().position(|&b| b == 0).unwrap() + 5..];
        let data = std::str::from_utf8(data).unwrap();
        let nonce = data.split("r=").nth(1).unwrap();
        let server_first = format!("r={nonce}srvpart,s={},i=4096", B64.encode(b"salt"));
        server
            .write_all(&auth(11, server_first.as_bytes()))
            .await
            .unwrap();
        read_message(server, &mut buf).await.unwrap(); // client-final
    }

    #[tokio::test]
    async fn auth_ok_before_scram_final_is_rejected() {
        let r = run(|mut s| async move {
            scram_until_client_final(&mut s).await;
            s.write_all(&auth(0, b"")).await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(matches!(r, Err(ServerError::Auth(_))), "got {r:?}");
    }

    #[tokio::test]
    async fn auth_ok_after_scram_first_is_rejected() {
        let r = run(|mut s| async move {
            s.write_all(&auth(10, b"SCRAM-SHA-256\0\0")).await.unwrap();
            s.write_all(&auth(0, b"")).await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(matches!(r, Err(ServerError::Auth(_))), "got {r:?}");
    }

    #[tokio::test]
    async fn cleartext_request_is_refused() {
        let r = run(|mut s| async move {
            s.write_all(&auth(3, b"")).await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(matches!(r, Err(ServerError::Auth(_))), "got {r:?}");
    }

    #[tokio::test]
    async fn out_of_order_auth_message_is_rejected() {
        // SASLContinue and SASLFinal without a SCRAM exchange, and a second MD5 request.
        for msg in [auth(11, b"r=x,s=eA==,i=1"), auth(12, b"v=x")] {
            let r = run(|mut s| async move {
                s.write_all(&msg).await.unwrap();
                std::future::pending::<()>().await;
            })
            .await;
            assert!(matches!(r, Err(ServerError::Protocol(_))), "got {r:?}");
        }
        let r = run(|mut s| async move {
            s.write_all(&auth(5, &[1, 2, 3, 4])).await.unwrap();
            s.write_all(&auth(5, &[1, 2, 3, 4])).await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(matches!(r, Err(ServerError::Protocol(_))), "got {r:?}");
    }

    #[tokio::test]
    async fn unsupported_sasl_mechanism_is_refused() {
        let r = run(|mut s| async move {
            s.write_all(&auth(10, b"SCRAM-SHA-256-PLUS\0\0"))
                .await
                .unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(matches!(r, Err(ServerError::Auth(_))), "got {r:?}");
    }

    #[tokio::test]
    async fn malformed_md5_salt_is_rejected() {
        for salt in [&[1u8, 2, 3][..], &[1, 2, 3, 4, 5][..], &[][..]] {
            let msg = auth(5, salt);
            let r = run(|mut s| async move {
                s.write_all(&msg).await.unwrap();
                std::future::pending::<()>().await;
            })
            .await;
            assert!(matches!(r, Err(ServerError::Protocol(_))), "got {r:?}");
        }
    }

    #[tokio::test]
    async fn error_before_auth_ok_is_classified() {
        // Class 28 (invalid authorization) is a credential failure.
        let r = run(|mut s| async move {
            s.write_all(&error_response(
                "FATAL",
                "28P01",
                "password authentication failed",
            ))
            .await
            .unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(matches!(r, Err(ServerError::Auth(_))), "got {r:?}");
        // Anything else is a state of the server, not of the credentials.
        for code in ["53300", "57P03"] {
            let r = run(move |mut s| async move {
                s.write_all(&error_response("FATAL", code, "busy"))
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            })
            .await;
            assert!(
                matches!(&r, Err(ServerError::Fatal { sqlstate }) if sqlstate == code),
                "got {r:?}"
            );
        }
        // After AuthenticationOk any error is Fatal, class 28 included.
        let r = run(|mut s| async move {
            s.write_all(&auth(0, b"")).await.unwrap();
            s.write_all(&error_response("FATAL", "28000", "role not permitted"))
                .await
                .unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(
            matches!(&r, Err(ServerError::Fatal { sqlstate }) if sqlstate == "28000"),
            "got {r:?}"
        );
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
        conn.close();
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
        conn.close();
        assert!(start.elapsed() < Duration::from_millis(100));
        drop(server);

        // A server that is gone.
        let (mut conn, server) = connected().await;
        drop(server);
        assert!(becomes_unusable(&mut conn).await);
        conn.close();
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
        conn.close();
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
        conn.close();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [b'S', 0, 0, 0, 4, b'X', 0, 0, 0, 4]);
    }
}
