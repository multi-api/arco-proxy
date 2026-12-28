//! One connection from the proxy to an upstream PostgreSQL server: connect, TLS, authenticate, send and receive.
//!
//! Neither [`ServerConn::send`] nor [`ServerConn::recv`] is cancel-safe (a partly read or written message would corrupt
//! the stream): never race them in `tokio::select!` and drop the connection if one of them is cancelled.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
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
use crate::config::{PoolConfig, PoolKey, Upstream, UpstreamTls};
use crate::protocol::{CodecError, Message, read_message, read_message_limited, write_message};

/// Amazon RDS / Aurora CA bundle, trusted next to the public roots. See `NOTICE` for its source.
static RDS_CA_BUNDLE: &[u8] = include_bytes!("../certs/rds-global-bundle.pem");

/// Largest message accepted while connecting; startup-phase messages are tiny.
const MAX_STARTUP_PHASE_MESSAGE: usize = 1024 * 1024;
const PROTOCOL_3_0: u32 = 196_608;
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F];
const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";

/// Why talking to an upstream server failed. Never carries a password or query text.
#[derive(Debug)]
pub enum ServerError {
    /// TCP connect or later I/O failure.
    Connect(io::Error),
    /// TLS could not be negotiated or the certificate was rejected.
    Tls(String),
    /// Authentication failed. The text is built here, or is the SQLSTATE and message the server gave.
    Auth(String),
    Protocol(&'static str),
    /// The server answered with an ErrorResponse (after authentication). `sqlstate` is its code.
    Fatal {
        sqlstate: String,
    },
    Timeout,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "upstream i/o error: {e}"),
            Self::Tls(m) => write!(f, "upstream TLS error: {m}"),
            Self::Auth(m) => write!(f, "upstream authentication failed: {m}"),
            Self::Protocol(m) => write!(f, "upstream protocol error: {m}"),
            Self::Fatal { sqlstate } => write!(f, "upstream server error {sqlstate}"),
            Self::Timeout => f.write_str("timed out connecting to the upstream server"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) => Some(e),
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

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// An authenticated connection to a server, owned by one pool for its whole life.
pub struct ServerConn {
    stream: Box<dyn Io>,
    buf: BytesMut,
    /// Set at creation, never changed.
    pub pool: PoolKey,
    pub backend_pid: i32,
    /// Cancel key from BackendKeyData. A secret: not part of `Debug`.
    pub backend_key: Bytes,
    /// ParameterStatus values as last reported by the server.
    pub params: BTreeMap<String, String>,
    pub created_at: Instant,
    pub last_used: Instant,
    tx_status: u8,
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
        let tcp = TcpStream::connect((upstream.host.as_str(), upstream.port))
            .await
            .map_err(ServerError::Connect)?;
        let _ = tcp.set_nodelay(true);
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
        Ok(Self {
            stream,
            buf,
            pool: pool.key.clone(),
            backend_pid: conn_info.pid,
            backend_key: conn_info.key,
            params: conn_info.params,
            created_at: now,
            last_used: now,
            tx_status: conn_info.tx_status,
        })
    }

    /// Writes `bytes` (already framed messages) to the server and flushes.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), ServerError> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(ServerError::Connect)?;
        self.stream.flush().await.map_err(ServerError::Connect)
    }

    /// Reads the next message. Keeps `params` current on ParameterStatus and `tx_status` on ReadyForQuery; the message
    /// is returned unchanged either way.
    pub async fn recv(&mut self) -> Result<Message, ServerError> {
        let msg = read_message(&mut self.stream, &mut self.buf).await?;
        match msg.tag {
            b'S' => {
                if let Some((name, value)) = parse_parameter_status(&msg.payload) {
                    self.params.insert(name, value);
                }
            }
            b'Z' => {
                if let Some(&status) = msg.payload.first() {
                    self.tx_status = status;
                }
            }
            _ => {}
        }
        Ok(msg)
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

async fn negotiate_tls(
    mut tcp: TcpStream,
    host: &str,
    tls: &UpstreamTls,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ServerError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = match tls {
        UpstreamTls::VerifyFull { extra_ca_pem } => {
            let mut roots = base_roots().clone();
            if let Some(pem) = extra_ca_pem {
                add_extra_roots(&mut roots, pem)?;
            }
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

/// Public web roots plus the Amazon RDS bundle, parsed once.
fn base_roots() -> &'static RootCertStore {
    static ROOTS: OnceLock<RootCertStore> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let rds: Vec<_> = CertificateDer::pem_slice_iter(RDS_CA_BUNDLE)
            .filter_map(Result::ok)
            .collect();
        roots.add_parsable_certificates(rds);
        roots
    })
}

fn add_extra_roots(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), ServerError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ServerError::Tls("extra CA is not valid PEM".into()))?;
    if certs.is_empty() {
        return Err(ServerError::Tls("extra CA contains no certificate".into()));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| ServerError::Tls("extra CA contains an unusable certificate".into()))?;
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
                return Err(if authenticated {
                    ServerError::Fatal { sqlstate }
                } else {
                    // Authentication failures carry no password: only the server's code and message.
                    ServerError::Auth(format!("{sqlstate}: {message}"))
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
