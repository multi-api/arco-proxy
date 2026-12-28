//! Startup phase of a client session: TLS negotiation, the startup packet, admission checks and SCRAM-SHA-256.
//! The caller bounds all of it with one timeout, `startup_timeout`.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::limiter::{LoginAttempt, Verdict};
use super::shared::{NoPlace, Places};
use super::stream::{ClientStream, FrontendReader};
use super::{SessionError, Shared, Unauthenticated};
use crate::auth::{AuthError, ScramServer, ScramVerifier};
use crate::cancel::{KEY_LEN_3_0, KEY_LEN_3_2};
use crate::config::PoolKey;
use crate::pool::{Connector, Pool};
use crate::protocol::{Startup, error_response, read_startup, write_message};
use crate::stats::Refusal;

/// Largest message accepted before authentication; SASL messages are a few hundred bytes.
const MAX_AUTH_MESSAGE: usize = 8 * 1024;
const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";
/// PostgreSQL truncates identifiers to this many bytes; the user name echoed in errors is bounded the same way.
pub(super) const MAX_SHOWN_NAME: usize = 63;
/// Newest protocol minor version the proxy speaks toward clients (3.2: long cancel keys).
const NEWEST_MINOR: u32 = 2;

/// An authenticated client, ready for ParameterStatus, BackendKeyData and ReadyForQuery.
pub(super) struct Login<S, C: Connector> {
    pub stream: ClientStream<S>,
    pub reader: FrontendReader,
    pub pool: Arc<Pool<C>>,
    /// Cancel key length for the negotiated protocol version.
    pub key_len: usize,
    /// The startup packet's parameters, as sent.
    pub params: Vec<(String, String)>,
    pub places: Places,
}

pub(crate) async fn write_flush<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> Result<(), SessionError> {
    stream.write_all(bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Sends a FATAL error (best effort) and returns `err`.
async fn refuse<S: AsyncWrite + Unpin, T>(
    stream: &mut S,
    sqlstate: &str,
    message: &str,
    err: SessionError,
) -> Result<T, SessionError> {
    let _ = write_flush(stream, &error_response("FATAL", sqlstate, message)).await;
    Err(err)
}

pub(crate) fn auth_request(out: &mut BytesMut, code: i32, data: &[u8]) {
    let mut p = Vec::with_capacity(4 + data.len());
    p.extend_from_slice(&code.to_be_bytes());
    p.extend_from_slice(data);
    write_message(out, b'R', &p);
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character boundary.
pub(super) fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// At `max_clients`: the same answer before any SCRAM work and after a valid proof.
async fn too_many_clients<S: AsyncWrite + Unpin, T>(stream: &mut S) -> Result<T, SessionError> {
    const MESSAGE: &str = "too many clients";
    refuse(stream, "53300", MESSAGE, SessionError::Refused(MESSAGE)).await
}

/// At the pool's `max_clients`, which only a client that has proved its password gets to know.
async fn pool_is_full<S: AsyncWrite + Unpin, T>(stream: &mut S) -> Result<T, SessionError> {
    const MESSAGE: &str = "too many clients for this pool (max_clients)";
    refuse(stream, "53300", MESSAGE, SessionError::Refused(MESSAGE)).await
}

/// Runs the startup phase. `Ok(None)`: the connection carried a CancelRequest and is done.
/// `admitted` is held until the client is authenticated or its socket is closed.
pub(super) async fn login<S, C>(
    stream: S,
    peer: SocketAddr,
    shared: &Shared<C>,
    admitted: Unauthenticated,
) -> Result<Option<Login<S, C>>, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector,
{
    let mut stream = ClientStream::Plain(stream);
    let (mut ssl_answered, mut gss_answered) = (false, false);
    let (version, params) = loop {
        match read_startup(&mut stream).await? {
            Startup::Ssl if !ssl_answered => {
                ssl_answered = true;
                // `read_startup` read exactly the request, so no plaintext byte can be left over for TLS.
                match &shared.tls {
                    Some(acceptor) => {
                        write_flush(&mut stream, b"S").await?;
                        stream = match stream {
                            ClientStream::Plain(s) => ClientStream::Tls(Box::new(
                                acceptor.accept(s).await.map_err(|_| SessionError::Tls)?,
                            )),
                            tls => tls,
                        };
                    }
                    None => write_flush(&mut stream, b"N").await?,
                }
            }
            Startup::GssEnc if !gss_answered && !stream.is_tls() => {
                gss_answered = true;
                write_flush(&mut stream, b"N").await?;
            }
            Startup::Ssl | Startup::GssEnc => {
                return Err(SessionError::Protocol("repeated encryption request"));
            }
            // Forwarded in the background and the connection closed at once, so the client learns nothing from the
            // timing; the registry checks the key, and bounds and times out the work.
            Startup::Cancel { pid, key } => {
                let cancels = shared.cancels.clone();
                let per_pool = shared.config().node.cancel_permits_per_pool;
                tokio::spawn(async move { cancels.cancel(pid, &key, per_pool).await });
                return Ok(None);
            }
            Startup::Params { version, params } => break (version, params),
        }
    };

    // Spares a full proxy the SCRAM work. What enforces the cap is taking the place, once the proof is verified.
    let config = shared.config();
    if shared.clients() >= config.node.max_clients {
        shared.events.refused(Refusal::MaxClients, peer);
        return too_many_clients(&mut stream).await;
    }
    if let Some(tls) = &config.node.client_tls
        && tls.required
        && !stream.is_tls()
    {
        shared.events.refused(Refusal::TlsRequired, peer);
        return refuse(
            &mut stream,
            "28000",
            "TLS is required",
            SessionError::Refused("TLS is required"),
        )
        .await;
    }
    drop(config);

    let minor = version & 0xFFFF;
    let mut out = BytesMut::new();
    negotiate(&mut out, version, &params);
    let key_len = if minor >= NEWEST_MINOR {
        KEY_LEN_3_2
    } else {
        KEY_LEN_3_0
    };

    let param = |name: &str| {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let Some(user) = param("user").filter(|u| !u.is_empty()) else {
        return refuse(
            &mut stream,
            "28000",
            "no user name in the startup packet",
            SessionError::Protocol("no user name in the startup packet"),
        )
        .await;
    };
    let database = param("database").filter(|d| !d.is_empty()).unwrap_or(user);
    let key = PoolKey {
        database: database.to_string(),
        user: user.to_string(),
    };
    let failed = format!(
        "password authentication failed for user \"{}\"",
        truncate(user, MAX_SHOWN_NAME)
    );

    let pool = shared.registry.pool(&key);
    // For a pair that has no pool the node counts.
    let counters = pool.as_ref().map(|p| p.counters().clone());

    // Pre-check on recorded failures only: a key at its limit is refused before any SCRAM work.
    let Some(mut attempt) = shared.auth_limiter.begin(peer.ip(), database, user) else {
        let counters = counters.as_deref();
        shared.events.login_limited(peer, database, user, counters);
        return refuse(
            &mut stream,
            "53300",
            "too many failed login attempts",
            SessionError::Refused("too many failed login attempts"),
        )
        .await;
    };

    // An unknown (database, user) pair runs the same exchange against a verifier that no password matches and whose
    // salt is derived from the pair, so it fails exactly like a wrong password, shows a salt as stable and as
    // distinct as a real user's, and nothing reaches the server.
    let verifier = match &pool {
        Some(pool) => pool.verifier(),
        None => {
            let secret = &shared.unknown_secret[..];
            Arc::new(ScramVerifier::for_unknown_user(secret, database, user))
        }
    };
    let mut reader = FrontendReader::new();
    let server_final = prove(&mut stream, &mut reader, &mut out, &verifier, &mut attempt).await?;
    // The pool may have been removed or its password changed since the salt was sent. Neither has a grace period, so a
    // proof of the old password is as wrong as any, and a removed pool is unknown.
    let pool = pool.filter(|p| !p.is_retired());
    let counters = counters.filter(|_| pool.is_some());
    let current = |p: &Arc<Pool<C>>| Arc::ptr_eq(&p.verifier(), &verifier);
    // The verdict and the limit are decided together, so parallel attempts reveal at most ten verdicts per key.
    let proof_ok = server_final.is_some() && pool.as_ref().is_some_and(current);
    let why_not = if pool.is_some() {
        "wrong_password"
    } else {
        "unknown_pool"
    };
    match (attempt.judge(proof_ok), server_final, pool) {
        (Verdict::Accepted, Some(server_final), Some(pool)) => {
            // In this order the socket is never out of both counts.
            let places = match shared.take_places(&pool) {
                Ok(places) => places,
                Err(NoPlace::Node) => {
                    shared.events.refused(Refusal::MaxClients, peer);
                    return too_many_clients(&mut stream).await;
                }
                Err(NoPlace::Pool) => {
                    shared.events.pool_full(pool.counters(), peer);
                    return pool_is_full(&mut stream).await;
                }
            };
            drop(admitted);
            auth_request(&mut out, 12, &server_final);
            auth_request(&mut out, 0, &[]);
            write_flush(&mut stream, &out).await?;
            Ok(Some(Login {
                stream,
                reader,
                pool,
                key_len,
                params,
                places,
            }))
        }
        (Verdict::Limited, _, _) => {
            let counters = counters.as_deref();
            shared.events.login_limited(peer, database, user, counters);
            refuse(
                &mut stream,
                "53300",
                "too many failed login attempts",
                SessionError::Refused("too many failed login attempts"),
            )
            .await
        }
        _ => {
            let counters = counters.as_deref();
            shared
                .events
                .login_failed(peer, database, user, why_not, counters);
            refuse(&mut stream, "28P01", &failed, SessionError::AuthFailed).await
        }
    }
}

/// `NegotiateProtocolVersion`, if the client asked for a newer protocol or an option the proxy does not know.
pub(crate) fn negotiate(out: &mut BytesMut, version: u32, params: &[(String, String)]) {
    let minor = version & 0xFFFF;
    let unknown_options: Vec<&str> = params
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| k.starts_with("_pq_."))
        .collect();
    if minor > NEWEST_MINOR || !unknown_options.is_empty() {
        let mut p = Vec::new();
        p.put_u32(minor.min(NEWEST_MINOR));
        p.put_u32(unknown_options.len() as u32);
        for o in &unknown_options {
            p.extend_from_slice(o.as_bytes());
            p.push(0);
        }
        write_message(out, b'v', &p);
    }
}

/// The SCRAM-SHA-256 exchange, up to the client's proof. Returns server-final, to be sent if the login is accepted, or
/// `None` if the proof is wrong. The verdict is the caller's to give, with `attempt`. What `out` holds is sent first.
pub(crate) async fn prove<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrontendReader,
    out: &mut BytesMut,
    verifier: &ScramVerifier,
    attempt: &mut LoginAttempt<'_>,
) -> Result<Option<Vec<u8>>, SessionError> {
    let mut scram = ScramServer::new(verifier);

    let mut mechanisms = SCRAM_MECHANISM.as_bytes().to_vec();
    mechanisms.extend_from_slice(b"\0\0");
    auth_request(out, 10, &mechanisms);
    write_flush(stream, out).await?;
    out.clear();

    // An attempt that ends before server-first records nothing.
    let msg = read_password_message(stream, reader).await?;
    let Some((mechanism, client_first)) = parse_sasl_initial(&msg) else {
        return sasl_violation(stream).await;
    };
    if mechanism != SCRAM_MECHANISM {
        return sasl_violation(stream).await;
    }
    let server_first = match scram.handle_client_first(client_first) {
        Ok(m) => m,
        Err(_) => return sasl_violation(stream).await,
    };
    // The salt is about to be disclosed: from here, anything but success is a failure (also when abandoned).
    attempt.disclosed();
    auth_request(out, 11, &server_first);
    write_flush(stream, out).await?;
    out.clear();

    let msg = read_password_message(stream, reader).await?;
    match scram.handle_client_final(&msg) {
        Ok(m) => Ok(Some(m)),
        Err(AuthError::BadProof) => Ok(None),
        // A malformed client-final after the salt was sent: the attempt is dropped without a verdict, which records a
        // failure.
        Err(_) => sasl_violation(stream).await,
    }
}

async fn sasl_violation<S: AsyncWrite + Unpin, T>(stream: &mut S) -> Result<T, SessionError> {
    refuse(
        stream,
        "08P01",
        "invalid SASL authentication message",
        SessionError::Protocol("invalid SASL authentication message"),
    )
    .await
}

/// Reads one PasswordMessage (`p`), the only message type allowed during authentication.
async fn read_password_message<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrontendReader,
) -> Result<bytes::Bytes, SessionError> {
    match reader.read(stream, MAX_AUTH_MESSAGE).await? {
        Some(m) if m.tag == b'p' => Ok(m.payload),
        Some(_) => sasl_violation(stream).await,
        None => Err(SessionError::Client(std::io::ErrorKind::UnexpectedEof)),
    }
}

/// SASLInitialResponse: mechanism name, then the length-prefixed client-first message.
fn parse_sasl_initial(payload: &[u8]) -> Option<(&str, &[u8])> {
    let nul = payload.iter().position(|b| *b == 0)?;
    let mechanism = std::str::from_utf8(&payload[..nul]).ok()?;
    let rest = &payload[nul + 1..];
    let len = i32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
    let data = &rest[4..];
    (usize::try_from(len).ok()? == data.len()).then_some((mechanism, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sasl_initial_response_is_parsed_strictly() {
        let mut p = b"SCRAM-SHA-256\0".to_vec();
        p.extend_from_slice(&3i32.to_be_bytes());
        p.extend_from_slice(b"abc");
        assert_eq!(parse_sasl_initial(&p), Some(("SCRAM-SHA-256", &b"abc"[..])));
        let mut bad = b"SCRAM-SHA-256\0".to_vec();
        bad.extend_from_slice(&(-1i32).to_be_bytes());
        assert_eq!(parse_sasl_initial(&bad), None);
        let mut short = b"SCRAM-SHA-256\0".to_vec();
        short.extend_from_slice(&5i32.to_be_bytes());
        short.extend_from_slice(b"abc");
        assert_eq!(parse_sasl_initial(&short), None);
        assert_eq!(parse_sasl_initial(b"no-nul"), None);
    }

    #[test]
    fn shown_name_is_bounded_on_a_char_boundary() {
        assert_eq!(truncate("alice", 63), "alice");
        let long = "é".repeat(40); // 80 bytes
        let t = truncate(&long, 63);
        assert_eq!(t.len(), 62);
        assert!(long.starts_with(t));
    }
}
