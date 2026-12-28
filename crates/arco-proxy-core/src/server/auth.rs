use std::collections::BTreeMap;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::ServerError;
use crate::auth::{ScramClient, md5_response};
use crate::config::PoolConfig;
use crate::protocol::{Message, read_message_limited, write_message};

/// Largest message accepted while connecting; startup-phase messages are tiny.
const MAX_STARTUP_PHASE_MESSAGE: usize = 1024 * 1024;
const PROTOCOL_3_0: u32 = 196_608;
const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";

pub(super) fn startup_packet(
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

// ---- authentication ----

#[derive(Default)]
pub(super) struct StartupResult {
    pub(super) pid: i32,
    pub(super) key: Bytes,
    pub(super) params: BTreeMap<String, String>,
    pub(super) tx_status: u8,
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

pub(super) async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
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
                // A copy: a slice would keep all of the read buffer for as long as the connection lives.
                out.key = Bytes::copy_from_slice(&msg.payload[4..]);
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

pub(super) fn parse_parameter_status(payload: &[u8]) -> Option<(String, String)> {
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
pub(super) fn parse_error(payload: &[u8]) -> (String, String) {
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

    use crate::protocol::{error_response, read_message};
    use crate::server::tests::{auth, pool};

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
}
