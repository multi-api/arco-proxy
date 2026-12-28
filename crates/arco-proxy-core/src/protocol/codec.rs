//! Framing: startup packets and regular tagged messages.

use std::fmt;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Upper bound for a single message (DataRow / CopyData included).
pub const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;
/// PostgreSQL's own limit for startup packets.
pub const MAX_STARTUP_LEN: usize = 10_000;

const SSL_REQUEST: u32 = 80_877_103;
const CANCEL_REQUEST: u32 = 80_877_102;
const GSSENC_REQUEST: u32 = 80_877_104;
/// Largest step by which a message buffer grows while its payload arrives.
const READ_CHUNK: usize = 64 * 1024;
const MAX_CANCEL_KEY: usize = 256;

/// A regular frontend/backend message. `payload` excludes the tag and the length word.
///
/// `Debug` deliberately omits the payload: it can carry query text or secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub tag: u8,
    pub payload: Bytes,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("tag", &(self.tag as char))
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// First packet of a connection.
#[derive(Clone, PartialEq, Eq)]
pub enum Startup {
    Ssl,
    GssEnc,
    Cancel {
        pid: i32,
        key: Bytes,
    },
    Params {
        version: u32,
        params: Vec<(String, String)>,
    },
}

impl fmt::Debug for Startup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Startup::Ssl => f.write_str("Ssl"),
            Startup::GssEnc => f.write_str("GssEnc"),
            // The cancel key is a secret: never print it.
            Startup::Cancel { pid, .. } => f
                .debug_struct("Cancel")
                .field("pid", pid)
                .finish_non_exhaustive(),
            Startup::Params { version, params } => f
                .debug_struct("Params")
                .field("version", version)
                .field(
                    "param_names",
                    &params.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
                )
                .finish(),
        }
    }
}

#[derive(Debug)]
pub enum CodecError {
    Io(std::io::Error),
    TooLarge { len: usize, max: usize },
    Malformed(&'static str),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::Io(e) => write!(f, "i/o error: {e}"),
            CodecError::TooLarge { len, max } => {
                write!(f, "message of {len} bytes exceeds the {max} byte limit")
            }
            CodecError::Malformed(what) => write!(f, "malformed message: {what}"),
        }
    }
}

impl std::error::Error for CodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CodecError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CodecError {
    fn from(e: std::io::Error) -> Self {
        CodecError::Io(e)
    }
}

/// Reads the startup packet. Accepts protocol 3.x (3.0 and 3.2 included).
pub async fn read_startup<R: AsyncRead + Unpin>(r: &mut R) -> Result<Startup, CodecError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_STARTUP_LEN {
        return Err(CodecError::TooLarge {
            len,
            max: MAX_STARTUP_LEN,
        });
    }
    if len < 8 {
        return Err(CodecError::Malformed("startup packet shorter than 8 bytes"));
    }
    let mut body = vec![0u8; len - 4];
    r.read_exact(&mut body).await?;
    let mut body = Bytes::from(body);
    let code = body.get_u32();
    match code {
        SSL_REQUEST => Ok(Startup::Ssl),
        GSSENC_REQUEST => Ok(Startup::GssEnc),
        CANCEL_REQUEST => {
            if body.len() < 4 + 4 || body.len() > 4 + MAX_CANCEL_KEY {
                return Err(CodecError::Malformed(
                    "cancel request has an invalid key length",
                ));
            }
            let pid = body.get_i32();
            Ok(Startup::Cancel { pid, key: body })
        }
        version if version >> 16 == 3 => Ok(Startup::Params {
            version,
            params: parse_params(&body)?,
        }),
        _ => Err(CodecError::Malformed("unsupported protocol version")),
    }
}

fn parse_params(mut body: &[u8]) -> Result<Vec<(String, String)>, CodecError> {
    let mut params = Vec::new();
    loop {
        let name = take_cstr(&mut body)?;
        if name.is_empty() {
            return Ok(params);
        }
        let value = take_cstr(&mut body)?;
        params.push((name, value));
    }
}

fn take_cstr(body: &mut &[u8]) -> Result<String, CodecError> {
    let end = body
        .iter()
        .position(|b| *b == 0)
        .ok_or(CodecError::Malformed(
            "unterminated string in startup packet",
        ))?;
    let s = std::str::from_utf8(&body[..end])
        .map_err(|_| CodecError::Malformed("startup string is not utf-8"))?;
    let s = s.to_owned();
    *body = &body[end + 1..];
    Ok(s)
}

/// Reads one tagged message, accepting up to [`MAX_MESSAGE_LEN`] bytes.
pub async fn read_message<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
) -> Result<Message, CodecError> {
    read_message_limited(r, buf, MAX_MESSAGE_LEN).await
}

/// Reads one tagged message whose length word is at most `max`, else `TooLarge` before any payload is read.
///
/// Memory grows in steps of at most [`READ_CHUNK`] as bytes actually arrive, never by the announced length. The payload
/// is split off `buf` without copying, so the returned `Bytes` owns that allocation and `buf` starts empty again.
pub async fn read_message_limited<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    max: usize,
) -> Result<Message, CodecError> {
    let mut header = [0u8; 5];
    r.read_exact(&mut header).await?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len < 4 {
        return Err(CodecError::Malformed("message length is below 4"));
    }
    if len > max {
        return Err(CodecError::TooLarge { len, max });
    }
    let payload_len = len - 4;
    buf.clear();
    while buf.len() < payload_len {
        let want = (payload_len - buf.len()).min(READ_CHUNK);
        buf.reserve(want);
        // `take` keeps read_buf from reading past this message into the next one.
        let n = (&mut *r).take(want as u64).read_buf(buf).await?;
        if n == 0 {
            return Err(CodecError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
    }
    Ok(Message {
        tag,
        payload: buf.split().freeze(),
    })
}

/// Appends `tag`, the length word and `payload` to `out`.
pub fn write_message(out: &mut BytesMut, tag: u8, payload: &[u8]) {
    out.reserve(5 + payload.len());
    out.put_u8(tag);
    out.put_u32((payload.len() + 4) as u32);
    out.put_slice(payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup_packet(code: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        v.extend_from_slice(&code.to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    #[tokio::test]
    async fn roundtrips_a_message() {
        let mut out = BytesMut::new();
        write_message(&mut out, b'Q', b"select 1\0");
        let mut r = &out[..];
        let mut buf = BytesMut::new();
        let m = read_message(&mut r, &mut buf).await.unwrap();
        assert_eq!(m.tag, b'Q');
        assert_eq!(&m.payload[..], b"select 1\0");
    }

    #[tokio::test]
    async fn roundtrips_an_empty_payload() {
        let mut out = BytesMut::new();
        write_message(&mut out, b'S', b"");
        let mut r = &out[..];
        let m = read_message(&mut r, &mut BytesMut::new()).await.unwrap();
        assert_eq!((m.tag, m.payload.len()), (b'S', 0));
    }

    #[tokio::test]
    async fn rejects_length_over_limit() {
        // Only the header is present: a check that read the payload would fail with Io instead.
        let mut hdr = vec![b'D'];
        hdr.extend_from_slice(&((MAX_MESSAGE_LEN + 1) as u32).to_be_bytes());
        let mut r = &hdr[..];
        match read_message(&mut r, &mut BytesMut::new()).await {
            Err(CodecError::TooLarge { len, max }) => {
                assert_eq!((len, max), (MAX_MESSAGE_LEN + 1, MAX_MESSAGE_LEN))
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        assert!(r.is_empty(), "header fully consumed, nothing more");
    }

    #[tokio::test]
    async fn large_header_short_body_is_io_error_without_big_allocation() {
        let mut data = vec![b'D'];
        data.extend_from_slice(&(MAX_MESSAGE_LEN as u32).to_be_bytes());
        data.extend_from_slice(&[0u8; 10]);
        let mut r = &data[..];
        let mut buf = BytesMut::new();
        assert!(matches!(
            read_message(&mut r, &mut buf).await,
            Err(CodecError::Io(_))
        ));
        assert!(
            buf.capacity() <= 2 * READ_CHUNK,
            "capacity was {}",
            buf.capacity()
        );
    }

    #[tokio::test]
    async fn limited_rejects_over_max() {
        let mut hdr = vec![b'p'];
        hdr.extend_from_slice(&1025u32.to_be_bytes());
        let mut r = &hdr[..];
        match read_message_limited(&mut r, &mut BytesMut::new(), 1024).await {
            Err(CodecError::TooLarge { len, max }) => assert_eq!((len, max), (1025, 1024)),
            other => panic!("expected TooLarge, got {other:?}"),
        }
        assert!(r.is_empty());
    }

    #[tokio::test]
    async fn multi_chunk_message_roundtrips() {
        let payload = vec![7u8; 3 * READ_CHUNK + 5];
        let mut out = BytesMut::new();
        write_message(&mut out, b'd', &payload);
        let mut r = &out[..];
        let m = read_message(&mut r, &mut BytesMut::new()).await.unwrap();
        assert_eq!(&m.payload[..], &payload[..]);
    }

    #[tokio::test]
    async fn rejects_length_under_four() {
        for len in [0u32, 3] {
            let mut hdr = vec![b'Q'];
            hdr.extend_from_slice(&len.to_be_bytes());
            let mut r = &hdr[..];
            assert!(matches!(
                read_message(&mut r, &mut BytesMut::new()).await,
                Err(CodecError::Malformed(_))
            ));
        }
    }

    #[tokio::test]
    async fn truncated_payload_is_io_error() {
        let mut r = &b"Q\0\0\0\x09ab"[..];
        assert!(matches!(
            read_message(&mut r, &mut BytesMut::new()).await,
            Err(CodecError::Io(_))
        ));
    }

    #[tokio::test]
    async fn buffer_is_reused_across_messages() {
        let mut out = BytesMut::new();
        write_message(&mut out, b'A', b"one");
        write_message(&mut out, b'B', b"two!");
        let mut r = &out[..];
        let mut buf = BytesMut::new();
        let a = read_message(&mut r, &mut buf).await.unwrap();
        let b = read_message(&mut r, &mut buf).await.unwrap();
        assert_eq!(
            (&a.payload[..], &b.payload[..]),
            (&b"one"[..], &b"two!"[..])
        );
    }

    #[tokio::test]
    async fn startup_parses_params() {
        for version in [196_608u32, 196_610] {
            let pkt = startup_packet(version, b"user\0alice\0database\0app\0\0");
            let mut r = &pkt[..];
            match read_startup(&mut r).await.unwrap() {
                Startup::Params { version: v, params } => {
                    assert_eq!(v, version);
                    assert_eq!(
                        params,
                        vec![
                            ("user".to_string(), "alice".to_string()),
                            ("database".to_string(), "app".to_string())
                        ]
                    );
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn startup_rejects_unknown_major_and_bad_params() {
        let pkt = startup_packet(2 << 16, b"\0");
        assert!(matches!(
            read_startup(&mut &pkt[..]).await,
            Err(CodecError::Malformed(_))
        ));
        let pkt = startup_packet(196_608, b"user\0alice");
        assert!(matches!(
            read_startup(&mut &pkt[..]).await,
            Err(CodecError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn startup_recognises_ssl_and_cancel() {
        let pkt = startup_packet(80_877_103, b"");
        assert_eq!(read_startup(&mut &pkt[..]).await.unwrap(), Startup::Ssl);
        let pkt = startup_packet(80_877_104, b"");
        assert_eq!(read_startup(&mut &pkt[..]).await.unwrap(), Startup::GssEnc);

        let mut body = 42i32.to_be_bytes().to_vec();
        body.extend_from_slice(&[9u8; 4]);
        let pkt = startup_packet(80_877_102, &body);
        assert_eq!(
            read_startup(&mut &pkt[..]).await.unwrap(),
            Startup::Cancel {
                pid: 42,
                key: Bytes::from_static(&[9u8; 4])
            }
        );

        // protocol 3.2: the key can be longer and is kept whole
        let mut body = 7i32.to_be_bytes().to_vec();
        body.extend_from_slice(&[5u8; 32]);
        let pkt = startup_packet(80_877_102, &body);
        match read_startup(&mut &pkt[..]).await.unwrap() {
            Startup::Cancel { pid, key } => assert_eq!((pid, &key[..]), (7, &[5u8; 32][..])),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn startup_over_limit_is_rejected() {
        let mut pkt = ((MAX_STARTUP_LEN + 1) as u32).to_be_bytes().to_vec();
        pkt.extend_from_slice(&196_608u32.to_be_bytes());
        match read_startup(&mut &pkt[..]).await {
            Err(CodecError::TooLarge { len, max }) => {
                assert_eq!((len, max), (MAX_STARTUP_LEN + 1, MAX_STARTUP_LEN))
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn debug_hides_payload_and_cancel_key() {
        let m = Message {
            tag: b'Q',
            payload: Bytes::from_static(b"select secret"),
        };
        assert!(!format!("{m:?}").contains("secret"));
        let s = Startup::Cancel {
            pid: 1,
            key: Bytes::from_static(b"KEYKEY"),
        };
        assert!(!format!("{s:?}").contains("KEY"));
    }
}
