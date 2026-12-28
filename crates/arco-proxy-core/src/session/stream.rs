//! The client's byte stream (plain or TLS) and a cancel-safe reader of frontend messages.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::error::Elapsed;
use tokio_rustls::server::TlsStream;

use crate::protocol::{CodecError, Message};
use crate::stats::{self, Counter};

/// The client connection, before or after the TLS upgrade.
pub(crate) enum ClientStream<S> {
    Plain(S),
    Tls(Box<TlsStream<S>>),
}

impl<S> ClientStream<S> {
    pub(crate) fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The stream of a logged-in client, which counts the bytes that pass for its pool.
pub(crate) struct Counted<S> {
    stream: ClientStream<S>,
    pool: Arc<stats::Pool>,
}

impl<S> Counted<S> {
    pub(crate) fn new(stream: ClientStream<S>, pool: Arc<stats::Pool>) -> Self {
        Self { stream, pool }
    }
}

fn count(counter: &Counter, bytes: usize) {
    if bytes > 0 {
        counter.add(bytes as u64);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        count(&this.pool.bytes_received, buf.filled().len() - before);
        polled
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = polled {
            count(&this.pool.bytes_sent, n);
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Read size while no message header is buffered. Small, because an idle client keeps this much reserved.
const HEADER_READ: usize = 512;
/// Largest single read while a message body arrives; memory grows with the bytes that actually arrive.
const BODY_READ: usize = 64 * 1024;

/// Reads frontend messages into a buffer it owns and only ever consumes complete messages.
///
/// [`FrontendReader::read`] and [`FrontendReader::read_within`] are cancel-safe: their only await point is
/// `read_buf`, which either reads bytes into the buffer or reads nothing, so dropping the future (in
/// `tokio::select!` or on a timeout) loses no data and a later call continues where it stopped. The codec's
/// `read_message` is not, which is why the session uses this instead.
pub(crate) struct FrontendReader {
    buf: BytesMut,
}

impl FrontendReader {
    pub(crate) fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    /// For [`crate::fuzzing`]: with these bytes already read.
    pub(crate) fn holding(bytes: &[u8]) -> Self {
        Self { buf: bytes.into() }
    }

    /// The next message, or `None` on a clean end of stream (between messages). A length word above `max` is
    /// rejected as soon as the header is buffered.
    pub(crate) async fn read<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        max: usize,
    ) -> Result<Option<Message>, CodecError> {
        loop {
            if let Some(m) = self.try_next(max)? {
                return Ok(Some(m));
            }
            if !self.fill(r).await? {
                return Ok(None);
            }
        }
    }

    /// As [`Self::read`], but `Err(Elapsed)` once the peer has sent no byte at all for `silence` (`None`: no limit).
    /// A long message that keeps arriving is not silence.
    pub(crate) async fn read_within<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        max: usize,
        silence: Option<Duration>,
    ) -> Result<Result<Option<Message>, CodecError>, Elapsed> {
        let Some(silence) = silence else {
            return Ok(self.read(r, max).await);
        };
        loop {
            match self.try_next(max) {
                Ok(None) => {}
                done => return Ok(done),
            }
            match tokio::time::timeout(silence, self.fill(r)).await? {
                Ok(true) => {}
                Ok(false) => return Ok(Ok(None)),
                Err(e) => return Ok(Err(e)),
            }
        }
    }

    /// Reads ahead until the peer closes the connection or it fails. Past `max` bytes it stops reading, and then never
    /// returns. Cancel-safe: what was read is there for [`Self::read`].
    pub(crate) async fn until_closed<R: AsyncRead + Unpin>(&mut self, r: &mut R, max: usize) {
        while self.buf.len() <= max {
            self.buf.reserve(HEADER_READ);
            if !matches!(r.read_buf(&mut self.buf).await, Ok(n) if n > 0) {
                return;
            }
        }
        std::future::pending().await
    }

    /// Reads some bytes into the buffer. `false`: a clean end of stream.
    async fn fill<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> Result<bool, CodecError> {
        let want = match self.announced_len() {
            Some(len) => (1 + len - self.buf.len()).min(BODY_READ),
            None => HEADER_READ,
        };
        self.buf.reserve(want);
        if r.read_buf(&mut self.buf).await? > 0 {
            return Ok(true);
        }
        if self.buf.is_empty() {
            Ok(false)
        } else {
            Err(CodecError::Io(io::ErrorKind::UnexpectedEof.into()))
        }
    }

    /// A complete message already in the buffer, without reading.
    pub(crate) fn try_next(&mut self, max: usize) -> Result<Option<Message>, CodecError> {
        let Some(len) = self.announced_len() else {
            return Ok(None);
        };
        if len < 4 {
            return Err(CodecError::Malformed("message length is below 4"));
        }
        if len > max {
            return Err(CodecError::TooLarge { len, max });
        }
        if self.buf.len() < 1 + len {
            return Ok(None);
        }
        let mut frame = self.buf.split_to(1 + len);
        let tag = frame[0];
        frame.advance(5);
        if self.buf.is_empty() && self.buf.capacity() > BODY_READ {
            // Do not keep a large buffer for an idle client.
            self.buf = BytesMut::new();
        }
        Ok(Some(Message {
            tag,
            payload: frame.freeze(),
        }))
    }

    /// The length word of the buffered message, once its header is complete.
    fn announced_len(&self) -> Option<usize> {
        let h = self.buf.get(..5)?;
        Some(u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[tokio::test]
    async fn reads_messages_split_across_reads_and_pipelined() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        let mut r = FrontendReader::new();
        let mut bytes = frame(b'Q', b"select 1\0");
        bytes.extend(frame(b'X', b""));
        tx.write_all(&bytes[..3]).await.unwrap();
        let reading = tokio::spawn(async move {
            let a = r.read(&mut rx, 1024).await.unwrap().unwrap();
            let b = r.read(&mut rx, 1024).await.unwrap().unwrap();
            let end = r.read(&mut rx, 1024).await.unwrap();
            (a, b, end)
        });
        tokio::task::yield_now().await;
        tx.write_all(&bytes[3..]).await.unwrap();
        drop(tx);
        let (a, b, end) = reading.await.unwrap();
        assert_eq!((a.tag, &a.payload[..]), (b'Q', &b"select 1\0"[..]));
        assert_eq!((b.tag, b.payload.len()), (b'X', 0));
        assert!(end.is_none(), "EOF between messages is a clean close");
    }

    #[tokio::test]
    async fn eof_inside_a_message_is_an_error() {
        let mut data = &frame(b'Q', b"select 1\0")[..6];
        let mut r = FrontendReader::new();
        assert!(matches!(
            r.read(&mut data, 1024).await,
            Err(CodecError::Io(_))
        ));
    }

    #[tokio::test]
    async fn over_max_is_rejected_from_the_header() {
        let mut hdr = vec![b'p'];
        hdr.extend_from_slice(&(8193u32).to_be_bytes());
        let mut data = &hdr[..];
        let mut r = FrontendReader::new();
        assert!(matches!(
            r.read(&mut data, 8192).await,
            Err(CodecError::TooLarge {
                len: 8193,
                max: 8192
            })
        ));
        let mut short = &[b'Q', 0, 0, 0, 3][..];
        assert!(matches!(
            FrontendReader::new().read(&mut short, 8192).await,
            Err(CodecError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn cancelled_read_loses_nothing() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        let mut r = FrontendReader::new();
        let bytes = frame(b'Q', b"select 42\0");
        tx.write_all(&bytes[..7]).await.unwrap();
        // The read is cancelled while half the message is buffered.
        let timed_out =
            tokio::time::timeout(std::time::Duration::from_millis(20), r.read(&mut rx, 1024)).await;
        assert!(timed_out.is_err());
        tx.write_all(&bytes[7..]).await.unwrap();
        let m = r.read(&mut rx, 1024).await.unwrap().unwrap();
        assert_eq!(&m.payload[..], b"select 42\0");
    }

    #[tokio::test]
    async fn reading_ahead_notices_the_end_and_loses_nothing() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        let mut r = FrontendReader::new();
        let mut bytes = frame(b'Q', b"select 1\0");
        bytes.extend(frame(b'S', b""));
        tx.write_all(&bytes).await.unwrap();
        let open = Duration::from_millis(20);
        let ahead = tokio::time::timeout(open, r.until_closed(&mut rx, 1024)).await;
        assert!(ahead.is_err(), "still open");
        assert_eq!(r.read(&mut rx, 1024).await.unwrap().unwrap().tag, b'Q');
        tx.write_all(&bytes).await.unwrap();
        // It reads no more than it is allowed to, by one read at most.
        let ahead = tokio::time::timeout(open, r.until_closed(&mut rx, 4)).await;
        assert!(ahead.is_err());
        drop(tx);
        r.until_closed(&mut rx, 1024).await;
        for tag in *b"SQS" {
            assert_eq!(r.read(&mut rx, 1024).await.unwrap().unwrap().tag, tag);
        }
        assert!(r.read(&mut rx, 1024).await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn silence_is_measured_between_bytes() {
        let limit = Some(Duration::from_secs(1));
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        let mut r = FrontendReader::new();
        let sender = tokio::spawn(async move {
            // One message in pieces 600 ms apart: longer than the limit in all, never silent for that long.
            for piece in frame(b'Q', b"select 42\0").chunks(3) {
                tokio::time::sleep(Duration::from_millis(600)).await;
                tx.write_all(piece).await.unwrap();
            }
            tx
        });
        let m = r.read_within(&mut rx, 1024, limit).await.unwrap();
        assert_eq!(&m.unwrap().unwrap().payload[..], b"select 42\0");
        let _tx = sender.await.unwrap();
        let start = tokio::time::Instant::now();
        assert!(r.read_within(&mut rx, 1024, limit).await.is_err());
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn try_next_takes_only_buffered_complete_messages() {
        let mut bytes = frame(b'd', b"a");
        bytes.extend(frame(b'd', b"b"));
        bytes.extend(&frame(b'c', b"")[..2]);
        let mut data = &bytes[..];
        let mut r = FrontendReader::new();
        let first = r.read(&mut data, 1024).await.unwrap().unwrap();
        assert_eq!(&first.payload[..], b"a");
        let second = r.try_next(1024).unwrap().expect("buffered");
        assert_eq!(&second.payload[..], b"b");
        assert!(r.try_next(1024).unwrap().is_none(), "incomplete");
    }
}
