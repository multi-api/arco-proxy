//! The client's byte stream (plain or TLS) and a cancel-safe reader of frontend messages.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_rustls::server::TlsStream;

use crate::memory::{Full, Reservation};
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

/// A message whose length word is above this is asked for ([`Admission`]) as soon as its header is there, before its body
/// is read. Up to it a message costs a client no more than its share of the read buffer.
pub(crate) const LARGE_MESSAGE: usize = 64 * 1024;

/// The time a large message of `size` bytes has to arrive in, from its header on: 30 s and one more for each 256 KiB. The
/// bytes announced are taken from others meanwhile, and a client that sends one now and then is never silent.
fn arrival_time(size: usize) -> Duration {
    Duration::from_secs(30) + Duration::from_millis(size as u64 * 1000 / (256 * 1024))
}

/// Why waiting for a message ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Late {
    /// The peer sent nothing for as long as it may be silent.
    Silent,
    /// A large message did not arrive within its [`arrival_time`].
    Message,
}

/// What is to become of a message longer than [`LARGE_MESSAGE`].
pub(crate) enum Admission {
    /// It is read whole, and handed on with the reservation.
    Keep(Reservation),
    /// It is thrown away as it arrives, there being no room for it or no use. Its length is known, so what follows it is
    /// read as if it had been kept.
    Drop(Option<Full>),
    /// It is handed on in pieces as they arrive, each a message with the same tag.
    Pieces,
}

/// A message of a client.
pub(crate) struct Incoming {
    /// Without its payload if `dropped`.
    pub(crate) msg: Message,
    /// The bytes of a large one, header included.
    pub(crate) memory: Option<Reservation>,
    pub(crate) dropped: bool,
    /// Why, if there was no room.
    pub(crate) full: Option<Full>,
}

/// The large message being read, and how many of its bytes are still to come.
enum Large {
    /// The header and the body, in a buffer of exactly their size.
    Kept {
        frame: BytesMut,
        left: usize,
        memory: Reservation,
    },
    Dropped {
        tag: u8,
        left: usize,
        full: Option<Full>,
    },
    Pieces {
        tag: u8,
        left: usize,
    },
}

/// Reads frontend messages into a buffer it owns and only ever consumes complete messages.
///
/// [`FrontendReader::read`] and [`FrontendReader::read_within`] are cancel-safe: their only await point is
/// `read_buf`, which either reads bytes into the buffer or reads nothing, so dropping the future (in
/// `tokio::select!` or on a timeout) loses no data and a later call continues where it stopped. The codec's
/// `read_message` is not, which is why the session uses this instead.
pub(crate) struct FrontendReader {
    buf: BytesMut,
    /// `buf` holds what follows it.
    large: Option<Large>,
    /// When the large message, kept or dropped, must be there. One that is handed on in pieces holds nothing.
    due: Option<Instant>,
}

impl FrontendReader {
    pub(crate) fn new() -> Self {
        Self::holding(&[])
    }

    /// For [`crate::fuzzing`]: with these bytes already read.
    pub(crate) fn holding(bytes: &[u8]) -> Self {
        Self {
            buf: bytes.into(),
            large: None,
            due: None,
        }
    }

    /// The next message, or `None` on a clean end of stream (between messages). A length word above `max` is
    /// rejected as soon as the header is buffered. For streams on which no message is large: `max` is the bound.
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

    /// As [`Self::read`], but [`Late`] once the peer has sent no byte at all for `silence` (`None`: no limit), or a large
    /// message takes longer than its [`arrival_time`]. `admit` decides, once for each, about a message longer than
    /// [`LARGE_MESSAGE`], from its tag and its size with the header.
    pub(crate) async fn read_within<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        max: usize,
        silence: Option<Duration>,
        admit: impl Fn(u8, usize) -> Admission,
    ) -> Result<Result<Option<Incoming>, CodecError>, Late> {
        loop {
            match self.try_incoming(max, &admit) {
                Ok(None) => {}
                done => return Ok(done),
            }
            let now = Instant::now();
            let due = self.due;
            if due.is_some_and(|due| due <= now) {
                return Err(Late::Message);
            }
            let silent = silence.map(|silence| now + silence);
            let filled = match silent.into_iter().chain(due).min() {
                Some(end) => match tokio::time::timeout_at(end, self.fill(r)).await {
                    Ok(filled) => filled,
                    Err(_) if due == Some(end) => return Err(Late::Message),
                    Err(_) => return Err(Late::Silent),
                },
                None => self.fill(r).await,
            };
            match filled {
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
        let read = if let Some(Large::Kept { frame, left, .. }) = &mut self.large {
            let read = r.read_buf(&mut frame.limit(*left)).await?;
            *left -= read;
            read
        } else {
            let want = match (&self.large, self.announced_len()) {
                (Some(Large::Dropped { left, .. } | Large::Pieces { left, .. }), _) => {
                    (*left).min(BODY_READ)
                }
                (_, Some(len)) => (1 + len - self.buf.len()).min(BODY_READ),
                (_, None) => HEADER_READ,
            };
            self.buf.reserve(want);
            r.read_buf(&mut self.buf).await?
        };
        if read > 0 {
            return Ok(true);
        }
        if self.buf.is_empty() && self.large.is_none() {
            Ok(false)
        } else {
            Err(CodecError::Io(io::ErrorKind::UnexpectedEof.into()))
        }
    }

    /// As [`Self::try_next`], for a stream with large messages: see [`Self::read_within`].
    pub(crate) fn try_incoming(
        &mut self,
        max: usize,
        admit: impl Fn(u8, usize) -> Admission,
    ) -> Result<Option<Incoming>, CodecError> {
        if self.large.is_none() {
            let len = self.announced_len();
            let Some(len) = len.filter(|len| (LARGE_MESSAGE + 1..=max).contains(len)) else {
                let whole = |msg| Incoming {
                    msg,
                    memory: None,
                    dropped: false,
                    full: None,
                };
                return Ok(self.try_next(max)?.map(whole));
            };
            let (tag, size) = (self.buf[0], 1 + len);
            let admission = admit(tag, size);
            if !matches!(admission, Admission::Pieces) {
                self.due = Some(Instant::now() + arrival_time(size));
            }
            self.large = Some(match admission {
                Admission::Keep(memory) => {
                    let mut frame = BytesMut::with_capacity(size);
                    let here = self.buf.split_to(size.min(self.buf.len()));
                    frame.extend_from_slice(&here);
                    Large::Kept {
                        left: size - here.len(),
                        frame,
                        memory,
                    }
                }
                Admission::Drop(full) => Large::Dropped {
                    tag,
                    left: size,
                    full,
                },
                Admission::Pieces => {
                    self.buf.advance(5);
                    Large::Pieces {
                        tag,
                        left: size - 5,
                    }
                }
            });
        }
        Ok(self.take_large())
    }

    /// What there is to hand on of the large message.
    fn take_large(&mut self) -> Option<Incoming> {
        let (taken, rest) = match self.large.take()? {
            Large::Kept {
                mut frame,
                left: 0,
                memory,
            } => {
                let tag = frame[0];
                frame.advance(5);
                let msg = Message {
                    tag,
                    payload: frame.freeze(),
                };
                let whole = Incoming {
                    msg,
                    memory: Some(memory),
                    dropped: false,
                    full: None,
                };
                (Some(whole), None)
            }
            kept @ Large::Kept { .. } => (None, Some(kept)),
            Large::Dropped { tag, left, full } => {
                let here = left.min(self.buf.len());
                self.buf.advance(here);
                let left = left - here;
                let msg = Message {
                    tag,
                    payload: Bytes::new(),
                };
                let gone = Incoming {
                    msg,
                    memory: None,
                    dropped: true,
                    full,
                };
                if left == 0 {
                    (Some(gone), None)
                } else {
                    (None, Some(Large::Dropped { tag, left, full }))
                }
            }
            Large::Pieces { tag, left } => {
                let here = left.min(self.buf.len());
                let msg = Message {
                    tag,
                    payload: self.buf.split_to(here).freeze(),
                };
                let piece = Incoming {
                    msg,
                    memory: None,
                    dropped: false,
                    full: None,
                };
                let left = left - here;
                let rest = (left > 0).then_some(Large::Pieces { tag, left });
                ((here > 0).then_some(piece), rest)
            }
        };
        self.large = rest;
        if self.large.is_none() {
            self.due = None;
            self.shrink();
        }
        taken
    }

    /// Does not keep a large buffer for an idle client.
    fn shrink(&mut self) {
        if self.buf.is_empty() && self.buf.capacity() > BODY_READ {
            self.buf = BytesMut::new();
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
        self.shrink();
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
    use crate::memory::Budget;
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
        let none = |_, _| Admission::Drop(None);
        let m = r.read_within(&mut rx, 1024, limit, none).await.unwrap();
        assert_eq!(&m.unwrap().unwrap().msg.payload[..], b"select 42\0");
        let _tx = sender.await.unwrap();
        let start = tokio::time::Instant::now();
        assert!(r.read_within(&mut rx, 1024, limit, none).await.is_err());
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

    /// Whatever becomes of a large message, what follows it is read right, however the bytes are cut.
    #[tokio::test]
    async fn a_large_message_is_admitted_from_its_header() {
        const MAX: usize = 1024 * 1024;
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut bytes = frame(b'P', b"small");
        bytes.extend(frame(b'd', &body));
        bytes.extend(frame(b'S', b""));
        bytes.extend(frame(b'd', &body));
        let budget = Budget::new();
        for how in ["keep", "drop", "pieces"] {
            for step in [1, 1000, 70_000, bytes.len()] {
                let asked = std::cell::Cell::new(0);
                let admit = |tag, size| {
                    assert_eq!((tag, size), (b'd', 200_005));
                    asked.set(asked.get() + 1);
                    match how {
                        "keep" => {
                            Admission::Keep(budget.reserve(&Budget::new(), size, 4 * MAX).unwrap())
                        }
                        "drop" => Admission::Drop(None),
                        _ => Admission::Pieces,
                    }
                };
                let mut r = FrontendReader::new();
                let mut seen: Vec<(u8, Vec<u8>)> = Vec::new();
                for part in bytes.chunks(step) {
                    let mut data = part;
                    while !data.is_empty() {
                        assert!(r.fill(&mut data).await.unwrap());
                        while let Some(m) = r.try_incoming(MAX, admit).unwrap() {
                            assert_eq!(m.dropped, how == "drop" && m.msg.tag == b'd');
                            let held = m.memory.as_ref().map(Reservation::bytes);
                            let kept = how == "keep" && m.msg.tag == b'd';
                            assert_eq!(held, kept.then_some(200_005));
                            match seen.last_mut() {
                                Some(last) if last.0 == b'd' && m.msg.tag == b'd' => {
                                    last.1.extend_from_slice(&m.msg.payload)
                                }
                                _ => seen.push((m.msg.tag, m.msg.payload.to_vec())),
                            }
                        }
                    }
                }
                let body = if how == "drop" {
                    Vec::new()
                } else {
                    body.clone()
                };
                let expected = [
                    (b'P', b"small".to_vec()),
                    (b'd', body.clone()),
                    (b'S', Vec::new()),
                    (b'd', body),
                ];
                assert!(seen == expected, "{how} in steps of {step}");
                assert_eq!(asked.get(), 2, "{how} in steps of {step}");
                assert_eq!(budget.used(), 0);
                // Nothing is left: the end is a clean one.
                assert!(!r.fill(&mut &[][..]).await.unwrap());
            }
        }
    }

    #[tokio::test]
    async fn the_end_inside_a_large_message_is_an_error() {
        for keep in [true, false] {
            let budget = Budget::new();
            let bytes = frame(b'Q', &[b'x'; 100_000]);
            let mut data = &bytes[..90_000];
            let mut r = FrontendReader::new();
            let admit = |_, size| match keep {
                true => Admission::Keep(budget.reserve(&Budget::new(), size, usize::MAX).unwrap()),
                false => Admission::Drop(None),
            };
            let end = r.read_within(&mut data, 1 << 20, None, admit).await;
            assert!(matches!(end, Ok(Err(CodecError::Io(_)))));
            drop(r);
            assert_eq!(budget.used(), 0);
        }
    }

    /// No longer than allowed, large or not, and nobody is asked.
    #[tokio::test]
    async fn too_large_a_message_is_not_offered() {
        let mut header = vec![b'Q'];
        header.extend_from_slice(&(1_000_001u32).to_be_bytes());
        let mut r = FrontendReader::holding(&header);
        let taken = r.try_incoming(1_000_000, |_, _| panic!("asked"));
        assert!(matches!(taken, Err(CodecError::TooLarge { .. })));
    }

    /// A large message has a time to arrive in, whether it is kept or thrown away, and whatever silence is allowed.
    #[tokio::test(start_paused = true)]
    async fn a_large_message_has_to_arrive_in_time() {
        const SIZE: usize = 10 * 1024 * 1024;
        let allowed = Duration::from_secs(30 + 40);
        let body = vec![b'x'; SIZE - 5];
        // A hundredth of it each `pause`, up to `parts` of them.
        for (keep, pause, parts, arrives) in [
            (true, 690, 100, true),
            (false, 690, 100, true),
            (true, 710, 100, false),
            (false, 710, 100, false),
            (true, 0, 0, false),
            (false, 0, 1, false),
        ] {
            let budget = Budget::new();
            let (mut tx, mut rx) = tokio::io::duplex(SIZE);
            let sent = frame(b'Q', &body);
            let start = Instant::now();
            let sender = tokio::spawn(async move {
                tx.write_all(&sent[..5]).await.unwrap();
                for part in sent[5..].chunks(SIZE / 100 + 1).take(parts) {
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                    if tx.write_all(part).await.is_err() {
                        break;
                    }
                }
                tx
            });
            let mut r = FrontendReader::new();
            for silence in [Some(Duration::from_secs(3600)), None] {
                if r.large.is_none() && silence.is_none() {
                    continue;
                }
                let admit = |_, size| match keep {
                    true => Admission::Keep(budget.reserve(&Budget::new(), size, 1 << 30).unwrap()),
                    false => Admission::Drop(None),
                };
                let read = r.read_within(&mut rx, 1 << 26, silence, admit).await;
                if arrives {
                    let msg = read.unwrap().unwrap().unwrap();
                    assert_eq!(msg.dropped, !keep);
                    assert!(start.elapsed() < allowed);
                } else {
                    // Asked again, it does not get more time.
                    assert_eq!(read.err(), Some(Late::Message));
                    assert_eq!(start.elapsed(), allowed);
                }
            }
            drop((r, rx));
            assert_eq!(budget.used(), 0);
            drop(sender.await.unwrap());
        }
    }

    /// Silence ends the wait for a large message as well, if it is the shorter of the two. One handed on in pieces has
    /// no time of its own.
    #[tokio::test(start_paused = true)]
    async fn silence_counts_inside_a_large_message() {
        for pieces in [false, true] {
            let (mut tx, mut rx) = tokio::io::duplex(1024);
            tx.write_all(&frame(b'd', &[0; 100_000])[..5])
                .await
                .unwrap();
            let mut r = FrontendReader::new();
            let admit = |_, _| match pieces {
                true => Admission::Pieces,
                false => Admission::Drop(None),
            };
            for (silence, late) in [
                (10, Late::Silent),
                (25, if pieces { Late::Silent } else { Late::Message }),
            ] {
                let limit = Some(Duration::from_secs(silence));
                let read = r.read_within(&mut rx, 1 << 20, limit, admit).await;
                assert_eq!(read.err(), Some(late), "{silence} s, in pieces: {pieces}");
            }
        }
    }
}
