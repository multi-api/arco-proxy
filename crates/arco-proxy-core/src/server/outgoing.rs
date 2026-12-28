use bytes::{Bytes, BytesMut};

use super::{BY_REFERENCE, PART, SHARED_TEXT};
use crate::protocol::write_message;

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
    pub(super) part: usize,
    pub(super) offset: usize,
}

impl WritePos {
    /// `written` more bytes of `parts` are.
    pub(super) fn advance(&mut self, parts: &[Bytes], written: usize) {
        self.offset += written;
        while let Some(part) = parts.get(self.part).filter(|p| self.offset >= p.len()) {
            self.offset -= part.len();
            self.part += 1;
        }
    }

    /// Whether every byte of `out` is written.
    pub(super) fn is_at_end(&self, out: &Outgoing) -> bool {
        let mut rest = out.parts().iter().skip(self.part);
        rest.next().is_none_or(|p| self.offset == p.len()) && rest.all(Bytes::is_empty)
    }
}
