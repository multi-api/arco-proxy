//! Extended query protocol batches: decoding the client's messages, renaming its prepared statements to the shared
//! server-side names, and putting the server's replies back in the order PostgreSQL would have sent them for the
//! client's original messages.
//!
//! # Reply slots
//!
//! Planning a batch yields the bytes for the server and one [`Slot`] per reply the client is owed or the server
//! will send, in protocol order:
//!
//! - `Server`: a message forwarded for the client; the server's reply goes to the client.
//! - `Synth`: answered by the proxy (`ParseComplete` for a statement the server connection already has,
//!   `CloseComplete` for a client's `Close` of a statement). Emitted when it reaches the head of the queue, that
//!   is after every earlier reply, and only if no earlier message failed.
//! - `Swallow`: a message the proxy injected (`Parse` of a statement the connection lacks, `Close` of an evicted
//!   one, or of one that was for an earlier transaction only). Its success reply is dropped; its error goes to the client in place of the client's next message.
//! - `Replace`: the proxy needs an error at this position (unknown or duplicate statement name, too many names).
//!   It sends an `Execute` of a portal that never exists, so the server fails here too and skips to `Sync`
//!   exactly as for a real error, and the client gets the proxy's error instead of the server's.
//! - `Copy`, `Flush`: CopyData/CopyDone/CopyFail and Flush sent along; no reply.
//!
//! After an error the server skips every message up to `Sync`; [`Replies`] does the same with the slots, so no
//! synthesised reply follows a failure. Changes to the statement maps are made while planning (later messages of
//! the batch depend on them) and carry undo records: a slot that fails or is skipped is undone, in reverse order. That
//! holds for an `Execute` too: after a `DISCARD ALL` or `DEALLOCATE ALL` the rest of the batch is planned for a client and
//! a connection without statements, as the server will find them ([`Act`](super::params::Act)). If the reply is
//! not the one planned for, the records are given up, and the connection with them ([`Replies::check_clear`]).
//!
//! The server sends buffered replies only at `Sync`, `Flush` or the end of a simple `Query`, so replies are waited
//! for only while one of those is outstanding ([`Replies::awaiting`]). After a COPY FROM STDIN fed by the client the
//! batch's `Sync` was consumed by the copy, and the rest of the replies come with the client's next `Sync`. That is so if the
//! server got to read it: a COPY can fail before it reads anything (a trigger for the whole statement), and then the server
//! answers that `Sync`. So the end of a COPY that failed stays open until the session has asked ([`Replies::unsettled`]).
//!
//! # Sending a batch again
//!
//! A shared statement goes stale when a schema change alters its result type: PostgreSQL then answers `0A000` to a
//! `Bind` or `Describe` of it. If nothing of the batch has run by then, and the batch asks for the statement's
//! description before its first `Execute`, the session prepares the statement again and sends the batch once more.
//! Without the description ([`Plan::described`]) the client would decode the new rows by the one it got when it
//! prepared the statement, so it gets the error. So does one that chose a result format for each column, as their
//! number may have changed. [`repeatable`] says which batches qualify, [`Replies::arm`] starts watching one, and
//! [`Replies::stale`] recognises the error. While armed, [`Replies`] keeps the undo records of the client's statement
//! map for replies already passed, so [`Replies::rewind`] can take the whole batch back. It disarms itself at the
//! first reply to an `Execute` (sent in order, so none has run before it) and at every other error.

mod plan;
mod replies;
mod request;

#[cfg(doc)]
use plan::Slot;
pub(crate) use plan::{
    IN_FAILED_TRANSACTION, Plan, RESERVED_NAME, Start, plan, refuse_batch, refuse_query, repeatable,
};
pub(super) use replies::sqlstate;
pub(crate) use replies::{Event, Replies, shown};
pub(crate) use request::{
    PlanCost, Request, WAITING_CLOSE_COST, answer_locally, decode, detached, memory_cost,
    parse_any, query_text, repreparing_cost, unanswered_cost,
};

#[cfg(test)]
mod tests {
    use bytes::{Bytes, BytesMut};

    use super::*;
    use crate::protocol::{Message, error_response, ready_for_query};
    use crate::session::params::{ParamState, ServerSession, SessionParams};
    use crate::session::statements::{
        ClientStatements, ParseBody, PathInForce, ServerStatements, StatementKey,
    };

    pub(super) fn m(tag: u8, payload: &[u8]) -> Message {
        Message {
            tag,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    pub(super) fn cstr(p: &mut Vec<u8>, s: &str) {
        p.extend_from_slice(s.as_bytes());
        p.push(0);
    }

    pub(super) fn parse(name: &str, sql: &str) -> Message {
        let mut p = Vec::new();
        cstr(&mut p, name);
        cstr(&mut p, sql);
        p.extend_from_slice(&0i16.to_be_bytes());
        m(b'P', &p)
    }

    pub(super) fn bind(stmt: &str) -> Message {
        let mut p = Vec::new();
        cstr(&mut p, "");
        cstr(&mut p, stmt);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        m(b'B', &p)
    }

    pub(super) fn target(tag: u8, kind: u8, name: &str) -> Message {
        let mut p = vec![kind];
        cstr(&mut p, name);
        m(tag, &p)
    }

    pub(super) fn execute() -> Message {
        m(b'E', b"\0\0\0\0\0")
    }

    pub(super) fn body(sql: &str) -> ParseBody {
        ParseBody::decode(&parse("x", sql).payload, &key(), PathInForce::Default)
            .unwrap()
            .1
    }

    pub(super) fn err() -> Message {
        let e = error_response("ERROR", "22012", "boom");
        m(b'E', &e[5..])
    }

    pub(super) fn rfq() -> Message {
        m(b'Z', &ready_for_query(b'I')[5..])
    }

    pub(super) fn ok(tag: u8) -> Message {
        m(tag, b"")
    }

    /// Splits framed bytes into (tag, statement or portal name) for messages that carry one, else (tag, "").
    pub(super) fn sent(bytes: &[u8]) -> Vec<(char, String)> {
        let mut out = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            let (tag, payload) = (rest[0], &rest[5..1 + len]);
            let name = |p: &[u8]| {
                String::from_utf8_lossy(&p[..p.iter().position(|b| *b == 0).unwrap()]).into_owned()
            };
            let what = match tag {
                b'P' => name(payload),
                b'B' => name(&payload[payload.iter().position(|b| *b == 0).unwrap() + 1..]),
                b'D' | b'C' => format!("{}{}", payload[0] as char, name(&payload[1..])),
                b'E' => name(payload),
                _ => String::new(),
            };
            out.push((tag as char, what));
            rest = &rest[1 + len..];
        }
        out
    }

    /// Client-visible output as (tag, SQLSTATE or "").
    pub(super) fn seen(out: &[u8]) -> Vec<(char, String)> {
        let mut v = Vec::new();
        let mut rest = out;
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            let (tag, payload) = (rest[0], &rest[5..1 + len]);
            let code = if tag == b'E' {
                payload
                    .split(|b| *b == 0)
                    .find(|f| f.first() == Some(&b'C'))
                    .map(|f| String::from_utf8_lossy(&f[1..]).into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            v.push((tag as char, code));
            rest = &rest[1 + len..];
        }
        v
    }

    pub(super) fn tags(v: &[(char, String)]) -> String {
        v.iter().map(|(t, _)| *t).collect()
    }

    pub(super) fn key() -> StatementKey {
        StatementKey::from_bytes([3; 32])
    }

    pub(super) fn decode_test(msg: Message) -> Result<Request, &'static str> {
        decode(msg, &key(), PathInForce::Default)
    }

    pub(super) struct World {
        pub(super) failed_tx: bool,
        pub(super) params: SessionParams,
        pub(super) client: ClientStatements,
        pub(super) server: ServerStatements,
        pub(super) session: ServerSession,
        pub(super) replies: Replies,
        pub(super) out: BytesMut,
        /// Watch the batches sent.
        pub(super) arm: bool,
    }

    impl World {
        pub(super) fn new(capacity: usize) -> Self {
            Self {
                failed_tx: false,
                params: SessionParams::new(ParamState::default()),
                client: ClientStatements::new(),
                server: ServerStatements::new(capacity),
                session: ServerSession::default(),
                replies: Replies::default(),
                out: BytesMut::new(),
                arm: false,
            }
        }

        /// Plans `msgs`, returns what goes to the server.
        pub(super) fn send(&mut self, msgs: Vec<Message>) -> Vec<(char, String)> {
            let reqs: Vec<Request> = msgs.into_iter().map(|m| decode_test(m).unwrap()).collect();
            let tags = self
                .params
                .tag_batch(&reqs, &self.client, &mut self.session);
            let key = key();
            let start = Start {
                failed_tx: self.failed_tx,
                path: self.params.batch_path(&key, None),
                closes: true,
                key: &key,
            };
            let (client, server) = (&mut self.client, &mut self.server);
            let plan = plan(&reqs, client, server, start, &tags, self.arm);
            if self.arm {
                self.replies.arm(plan.described);
            }
            self.replies.push(plan.slots);
            self.replies
                .advance(&mut self.out, &mut self.client, &mut self.server);
            sent(&plan.out.parts().concat())
        }

        pub(super) fn reply(&mut self, msgs: Vec<Message>) -> Vec<Event> {
            msgs.iter()
                .map(|r| {
                    if matches!(r.tag, b'C' | b'I' | b's') {
                        let cleared = crate::session::simple::clears_statements(r);
                        let (client, server) = (&mut self.client, &mut self.server);
                        self.replies.check_clear(cleared, client, server);
                    }
                    self.replies
                        .on_server(r, false, &mut self.out, &mut self.client, &mut self.server)
                        .expect("expected reply")
                })
                .collect()
        }

        pub(super) fn seen(&mut self) -> Vec<(char, String)> {
            let v = seen(&self.out);
            self.out.clear();
            v
        }
    }

    pub(super) fn error_with(code: &str) -> Message {
        let e = error_response("ERROR", code, "boom");
        m(b'E', &e[5..])
    }
}
