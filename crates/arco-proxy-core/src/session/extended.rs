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
//!   one). Its success reply is dropped; its error goes to the client in place of the client's next message.
//! - `Replace`: the proxy needs an error at this position (unknown or duplicate statement name, too many names).
//!   It sends an `Execute` of a portal that never exists, so the server fails here too and skips to `Sync`
//!   exactly as for a real error, and the client gets the proxy's error instead of the server's.
//! - `Copy`, `Flush`: CopyData/CopyDone/CopyFail and Flush sent along; no reply.
//!
//! After an error the server skips every message up to `Sync`; [`Replies`] does the same with the slots, so no
//! synthesised reply follows a failure. Changes to the statement maps are made while planning (later messages of
//! the batch depend on them) and carry undo records: a slot that fails or is skipped is undone, in reverse order.
//!
//! The server sends buffered replies only at `Sync`, `Flush` or the end of a simple `Query`, so replies are waited
//! for only while one of those is outstanding ([`Replies::awaiting`]). After a COPY FROM STDIN fed by the client the
//! batch's `Sync` was consumed by the copy, and the rest of the replies come with the client's next `Sync`.

use std::collections::VecDeque;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::statements::{
    ClientStatements, MAX_CLIENT_STATEMENTS, ParseBody, ServerStatements, StatementId,
    rewrite_bind, rewrite_describe, rewrite_parse, split_cstr,
};
use crate::protocol::{
    Message, close_complete, error_response, parse_complete, ready_for_query, write_message,
};

/// The portal the proxy executes to make the server fail at a given position. Nothing creates it.
const PROBE_PORTAL: &str = "ARCO_PROBE";
const TOO_MANY_STATEMENTS: &str =
    "too many prepared statements for this client session (limit 10000)";

/// A decoded frontend message of a batch.
pub(crate) enum Request {
    Parse {
        name: String,
        body: ParseBody,
        msg: Message,
    },
    Bind {
        stmt: String,
        msg: Message,
    },
    Describe {
        kind: u8,
        name: String,
        msg: Message,
    },
    Close {
        kind: u8,
        name: String,
        msg: Message,
    },
    Execute(Message),
    Sync(Message),
    Flush(Message),
    /// CopyData (`end` false), CopyDone or CopyFail (`end` true).
    Copy {
        msg: Message,
        end: bool,
    },
    Query(Message),
}

impl Request {
    pub(crate) fn is_sync(&self) -> bool {
        matches!(self, Request::Sync(_))
    }
}

/// Decodes a message of a batch. Messages whose names the proxy reads are checked in full.
pub(crate) fn decode(msg: Message) -> Result<Request, &'static str> {
    let name = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    Ok(match msg.tag {
        b'P' => {
            let (name, body) = ParseBody::decode(&msg.payload).ok_or("malformed Parse")?;
            Request::Parse { name, body, msg }
        }
        b'B' => {
            let (_, rest) = split_cstr(&msg.payload).ok_or("malformed Bind")?;
            let (stmt, _) = split_cstr(rest).ok_or("malformed Bind")?;
            Request::Bind {
                stmt: name(stmt),
                msg,
            }
        }
        b'D' | b'C' => {
            let (&kind, rest) = msg
                .payload
                .split_first()
                .ok_or("malformed Describe/Close")?;
            let (target, after) = split_cstr(rest).ok_or("malformed Describe/Close")?;
            if !matches!(kind, b'S' | b'P') || !after.is_empty() {
                return Err("malformed Describe/Close");
            }
            let target = name(target);
            if msg.tag == b'D' {
                Request::Describe {
                    kind,
                    name: target,
                    msg,
                }
            } else {
                Request::Close {
                    kind,
                    name: target,
                    msg,
                }
            }
        }
        b'E' => Request::Execute(msg),
        b'S' => Request::Sync(msg),
        b'H' => Request::Flush(msg),
        b'd' => Request::Copy { msg, end: false },
        b'c' | b'f' => Request::Copy { msg, end: true },
        b'Q' => Request::Query(msg),
        _ => return Err("unexpected message in an extended query batch"),
    })
}

/// Answers a batch that needs no server: only `Close` of named statements, `Sync` and `Flush`, with no
/// connection held (so ReadyForQuery is `I`). Returns false, changing nothing, for any other batch.
pub(crate) fn answer_locally(
    reqs: &[Request],
    client: &mut ClientStatements,
    out: &mut BytesMut,
) -> bool {
    let local = reqs.iter().all(|r| match r {
        Request::Close { kind, name, .. } => *kind == b'S' && !name.is_empty(),
        Request::Sync(_) | Request::Flush(_) => true,
        _ => false,
    });
    if !local {
        return false;
    }
    for r in reqs {
        match r {
            Request::Close { name, .. } => {
                client.remove(name);
                out.extend_from_slice(&close_complete());
            }
            Request::Sync(_) => out.extend_from_slice(&ready_for_query(b'I')),
            _ => {}
        }
    }
    true
}

/// What the server's replies to a forwarded message look like.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expect {
    Parse,
    Bind,
    Close,
    DescribeStatement,
    DescribePortal,
    Execute,
    Sync,
    Query,
}

enum Kind {
    Server(Expect),
    Synth(Bytes),
    Swallow(Expect),
    Replace(Bytes),
    Copy { end: bool },
    Flush,
}

/// One expected reply position; see the module documentation.
pub(crate) struct Slot {
    kind: Kind,
    undo: Vec<Undo>,
}

/// How to take back a change to the statement maps made while planning. Records taken before a `clear` (whose
/// generation no longer matches) are ignored.
enum Undo {
    ClientAdded {
        name: String,
        generation: u64,
    },
    ClientRemoved {
        name: String,
        entry: (StatementId, Arc<ParseBody>),
        generation: u64,
    },
    ServerAdded {
        id: StatementId,
        generation: u64,
    },
    ServerEvicted {
        id: StatementId,
        generation: u64,
    },
}

fn undo(records: Vec<Undo>, client: &mut ClientStatements, server: &mut ServerStatements) {
    for r in records.into_iter().rev() {
        match r {
            Undo::ClientAdded { name, generation } if generation == client.generation() => {
                client.remove(&name);
            }
            Undo::ClientRemoved {
                name,
                entry,
                generation,
            } if generation == client.generation() => client.restore(name, entry),
            Undo::ServerAdded { id, generation } if generation == server.generation() => {
                server.remove(id);
            }
            Undo::ServerEvicted { id, generation } if generation == server.generation() => {
                // Undone in reverse order, so the statement that took its place is gone again: nothing is evicted.
                server.insert(id);
            }
            _ => {}
        }
    }
}

/// A planned batch: bytes for the server and the reply slots.
pub(crate) struct Plan {
    pub(crate) out: BytesMut,
    pub(crate) slots: Vec<Slot>,
}

/// Plans `reqs` against the client's statements and those of the server connection that will run them. Changes both
/// maps as if every message succeeds; [`Replies`] undoes what fails or is skipped.
pub(crate) fn plan(
    reqs: Vec<Request>,
    client: &mut ClientStatements,
    server: &mut ServerStatements,
) -> Plan {
    let mut p = Planner {
        client,
        server,
        out: BytesMut::new(),
        slots: Vec::with_capacity(reqs.len()),
    };
    for r in reqs {
        p.add(r);
    }
    Plan {
        out: p.out,
        slots: p.slots,
    }
}

struct Planner<'a> {
    client: &'a mut ClientStatements,
    server: &'a mut ServerStatements,
    out: BytesMut,
    slots: Vec<Slot>,
}

impl Planner<'_> {
    fn add(&mut self, r: Request) {
        match r {
            Request::Parse { name, msg, .. } if name.is_empty() => self.raw(&msg, Expect::Parse),
            Request::Parse { name, body, msg } => {
                if self.client.get(&name).is_some() {
                    self.fail(
                        "42P05",
                        &format!("prepared statement \"{name}\" already exists"),
                    );
                } else if self.client.len() >= MAX_CLIENT_STATEMENTS {
                    self.fail("53400", TOO_MANY_STATEMENTS);
                } else {
                    let generation = self.client.generation();
                    let id = self.client.insert(&name, body);
                    let undo = vec![Undo::ClientAdded { name, generation }];
                    if self.server.contains(id) {
                        self.slot(Kind::Synth(parse_complete()), undo);
                    } else {
                        let parse = rewrite_parse(&msg, &id.server_name());
                        self.prepare(id, &parse, Kind::Server(Expect::Parse), undo);
                    }
                }
            }
            Request::Bind { stmt, msg } if stmt.is_empty() => self.raw(&msg, Expect::Bind),
            Request::Bind { stmt, msg } => {
                if let Some(id) = self.statement(&stmt) {
                    self.out
                        .extend_from_slice(&rewrite_bind(&msg, &id.server_name()));
                    self.slot(Kind::Server(Expect::Bind), Vec::new());
                }
            }
            Request::Describe {
                kind: b'S',
                name,
                msg,
            } if !name.is_empty() => {
                if let Some(id) = self.statement(&name) {
                    self.out
                        .extend_from_slice(&rewrite_describe(&msg, &id.server_name()));
                    self.slot(Kind::Server(Expect::DescribeStatement), Vec::new());
                }
            }
            Request::Describe {
                kind: b'S', msg, ..
            } => self.raw(&msg, Expect::DescribeStatement),
            Request::Describe { msg, .. } => self.raw(&msg, Expect::DescribePortal),
            Request::Close {
                kind: b'S', name, ..
            } if !name.is_empty() => {
                let generation = self.client.generation();
                let undo = match self.client.take(&name) {
                    Some(entry) => vec![Undo::ClientRemoved {
                        name,
                        entry,
                        generation,
                    }],
                    None => Vec::new(),
                };
                self.slot(Kind::Synth(close_complete()), undo);
            }
            Request::Close { msg, .. } => self.raw(&msg, Expect::Close),
            Request::Execute(msg) => self.raw(&msg, Expect::Execute),
            Request::Sync(msg) => self.raw(&msg, Expect::Sync),
            Request::Query(msg) => self.raw(&msg, Expect::Query),
            Request::Flush(msg) => {
                write_message(&mut self.out, msg.tag, &msg.payload);
                self.slot(Kind::Flush, Vec::new());
            }
            Request::Copy { msg, end } => {
                write_message(&mut self.out, msg.tag, &msg.payload);
                self.slot(Kind::Copy { end }, Vec::new());
            }
        }
    }

    fn slot(&mut self, kind: Kind, undo: Vec<Undo>) {
        self.slots.push(Slot { kind, undo });
    }

    fn raw(&mut self, msg: &Message, expect: Expect) {
        write_message(&mut self.out, msg.tag, &msg.payload);
        self.slot(Kind::Server(expect), Vec::new());
    }

    /// Makes the server fail at this position; the client gets `ERROR sqlstate message` here instead.
    fn fail(&mut self, sqlstate: &str, message: &str) {
        let mut probe = PROBE_PORTAL.as_bytes().to_vec();
        probe.push(0);
        probe.extend_from_slice(&0i32.to_be_bytes());
        write_message(&mut self.out, b'E', &probe);
        self.slot(
            Kind::Replace(error_response("ERROR", sqlstate, message)),
            Vec::new(),
        );
    }

    /// The server-side id of the client's statement `name`, prepared on the server first if the connection lacks
    /// it; `None` (with a failure planned) if the client has no such statement.
    fn statement(&mut self, name: &str) -> Option<StatementId> {
        let Some((id, body)) = self.client.get(name) else {
            self.fail(
                "26000",
                &format!("prepared statement \"{name}\" does not exist"),
            );
            return None;
        };
        if !self.server.contains(id) {
            let parse = body.message(&id.server_name());
            self.prepare(id, &parse, Kind::Swallow(Expect::Parse), Vec::new());
        }
        Some(id)
    }

    /// Sends `parse` for `id`, preceded by a `Close` of the statement the cache evicts for it.
    fn prepare(&mut self, id: StatementId, parse: &[u8], kind: Kind, mut undo: Vec<Undo>) {
        let generation = self.server.generation();
        if let Some(old) = self.server.insert(id) {
            let mut close = vec![b'S'];
            close.extend_from_slice(old.server_name().as_bytes());
            close.push(0);
            write_message(&mut self.out, b'C', &close);
            self.slot(
                Kind::Swallow(Expect::Close),
                vec![Undo::ServerEvicted {
                    id: old,
                    generation,
                }],
            );
        }
        undo.push(Undo::ServerAdded { id, generation });
        self.out.extend_from_slice(parse);
        self.slot(kind, undo);
    }
}

/// What a server message meant for the session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Relayed,
    /// CopyInResponse: the copy data must be relayed (see [`Replies::copy_in_started`]).
    CopyIn,
    /// CopyBothResponse, which cannot be relayed; nothing was written.
    CopyBoth,
    /// ReadyForQuery with this transaction status.
    Ready(u8),
}

/// The server sent something the slots do not allow: the connection is out of step and must be closed.
#[derive(Debug)]
pub(crate) struct Violation;

enum Step {
    Pass,
    End,
    Error,
    CopyIn,
    CopyBoth,
    Bad,
}

fn classify(expect: Expect, tag: u8) -> Step {
    use Expect::*;
    match (expect, tag) {
        (Sync | Query, b'Z') => Step::End,
        // An error at Sync (a failing commit) is followed by ReadyForQuery all the same.
        (Sync, b'E') => Step::Pass,
        (Query | Execute, b'G') => Step::CopyIn,
        (Query | Execute, b'W') => Step::CopyBoth,
        // A simple query's replies, errors included, run up to ReadyForQuery.
        (Query, _) => Step::Pass,
        (_, b'E') => Step::Error,
        (Parse, b'1') | (Bind, b'2') | (Close, b'3') => Step::End,
        (DescribeStatement, b't') => Step::Pass,
        (DescribeStatement | DescribePortal, b'T' | b'n') => Step::End,
        (Execute, b'D' | b'H' | b'd' | b'c') => Step::Pass,
        (Execute, b'C' | b'I' | b's') => Step::End,
        _ => Step::Bad,
    }
}

/// Replies owed to the client, in order, and whether the server is skipping messages until `Sync`. Survives across
/// batches: a batch that ends with `Flush` can leave the server skipping.
#[derive(Default)]
pub(crate) struct Replies {
    slots: VecDeque<Slot>,
    discarding: bool,
}

impl Replies {
    pub(crate) fn push(&mut self, slots: Vec<Slot>) {
        self.slots.extend(slots);
    }

    /// No reply is outstanding.
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Some reply is outstanding that the server will send without hearing from the client again: a `Sync`,
    /// `Flush` or simple `Query` is still ahead of it.
    pub(crate) fn awaiting(&self) -> bool {
        self.slots.iter().any(|s| {
            matches!(
                s.kind,
                Kind::Server(Expect::Sync | Expect::Query) | Kind::Flush
            )
        })
    }

    /// An error was reported and nothing up to the next `Sync` will be answered.
    pub(crate) fn discarding(&self) -> bool {
        self.discarding
    }

    /// The proxy itself reported an error for a batch that never reached a server.
    pub(crate) fn start_discarding(&mut self) {
        self.discarding = true;
    }

    /// The proxy answered a `Sync` itself.
    pub(crate) fn synced(&mut self) {
        self.discarding = false;
    }

    /// Emits the synthesised replies now due and drops what the server will skip. Call after `push`.
    pub(crate) fn advance(
        &mut self,
        out: &mut BytesMut,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) {
        loop {
            if self.discarding {
                self.skip_until_sync(client, server);
            }
            match self.slots.front().map(|s| &s.kind) {
                Some(Kind::Synth(reply)) => {
                    out.extend_from_slice(reply);
                    self.slots.pop_front();
                }
                // Outside COPY the server ignores copy messages; a Flush at the head has done its work.
                Some(Kind::Copy { .. } | Kind::Flush) => {
                    self.slots.pop_front();
                }
                _ => return,
            }
        }
    }

    fn skip_until_sync(&mut self, client: &mut ClientStatements, server: &mut ServerStatements) {
        let end = self
            .slots
            .iter()
            .position(|s| matches!(s.kind, Kind::Server(Expect::Sync)))
            .unwrap_or(self.slots.len());
        let skipped: Vec<Slot> = self.slots.drain(..end).collect();
        for slot in skipped.into_iter().rev() {
            undo(slot.undo, client, server);
        }
    }

    fn fail_head(&mut self, client: &mut ClientStatements, server: &mut ServerStatements) {
        if let Some(slot) = self.slots.pop_front() {
            undo(slot.undo, client, server);
        }
        self.discarding = true;
    }

    /// Takes one server message: writes what the client should see to `out` and moves along the slots.
    pub(crate) fn on_server(
        &mut self,
        msg: &Message,
        out: &mut BytesMut,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) -> Result<Event, Violation> {
        // NoticeResponse, NotificationResponse and ParameterStatus can come at any time.
        if matches!(msg.tag, b'N' | b'A' | b'S') {
            write_message(out, msg.tag, &msg.payload);
            return Ok(Event::Relayed);
        }
        enum Head {
            Server(Expect),
            Swallow(Expect),
            Replace(Bytes),
        }
        let head = match self.slots.front().map(|s| &s.kind) {
            Some(Kind::Server(e)) => Head::Server(*e),
            Some(Kind::Swallow(e)) => Head::Swallow(*e),
            Some(Kind::Replace(err)) => Head::Replace(err.clone()),
            _ => return Err(Violation),
        };
        let event = match head {
            Head::Server(expect) => match classify(expect, msg.tag) {
                Step::Pass => {
                    write_message(out, msg.tag, &msg.payload);
                    Event::Relayed
                }
                Step::CopyIn => {
                    write_message(out, msg.tag, &msg.payload);
                    Event::CopyIn
                }
                Step::CopyBoth => Event::CopyBoth,
                Step::End => {
                    write_message(out, msg.tag, &msg.payload);
                    self.slots.pop_front();
                    if msg.tag == b'Z' {
                        self.discarding = false;
                        Event::Ready(*msg.payload.first().ok_or(Violation)?)
                    } else {
                        Event::Relayed
                    }
                }
                Step::Error => {
                    write_message(out, msg.tag, &msg.payload);
                    self.fail_head(client, server);
                    Event::Relayed
                }
                Step::Bad => return Err(Violation),
            },
            Head::Swallow(expect) => match classify(expect, msg.tag) {
                Step::End => {
                    self.slots.pop_front();
                    Event::Relayed
                }
                Step::Error => {
                    write_message(out, msg.tag, &msg.payload);
                    self.fail_head(client, server);
                    Event::Relayed
                }
                _ => return Err(Violation),
            },
            Head::Replace(err) if msg.tag == b'E' => {
                out.extend_from_slice(&err);
                self.fail_head(client, server);
                Event::Relayed
            }
            Head::Replace(_) => return Err(Violation),
        };
        self.advance(out, client, server);
        Ok(event)
    }

    /// Call on CopyInResponse. The server reads everything sent after the `Execute` as COPY input: it ignores `Sync`
    /// and `Flush`, takes CopyData, and stops at CopyDone or CopyFail. Removes the slots of what it consumed. Returns
    /// whether the copy data must still come from the client; an error if the batch carried other messages there,
    /// which the proxy cannot relay faithfully.
    pub(crate) fn copy_in_started(&mut self) -> Result<bool, Violation> {
        while self.slots.len() > 1 {
            match self.slots[1].kind {
                Kind::Server(Expect::Sync) | Kind::Flush | Kind::Copy { end: false } => {
                    self.slots.remove(1);
                }
                Kind::Copy { end: true } => {
                    self.slots.remove(1);
                    return Ok(false);
                }
                _ => return Err(Violation),
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{error_response, ready_for_query};
    use crate::session::statements::{ClientStatements, ParseBody, ServerStatements};

    fn m(tag: u8, payload: &[u8]) -> Message {
        Message {
            tag,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    fn cstr(p: &mut Vec<u8>, s: &str) {
        p.extend_from_slice(s.as_bytes());
        p.push(0);
    }

    fn parse(name: &str, sql: &str) -> Message {
        let mut p = Vec::new();
        cstr(&mut p, name);
        cstr(&mut p, sql);
        p.extend_from_slice(&0i16.to_be_bytes());
        m(b'P', &p)
    }

    fn bind(stmt: &str) -> Message {
        let mut p = Vec::new();
        cstr(&mut p, "");
        cstr(&mut p, stmt);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        m(b'B', &p)
    }

    fn target(tag: u8, kind: u8, name: &str) -> Message {
        let mut p = vec![kind];
        cstr(&mut p, name);
        m(tag, &p)
    }

    fn execute() -> Message {
        m(b'E', b"\0\0\0\0\0")
    }

    fn body(sql: &str) -> ParseBody {
        ParseBody::decode(&parse("x", sql).payload).unwrap().1
    }

    fn err() -> Message {
        let e = error_response("ERROR", "22012", "boom");
        m(b'E', &e[5..])
    }

    fn rfq() -> Message {
        m(b'Z', &ready_for_query(b'I')[5..])
    }

    fn ok(tag: u8) -> Message {
        m(tag, b"")
    }

    /// Splits framed bytes into (tag, statement or portal name) for messages that carry one, else (tag, "").
    fn sent(bytes: &[u8]) -> Vec<(char, String)> {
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
    fn seen(out: &[u8]) -> Vec<(char, String)> {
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

    fn tags(v: &[(char, String)]) -> String {
        v.iter().map(|(t, _)| *t).collect()
    }

    struct World {
        client: ClientStatements,
        server: ServerStatements,
        replies: Replies,
        out: BytesMut,
    }

    impl World {
        fn new(capacity: usize) -> Self {
            Self {
                client: ClientStatements::new(),
                server: ServerStatements::new(capacity),
                replies: Replies::default(),
                out: BytesMut::new(),
            }
        }

        /// Plans `msgs`, returns what goes to the server.
        fn send(&mut self, msgs: Vec<Message>) -> Vec<(char, String)> {
            let reqs = msgs.into_iter().map(|m| decode(m).unwrap()).collect();
            let plan = plan(reqs, &mut self.client, &mut self.server);
            self.replies.push(plan.slots);
            self.replies
                .advance(&mut self.out, &mut self.client, &mut self.server);
            sent(&plan.out)
        }

        fn reply(&mut self, msgs: Vec<Message>) -> Vec<Event> {
            msgs.iter()
                .map(|r| {
                    self.replies
                        .on_server(r, &mut self.out, &mut self.client, &mut self.server)
                        .expect("expected reply")
                })
                .collect()
        }

        fn seen(&mut self) -> Vec<(char, String)> {
            let v = seen(&self.out);
            self.out.clear();
            v
        }
    }

    #[test]
    fn known_statement_gets_parse_complete_in_place() {
        let mut w = World::new(10);
        w.server.insert(body("select 1").id());
        let name = body("select 1").id().server_name();
        let to_server = w.send(vec![
            parse("s1", "select 1"),
            bind("s1"),
            execute(),
            ok(b'S'),
        ]);
        assert_eq!(
            to_server,
            vec![('B', name), ('E', String::new()), ('S', String::new())]
        );
        // ParseComplete comes first, before the server has answered anything.
        assert_eq!(tags(&w.seen()), "1");
        w.reply(vec![
            ok(b'2'),
            m(b'D', b"\0\0"),
            m(b'C', b"SELECT 1\0"),
            rfq(),
        ]);
        assert_eq!(tags(&w.seen()), "2DCZ");
        assert!(w.replies.is_empty());
        assert!(w.client.get("s1").is_some());
    }

    #[test]
    fn synthesised_replies_wait_for_earlier_server_replies() {
        let mut w = World::new(10);
        w.server.insert(body("select 1").id());
        w.client.insert("old", body("select 9"));
        w.send(vec![
            parse("", "select 2"),
            bind(""),
            parse("s1", "select 1"),
            target(b'C', b'S', "old"),
            ok(b'S'),
        ]);
        assert_eq!(
            tags(&w.seen()),
            "",
            "nothing before the server's ParseComplete"
        );
        w.reply(vec![ok(b'1')]);
        assert_eq!(tags(&w.seen()), "1");
        w.reply(vec![ok(b'2')]);
        assert_eq!(
            tags(&w.seen()),
            "213",
            "BindComplete, then the synthesised replies"
        );
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "Z");
        assert!(w.client.get("old").is_none());
    }

    #[test]
    fn error_before_synthesised_reply_suppresses_it() {
        let mut w = World::new(10);
        w.server.insert(body("select 1").id());
        w.client.insert("old", body("select 9"));
        let to_server = w.send(vec![
            parse("", "select 2"),
            bind(""),
            execute(),
            parse("s1", "select 1"),
            target(b'C', b'S', "old"),
            ok(b'S'),
        ]);
        assert_eq!(tags(&to_server), "PBES");
        w.reply(vec![ok(b'1'), ok(b'2'), err(), rfq()]);
        assert_eq!(tags(&w.seen()), "12EZ");
        // The skipped Parse left no name behind and the skipped Close removed nothing.
        assert!(w.client.get("s1").is_none());
        assert!(w.client.get("old").is_some());
    }

    #[test]
    fn injected_parse_success_is_swallowed() {
        let mut w = World::new(10);
        let id = w.client.insert("s1", body("select 1"));
        let to_server = w.send(vec![bind("s1"), execute(), ok(b'S')]);
        let name = id.server_name();
        assert_eq!(
            to_server,
            vec![
                ('P', name.clone()),
                ('B', name),
                ('E', String::new()),
                ('S', String::new())
            ]
        );
        w.reply(vec![ok(b'1'), ok(b'2'), m(b'C', b"SELECT 0\0"), rfq()]);
        assert_eq!(tags(&w.seen()), "2CZ");
        assert!(w.server.contains(id));
    }

    #[test]
    fn injected_parse_failure_takes_the_bind_position() {
        let mut w = World::new(10);
        let id = w.client.insert("s1", body("select n from dropped"));
        w.send(vec![
            target(b'D', b'S', "s1"),
            bind("s1"),
            execute(),
            ok(b'S'),
        ]);
        w.reply(vec![err(), rfq()]);
        assert_eq!(
            w.seen(),
            vec![('E', "22012".to_string()), ('Z', String::new())]
        );
        assert!(!w.server.contains(id), "not recorded as present");
        assert!(w.client.get("s1").is_some(), "the client's statement stays");
    }

    #[test]
    fn eviction_closes_in_the_same_batch() {
        let mut w = World::new(1);
        let a = w.client.insert("a", body("select 1"));
        let b = w.client.insert("b", body("select 2"));
        w.server.insert(a);
        let to_server = w.send(vec![bind("b"), execute(), ok(b'S')]);
        assert_eq!(
            to_server,
            vec![
                ('C', format!("S{}", a.server_name())),
                ('P', b.server_name()),
                ('B', b.server_name()),
                ('E', String::new()),
                ('S', String::new())
            ]
        );
        w.reply(vec![
            ok(b'3'),
            ok(b'1'),
            ok(b'2'),
            m(b'C', b"SELECT 1\0"),
            rfq(),
        ]);
        assert_eq!(tags(&w.seen()), "2CZ");
        assert!(w.server.contains(b));
        assert!(!w.server.contains(a));
    }

    #[test]
    fn skipped_eviction_is_undone() {
        let mut w = World::new(1);
        let a = w.client.insert("a", body("select 1"));
        let b = w.client.insert("b", body("select 2"));
        w.server.insert(a);
        let to_server = w.send(vec![bind(""), execute(), bind("b"), execute(), ok(b'S')]);
        assert_eq!(tags(&to_server), "BECPBES");
        w.reply(vec![ok(b'2'), err(), rfq()]);
        assert_eq!(tags(&w.seen()), "2EZ");
        assert!(w.server.contains(a), "the Close never ran");
        assert!(!w.server.contains(b), "nor did the Parse");
    }

    #[test]
    fn new_named_parse_failure_forgets_the_name() {
        let mut w = World::new(10);
        let to_server = w.send(vec![parse("s1", "selec 1"), ok(b'S')]);
        assert_eq!(to_server[0], ('P', body("selec 1").id().server_name()));
        w.reply(vec![err(), rfq()]);
        assert_eq!(tags(&w.seen()), "EZ");
        assert!(w.client.get("s1").is_none());
        assert!(!w.server.contains(body("selec 1").id()));
        // The name is free again.
        assert_eq!(tags(&w.send(vec![parse("s1", "select 1"), ok(b'S')])), "PS");
    }

    #[test]
    fn duplicate_and_unknown_statement_errors_are_synthesised_in_place() {
        let mut w = World::new(10);
        w.client.insert("s1", body("select 1"));
        w.server.insert(body("select 1").id());
        // The proxy sends a message that certainly fails, so the server aborts at that position too.
        let to_server = w.send(vec![parse("s1", "select 2"), bind("s1"), ok(b'S')]);
        // The Bind goes along; the server skips it after the probe's error.
        assert_eq!(tags(&to_server), "EBS");
        w.reply(vec![err(), rfq()]);
        let out = std::mem::take(&mut w.out);
        assert_eq!(
            seen(&out),
            vec![('E', "42P05".into()), ('Z', String::new())]
        );
        assert!(contains(&out, b"prepared statement \"s1\" already exists"));

        let to_server = w.send(vec![bind("nope"), execute(), ok(b'S')]);
        assert_eq!(tags(&to_server), "EES");
        w.reply(vec![err(), rfq()]);
        let out = std::mem::take(&mut w.out);
        assert_eq!(
            seen(&out),
            vec![('E', "26000".into()), ('Z', String::new())]
        );
        assert!(contains(
            &out,
            b"prepared statement \"nope\" does not exist"
        ));
        let to_server = w.send(vec![target(b'D', b'S', "nope"), ok(b'S')]);
        assert_eq!(tags(&to_server), "ES");
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn client_statement_cap_is_enforced() {
        let mut w = World::new(10);
        for i in 0..MAX_CLIENT_STATEMENTS {
            w.client.insert(&format!("s{i}"), body("select 1"));
        }
        let to_server = w.send(vec![parse("one_more", "select 1"), ok(b'S')]);
        assert_eq!(tags(&to_server), "ES");
        w.reply(vec![err(), rfq()]);
        assert_eq!(w.seen()[0], ('E', "53400".to_string()));
        assert!(w.client.get("one_more").is_none());
    }

    #[test]
    fn close_of_a_statement_is_answered_by_the_proxy() {
        let mut w = World::new(10);
        w.client.insert("s1", body("select 1"));
        let to_server = w.send(vec![target(b'C', b'S', "s1"), ok(b'S')]);
        assert_eq!(tags(&to_server), "S");
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "3Z");
        assert!(w.client.get("s1").is_none());
        // Portals and the unnamed statement pass through.
        let to_server = w.send(vec![
            target(b'C', b'P', "p"),
            target(b'C', b'S', ""),
            target(b'D', b'P', "p"),
            ok(b'S'),
        ]);
        assert_eq!(
            to_server,
            vec![
                ('C', "Pp".into()),
                ('C', "S".into()),
                ('D', "Pp".into()),
                ('S', String::new())
            ]
        );
        w.reply(vec![ok(b'3'), ok(b'3'), ok(b'n'), rfq()]);
        assert_eq!(tags(&w.seen()), "33nZ");
    }

    #[test]
    fn an_error_after_flush_discards_until_the_next_sync() {
        let mut w = World::new(10);
        w.client.insert("old", body("select 9"));
        let to_server = w.send(vec![bind(""), execute(), ok(b'H')]);
        assert_eq!(tags(&to_server), "BEH");
        assert!(w.replies.awaiting());
        w.reply(vec![err()]);
        assert_eq!(tags(&w.seen()), "E");
        assert!(w.replies.is_empty());
        assert!(w.replies.discarding());
        // The next batch is discarded by the server up to its Sync; the proxy answers nothing before ReadyForQuery.
        let to_server = w.send(vec![
            parse("s1", "select 1"),
            target(b'C', b'S', "old"),
            ok(b'S'),
        ]);
        assert_eq!(tags(&to_server), "PS");
        assert_eq!(tags(&w.seen()), "");
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "Z");
        assert!(!w.replies.discarding());
        assert!(w.client.get("s1").is_none());
        assert!(w.client.get("old").is_some());
        assert!(!w.server.contains(body("select 1").id()));
    }

    #[test]
    fn notices_and_parameter_status_pass_through_anywhere() {
        let mut w = World::new(10);
        w.send(vec![parse("", "select 1"), ok(b'S')]);
        w.reply(vec![m(b'N', b"\0"), ok(b'1'), m(b'S', b"a\0b\0"), rfq()]);
        assert_eq!(tags(&w.seen()), "N1SZ");
    }

    #[test]
    fn commit_error_at_sync_is_relayed() {
        let mut w = World::new(10);
        w.send(vec![execute(), ok(b'S')]);
        w.reply(vec![m(b'C', b"INSERT 0 1\0"), err(), rfq()]);
        assert_eq!(tags(&w.seen()), "CEZ");
    }

    #[test]
    fn copy_in_ignores_the_sync_sent_with_execute() {
        let mut w = World::new(10);
        w.send(vec![
            parse("", "copy t from stdin"),
            bind(""),
            execute(),
            ok(b'S'),
        ]);
        let ev = w.reply(vec![ok(b'1'), ok(b'2'), m(b'G', b"\0\0\0")]);
        assert!(matches!(ev[2], Event::CopyIn));
        assert!(
            w.replies.copy_in_started().unwrap(),
            "the data comes from the client"
        );
        assert!(
            !w.replies.awaiting(),
            "the server holds CommandComplete until the client's next Sync"
        );
        w.send(vec![ok(b'S')]);
        assert!(w.replies.awaiting());
        w.reply(vec![m(b'C', b"COPY 1\0")]);
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "12GCZ");
        assert!(w.replies.is_empty());

        // Pipelined data: the copy ends inside the batch and the Sync after it counts.
        let to_server = w.send(vec![
            bind(""),
            execute(),
            m(b'd', b"x\n"),
            m(b'c', b""),
            ok(b'S'),
        ]);
        assert_eq!(tags(&to_server), "BEdcS");
        w.reply(vec![ok(b'2'), m(b'G', b"\0\0\0")]);
        assert!(!w.replies.copy_in_started().unwrap());
        w.reply(vec![m(b'C', b"COPY 1\0"), rfq()]);
        assert_eq!(tags(&w.seen()), "2GCZ");
    }

    #[test]
    fn unexpected_server_message_is_a_violation() {
        let mut w = World::new(10);
        w.send(vec![parse("", "select 1"), ok(b'S')]);
        assert!(
            w.replies
                .on_server(&rfq(), &mut w.out, &mut w.client, &mut w.server)
                .is_err()
        );
        let mut w = World::new(10);
        assert!(
            w.replies
                .on_server(&ok(b'1'), &mut w.out, &mut w.client, &mut w.server)
                .is_err(),
            "nothing was asked"
        );
    }

    #[test]
    fn malformed_messages_are_rejected_before_planning() {
        assert!(decode(m(b'P', b"s1\0select 1")).is_err());
        assert!(decode(m(b'B', b"portal")).is_err());
        assert!(decode(m(b'D', b"X\0")).is_err());
        assert!(decode(m(b'C', b"S")).is_err());
        assert!(decode(m(b'D', b"Sname\0")).is_ok());
        assert!(decode(m(b'S', b"")).is_ok());
    }
}
