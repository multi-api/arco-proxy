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

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::params::{Effect, SetStmt};
use super::startup::{MAX_SHOWN_NAME, truncate};
use super::statements::{
    ClientStatements, MAX_CLIENT_STATEMENTS, ParseBody, STATEMENT_OVERHEAD, ServerStatements,
    StatementId, StatementKey, Stored, is_transaction_exit, kept_cost, rewrite_bind_parts,
    rewrite_describe, split_cstr, touches_server_names,
};
use crate::memory::Reservation;
use crate::protocol::{
    Message, close_complete, error_response, parse_complete, ready_for_query, write_message,
};
use crate::server::{BY_REFERENCE, Outgoing, SHARED_TEXT};

/// The portal the proxy executes to make the server fail at a given position. Nothing creates it.
const PROBE_PORTAL: &str = "ARCO_PROBE";
const TOO_MANY_STATEMENTS: &str =
    "too many prepared statements for this client session (limit 10000)";
const STATEMENTS_TOO_LARGE: &str = "prepared statements of this client session exceed 64 MiB";
pub(crate) const RESERVED_NAME: &str =
    "statement names of the form ARCO_ followed by 16 hex digits are reserved by the proxy";
pub(crate) const IN_FAILED_TRANSACTION: &str =
    "current transaction is aborted, commands ignored until end of transaction block";

/// A decoded frontend message of a batch.
pub(crate) enum Request {
    Parse {
        name: Bytes,
        body: ParseBody,
        /// The message as sent, for the unnamed statement only: a named one is sent from `body`.
        msg: Option<Message>,
        /// What a named statement takes of the node's budget, shared with the client's entry for it.
        memory: Option<Arc<Reservation>>,
    },
    Bind {
        stmt: Bytes,
        msg: Message,
    },
    Describe {
        kind: u8,
        name: Bytes,
        msg: Message,
    },
    Close {
        kind: u8,
        name: Bytes,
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

    /// What a named `SET` keeps beyond its text, which its [`memory_cost`] does not have: it is known when it is decoded.
    pub(crate) fn effect_cost(&self) -> usize {
        match self {
            Request::Parse { body, .. } => body.effect().map_or(0, Effect::cost),
            _ => 0,
        }
    }

    /// Hands the bytes of a named statement over from `batch`, the reservation of the messages it came with. A `Parse`
    /// costs its batch more than the statement costs the store ([`memory_cost`]), so with [`Self::effect_cost`] this always
    /// suffices.
    pub(crate) fn take_memory(&mut self, batch: &mut Reservation) -> Option<Arc<Reservation>> {
        match self {
            Request::Parse {
                name, body, memory, ..
            } if !name.is_empty() => {
                *memory = Some(Arc::new(batch.split(kept_cost(name, body))));
                memory.clone()
            }
            _ => None,
        }
    }
}

/// `msg` in a buffer of its own. Read with others it shares theirs, and one that came alone would keep a whole read buffer:
/// a batch holds what is counted for it and no more.
pub(crate) fn detached(msg: Message) -> Message {
    Message {
        tag: msg.tag,
        payload: Bytes::copy_from_slice(&msg.payload),
    }
}

/// What a message takes of `memory_limit` from when it is buffered until its batch is written: its bytes, once more if they
/// are copied for the server ([`Outgoing::message`]), and the proxy's records of it, in vectors that may have twice the
/// room they need. For a small message the records are most of it. What a named `Parse` leaves behind comes on top.
pub(crate) fn memory_cost(msg: &Message) -> usize {
    const RECORDS: usize = 2 * (size_of::<Message>() + size_of::<Bytes>())
        + size_of::<Request>()
        + size_of::<Option<Arc<SetStmt>>>()
        + ALLOCATION
        + REPLY_COST;
    let len = msg.payload.len();
    if msg.tag == b'P' && msg.payload.first().is_some_and(|&b| b != 0) {
        // Its text is sent from where it is stored.
        return 5 + len + copied(len.min(SHARED_TEXT)) + RECORDS + STATEMENT_OVERHEAD + UNDO_COST;
    }
    5 + len + copied(len) + RECORDS
}

/// What the server's copy of `len` bytes takes, with what is left empty in its buffer. None is made of long ones.
fn copied(len: usize) -> usize {
    if len < BY_REFERENCE { len + len / 7 } else { 0 }
}

/// What the allocator and `Bytes` add to a small buffer.
const ALLOCATION: usize = 48;
/// A reply slot, which each message has until it is answered.
const REPLY_COST: usize = size_of::<Slot>();
/// How to take back what a `Parse` did: a vector of more than one record.
const UNDO_COST: usize = 4 * size_of::<Undo>();
/// An error of the proxy in a reply slot. The longest name it shows has [`MAX_SHOWN_NAME`] bytes.
const ERROR_COST: usize = 256;

/// Preparing a statement once more, its text being sent by reference: the slots and buffers of a `Close` and a `Parse`, in
/// vectors that double, how to undo them, and what is copied.
const PREPARE_COST: usize = 2 * (3 * (REPLY_COST + size_of::<Bytes>()) + size_of::<Undo>())
    + 3 * ALLOCATION
    + 2 * SHARED_TEXT;
/// The part of it that is held until the messages are answered: the slots, and how to undo them.
const PREPARE_HELD: usize = 2 * (REPLY_COST + ALLOCATION + 2 * size_of::<Undo>());
/// A message answered with an error of the proxy: what makes the server fail there, and the error.
const FAILURE_COST: usize = 256 + ERROR_COST;

/// The part of the [`memory_cost`] of a batch that is held until it is answered, however long that takes. The room for its
/// named statements comes on top.
pub(crate) fn unanswered_cost(reqs: &[Request]) -> usize {
    let of = |r: &Request| match r {
        // Done, there is something to undo; refused, there is an error.
        Request::Parse { .. } => REPLY_COST + UNDO_COST.max(ERROR_COST),
        Request::Close { .. } => REPLY_COST + ALLOCATION + size_of::<Undo>(),
        _ => REPLY_COST,
    };
    reqs.iter().map(of).sum()
}

/// What planning may take beyond the [`memory_cost`] of the messages.
pub(crate) struct PlanCost {
    /// Up to when the batch is written.
    pub(crate) all: usize,
    /// The part of it that is held until the batch is answered.
    pub(crate) unanswered: usize,
}

/// The [`PlanCost`] of the `Parse`s, `Bind`s and `Describe`s of named statements. Those of a name that is in use, or of none,
/// are answered with an error. If the connection lacks the statement, it is prepared first, and another closed for it. A
/// connection keeps the `cache` statements it used last, so one batch prepares each of its statements at most once, unless
/// there are more: then it can happen at every message.
pub(crate) fn repreparing_cost(
    reqs: &[Request],
    client: &ClientStatements,
    cache: usize,
) -> PlanCost {
    // The names this batch changes.
    let mut names: HashMap<&[u8], Option<StatementId>> = HashMap::new();
    let mut used: HashSet<StatementId> = HashSet::new();
    let (mut uses, mut failures) = (0, 0);
    for r in reqs {
        match r {
            Request::Parse { name, body, .. } if !name.is_empty() => {
                let known = names.get(&name[..]).copied();
                if known.unwrap_or_else(|| client.id(name)).is_none() {
                    names.insert(name, Some(body.id()));
                    used.insert(body.id());
                    uses += 1;
                } else {
                    // A name in use keeps its statement: the `Parse` fails.
                    failures += 1;
                }
            }
            Request::Close {
                kind: b'S', name, ..
            } => {
                names.insert(name, None);
            }
            Request::Bind { stmt: name, .. }
            | Request::Describe {
                kind: b'S', name, ..
            } if !name.is_empty() => {
                let known = names.get(&name[..]).copied();
                if let Some(id) = known.unwrap_or_else(|| client.id(name)) {
                    used.insert(id);
                    uses += 1;
                } else {
                    failures += 1;
                }
            }
            _ => {}
        }
    }
    let prepared = if used.len() <= cache {
        used.len()
    } else {
        uses
    };
    PlanCost {
        all: prepared * PREPARE_COST + failures * FAILURE_COST,
        unanswered: prepared * PREPARE_HELD + failures * ERROR_COST,
    }
}

/// Decodes a message of a batch. Messages whose names the proxy reads are checked in full. Names stay bytes, as
/// PostgreSQL compares them, and are slices of the message, which has a buffer of its own ([`detached`]). `search_path`: the client's value in force, part of a statement's identity.
pub(crate) fn decode(
    msg: Message,
    key: &StatementKey,
    search_path: Option<&str>,
) -> Result<Request, &'static str> {
    Ok(match msg.tag {
        b'P' => {
            let (name, body) =
                ParseBody::decode(&msg.payload, key, search_path).ok_or("malformed Parse")?;
            let msg = name.is_empty().then_some(msg);
            Request::Parse {
                name,
                body,
                msg,
                memory: None,
            }
        }
        b'B' => {
            let (_, rest) = split_cstr(&msg.payload).ok_or("malformed Bind")?;
            let (stmt, _) = split_cstr(rest).ok_or("malformed Bind")?;
            Request::Bind {
                stmt: msg.payload.slice_ref(stmt),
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
            let target = msg.payload.slice_ref(target);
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
    /// The message names one of the proxy's shared server-side statements (or, for an `Execute`, a portal bound from
    /// one): an error saying it is missing, already there, or stale (`0A000`, its result type changed under it) means
    /// the connection's copy cannot be trusted.
    shared: bool,
    /// For a `Bind` or `Describe` of a shared statement: which.
    uses: Option<StatementId>,
    /// For an `Execute`: what its statement does to session parameters, set by [`Plan::tag_executes`].
    set: Option<Arc<SetStmt>>,
}

/// How to take back a change to the statement maps made while planning. Records taken before a `clear` (whose
/// generation no longer matches) are ignored.
enum Undo {
    ClientAdded {
        name: Bytes,
        generation: u64,
    },
    ClientRemoved {
        name: Bytes,
        entry: (StatementId, Arc<Stored>),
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
    pub(crate) out: Outgoing,
    pub(crate) slots: Vec<Slot>,
    /// The shared statements a second send may be for: the client asks for their description before its first
    /// `Execute`, directly or through a portal bound from them, under every name by which the batch binds them. None
    /// if some `Bind` of a shared statement has more than one result format.
    pub(crate) described: Vec<StatementId>,
    /// Queries forwarded: `Execute` and simple `Query` messages of the client.
    pub(crate) queries: u64,
}

impl Plan {
    /// Records, for each `Execute` of the batch in order, what its statement does to session parameters. Takes `sets`: a
    /// list of them beside the slots would live as long, and is not counted.
    pub(crate) fn tag_executes(&mut self, sets: impl IntoIterator<Item = Option<Arc<SetStmt>>>) {
        let executes = self
            .slots
            .iter_mut()
            .filter(|s| matches!(s.kind, Kind::Server(Expect::Execute)));
        for (slot, set) in executes.zip(sets) {
            slot.set = set;
        }
    }
}

/// Whether sending `reqs` again after one of its `Bind`s or `Describe`s failed, with no `Execute` run, has the effect
/// of sending it once. The failure rolls back the batch's implicit transaction (the caller makes sure there was no
/// other), so what counts is what outlives it on the connection: the unnamed statement and the portals of held
/// cursors. The batch must end with `Sync`, and before its first `Execute` it may not use an unnamed statement it did
/// not parse itself (a later `Parse` may have replaced it) nor close a portal.
pub(crate) fn repeatable(reqs: &[Request]) -> bool {
    let mut unnamed = false;
    reqs.last().is_some_and(Request::is_sync)
        && reqs
            .iter()
            .take_while(|r| !matches!(r, Request::Execute(_)))
            .all(|r| match r {
                Request::Parse { name, .. } => {
                    unnamed |= name.is_empty();
                    true
                }
                Request::Bind { stmt, .. } => unnamed || !stmt.is_empty(),
                Request::Describe {
                    kind: b'S', name, ..
                } => unnamed || !name.is_empty(),
                Request::Close { kind, .. } => *kind == b'S',
                _ => true,
            })
}

/// Plans `reqs` against the client's statements and those of the server connection that will run them. Changes both
/// maps as if every message succeeds; [`Replies`] undoes what fails or is skipped. `failed_tx`: the connection's
/// transaction is aborted (status `E`), where PostgreSQL refuses every `Parse`. `may_repeat`: the batch can be sent
/// again, so [`Plan::described`] is wanted; it is empty otherwise.
pub(crate) fn plan(
    reqs: &[Request],
    client: &mut ClientStatements,
    server: &mut ServerStatements,
    failed_tx: bool,
    may_repeat: bool,
) -> Plan {
    let mut p = Planner {
        client,
        server,
        failed_tx,
        may_repeat,
        shared_portals: HashMap::new(),
        described: Vec::new(),
        bound: Vec::new(),
        column_formats: false,
        executes: false,
        out: Outgoing::new(),
        slots: Vec::with_capacity(reqs.len()),
        queries: 0,
    };
    for r in reqs {
        p.add(r);
    }
    let described = p.absorbable();
    // They are held until they are answered, and are counted one by one.
    p.slots.shrink_to_fit();
    Plan {
        out: p.out.finish(),
        slots: p.slots,
        described,
        queries: p.queries,
    }
}

/// A plan that makes the server fail in place of a simple Query and reports `ERROR sqlstate message` followed by
/// ReadyForQuery, as for a query that failed: the probe, then `Sync`.
pub(crate) fn refuse_query(sqlstate: &str, message: &str) -> Plan {
    let mut out = Outgoing::new();
    let mut slots = Vec::new();
    refusal(&mut out, &mut slots, sqlstate, message);
    Plan {
        out: out.finish(),
        slots,
        described: Vec::new(),
        queries: 0,
    }
}

/// A plan that makes the server fail here and reports `ERROR sqlstate message` in its place; the server then skips
/// to the client's next `Sync`, which is still to come.
pub(crate) fn refuse_batch(sqlstate: &str, message: &str) -> Plan {
    let mut out = Outgoing::new();
    let mut slots = Vec::new();
    probe(&mut out, &mut slots, sqlstate, message);
    out.message(b'H', &Bytes::new());
    slots.push(Slot {
        kind: Kind::Flush,
        undo: Vec::new(),
        shared: false,
        uses: None,
        set: None,
    });
    Plan {
        out: out.finish(),
        slots,
        described: Vec::new(),
        queries: 0,
    }
}

fn probe(out: &mut Outgoing, slots: &mut Vec<Slot>, sqlstate: &str, message: &str) {
    let mut payload = PROBE_PORTAL.as_bytes().to_vec();
    payload.push(0);
    payload.extend_from_slice(&0i32.to_be_bytes());
    out.message(b'E', &Bytes::from(payload));
    slots.push(Slot {
        kind: Kind::Replace(error_response("ERROR", sqlstate, message)),
        undo: Vec::new(),
        shared: false,
        uses: None,
        set: None,
    });
}

fn refusal(out: &mut Outgoing, slots: &mut Vec<Slot>, sqlstate: &str, message: &str) {
    probe(out, slots, sqlstate, message);
    // A failed simple Query ends with ReadyForQuery and leaves nothing to skip: the Sync does both.
    out.message(b'S', &Bytes::new());
    slots.push(Slot {
        kind: Kind::Server(Expect::Sync),
        undo: Vec::new(),
        shared: false,
        uses: None,
        set: None,
    });
}

/// A shared statement and the client's name for it.
type Named<'a> = (StatementId, &'a [u8]);

struct Planner<'a> {
    client: &'a mut ClientStatements,
    server: &'a mut ServerStatements,
    failed_tx: bool,
    may_repeat: bool,
    /// Portals this batch bound from a shared statement, and which: their `Execute` runs the proxy's statement.
    shared_portals: HashMap<&'a [u8], Named<'a>>,
    /// If `may_repeat`: what the client asks the description of before its first `Execute`, and what it binds.
    described: Vec<Named<'a>>,
    bound: Vec<Named<'a>>,
    /// A `Bind` of a shared statement has more than one result format.
    column_formats: bool,
    /// An `Execute` was planned.
    executes: bool,
    out: Outgoing,
    slots: Vec<Slot>,
    queries: u64,
}

impl<'a> Planner<'a> {
    fn add(&mut self, r: &'a Request) {
        self.executes |= matches!(r, Request::Execute(_));
        match r {
            Request::Parse { body, .. } if touches_server_names(body.query()) => {
                self.fail("42939", RESERVED_NAME);
            }
            Request::Parse { msg: Some(msg), .. } => self.raw(msg, Expect::Parse),
            Request::Parse {
                name, body, memory, ..
            } => self.parse(name, body, memory.as_ref()),
            Request::Bind { stmt, msg } if stmt.is_empty() => {
                self.shared_portals.remove(portal_name(msg));
                self.raw(msg, Expect::Bind);
            }
            Request::Bind { stmt, msg } => {
                self.shared_portals.remove(portal_name(msg));
                if let Some(id) = self.statement(stmt) {
                    self.shared_portals.insert(portal_name(msg), (id, stmt));
                    if self.may_repeat {
                        self.bound.push((id, stmt));
                        self.column_formats |= result_formats(msg).is_none_or(|n| n > 1);
                    }
                    for part in rewrite_bind_parts(msg, &id.server_name()) {
                        self.out.bytes(part);
                    }
                    self.shared_slot(Kind::Server(Expect::Bind), Vec::new(), Some(id));
                }
            }
            Request::Describe {
                kind: b'S',
                name,
                msg,
            } if !name.is_empty() => {
                if let Some(id) = self.statement(name) {
                    self.describes((id, name));
                    self.out.bytes(rewrite_describe(msg, &id.server_name()));
                    self.shared_slot(
                        Kind::Server(Expect::DescribeStatement),
                        Vec::new(),
                        Some(id),
                    );
                }
            }
            Request::Describe {
                kind: b'S', msg, ..
            } => self.raw(msg, Expect::DescribeStatement),
            Request::Describe { name, msg, .. } => {
                if let Some(&named) = self.shared_portals.get(&name[..]) {
                    self.describes(named);
                }
                self.raw(msg, Expect::DescribePortal);
            }
            Request::Close {
                kind: b'S', name, ..
            } if !name.is_empty() => {
                let generation = self.client.generation();
                let undo = match self.client.take(name) {
                    Some((name, entry)) => vec![Undo::ClientRemoved {
                        name,
                        entry,
                        generation,
                    }],
                    None => Vec::new(),
                };
                self.slot(Kind::Synth(close_complete()), undo);
            }
            Request::Close { msg, .. } => self.raw(msg, Expect::Close),
            Request::Execute(msg) if self.shared_portals.contains_key(portal_name(msg)) => {
                self.queries += 1;
                self.out.message(msg.tag, &msg.payload);
                self.shared_slot(Kind::Server(Expect::Execute), Vec::new(), None);
            }
            Request::Execute(msg) => self.raw(msg, Expect::Execute),
            Request::Sync(msg) => self.raw(msg, Expect::Sync),
            Request::Query(msg) if touches_server_names(query_text(msg)) => {
                refusal(&mut self.out, &mut self.slots, "42939", RESERVED_NAME);
            }
            Request::Query(msg) => self.raw(msg, Expect::Query),
            Request::Flush(msg) => {
                self.out.message(msg.tag, &msg.payload);
                self.slot(Kind::Flush, Vec::new());
            }
            Request::Copy { msg, end } => {
                self.out.message(msg.tag, &msg.payload);
                self.slot(Kind::Copy { end: *end }, Vec::new());
            }
        }
    }

    /// The client asks for the description of a statement.
    fn describes(&mut self, named: Named<'a>) {
        if self.may_repeat && !self.executes {
            self.described.push(named);
        }
    }

    /// [`Plan::described`]. The client keeps a description for each of its names, even if they are one statement on
    /// the server: rows it reads under a name it did not ask about would not match.
    fn absorbable(&mut self) -> Vec<StatementId> {
        if self.column_formats || self.described.is_empty() {
            return Vec::new();
        }
        self.described.sort_unstable();
        self.described.dedup();
        let mut unasked: Vec<StatementId> = self
            .bound
            .iter()
            .filter(|named| self.described.binary_search(named).is_err())
            .map(|(id, _)| *id)
            .collect();
        unasked.sort_unstable();
        let mut ids: Vec<StatementId> = self.described.iter().map(|(id, _)| *id).collect();
        ids.dedup();
        ids.retain(|id| unasked.binary_search(id).is_err());
        ids
    }

    /// A named `Parse`: recorded for the client, and prepared on the server unless the connection has it.
    fn parse(&mut self, name: &Bytes, body: &ParseBody, memory: Option<&Arc<Reservation>>) {
        let id = body.id();
        let duplicate = self.client.contains(name);
        // In a failed transaction PostgreSQL refuses a Parse before looking at the name, unless the statement ends
        // the transaction. A statement the server lacks is sent and the server decides; one it has is classified
        // here, and anything that cannot be classified is refused.
        let refused = self.failed_tx
            && (duplicate || self.server.contains(id))
            && is_transaction_exit(body.query()) != Some(true);
        if refused {
            self.fail("25P02", IN_FAILED_TRANSACTION);
        } else if duplicate {
            self.fail(
                "42P05",
                &format!("prepared statement \"{}\" already exists", shown(name)),
            );
        } else if self.client.len() >= MAX_CLIENT_STATEMENTS {
            self.fail("53400", TOO_MANY_STATEMENTS);
        } else if !self.client.fits(name, body) {
            self.fail("53400", STATEMENTS_TOO_LARGE);
        } else {
            let generation = self.client.generation();
            self.client
                .insert_reserved(name.clone(), body.clone(), memory.cloned());
            let undo = vec![Undo::ClientAdded {
                name: name.clone(),
                generation,
            }];
            if self.server.contains(id) {
                self.slot(Kind::Synth(parse_complete()), undo);
            } else {
                let parse = body.message_parts(&id.server_name());
                self.prepare(id, parse, Kind::Server(Expect::Parse), undo);
            }
        }
    }

    fn slot(&mut self, kind: Kind, undo: Vec<Undo>) {
        self.slots.push(Slot {
            kind,
            undo,
            shared: false,
            uses: None,
            set: None,
        });
    }

    fn shared_slot(&mut self, kind: Kind, undo: Vec<Undo>, uses: Option<StatementId>) {
        self.slots.push(Slot {
            kind,
            undo,
            shared: true,
            uses,
            set: None,
        });
    }

    fn raw(&mut self, msg: &Message, expect: Expect) {
        self.queries += u64::from(matches!(expect, Expect::Execute | Expect::Query));
        self.out.message(msg.tag, &msg.payload);
        self.slot(Kind::Server(expect), Vec::new());
    }

    /// Makes the server fail at this position; the client gets `ERROR sqlstate message` here instead.
    fn fail(&mut self, sqlstate: &str, message: &str) {
        probe(&mut self.out, &mut self.slots, sqlstate, message);
    }

    /// The server-side id of the client's statement `name`, prepared on the server first if the connection lacks
    /// it; `None` (with a failure planned) if the client has no such statement.
    fn statement(&mut self, name: &[u8]) -> Option<StatementId> {
        let Some((id, body)) = self.client.get(name) else {
            self.fail(
                "26000",
                &format!("prepared statement \"{}\" does not exist", shown(name)),
            );
            return None;
        };
        if !self.server.contains(id) {
            let parse = body.message_parts(&id.server_name());
            self.prepare(id, parse, Kind::Swallow(Expect::Parse), Vec::new());
        }
        Some(id)
    }

    /// Sends `parse` for `id`, preceded by a `Close` of the statement the cache evicts for it.
    fn prepare(&mut self, id: StatementId, parse: [Bytes; 2], kind: Kind, mut undo: Vec<Undo>) {
        let generation = self.server.generation();
        if let Some(old) = self.server.insert(id) {
            let mut close = vec![b'S'];
            close.extend_from_slice(old.server_name().as_bytes());
            close.push(0);
            self.out.message(b'C', &Bytes::from(close));
            self.slot(
                Kind::Swallow(Expect::Close),
                vec![Undo::ServerEvicted {
                    id: old,
                    generation,
                }],
            );
        }
        undo.reserve_exact(1);
        undo.push(Undo::ServerAdded { id, generation });
        let [head, text] = parse;
        self.out.bytes(head);
        self.out.text(text);
        self.shared_slot(kind, undo, None);
    }
}

/// A client's name for a statement, for an error message: its first [`MAX_SHOWN_NAME`] bytes up to a character boundary, with
/// a `?` for each sequence that is not UTF-8. Never longer than the bytes it stands for.
pub(crate) fn shown(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_SHOWN_NAME));
    let mut rest = MAX_SHOWN_NAME;
    for chunk in name[..name.len().min(MAX_SHOWN_NAME + 3)].utf8_chunks() {
        let valid = truncate(chunk.valid(), rest);
        out.push_str(valid);
        rest -= valid.len();
        if valid.len() < chunk.valid().len() || rest == 0 {
            break;
        }
        if !chunk.invalid().is_empty() {
            out.push('?');
            rest -= 1;
        }
    }
    out
}

/// The portal a `Bind` or `Execute` names (empty if malformed).
fn portal_name(msg: &Message) -> &[u8] {
    split_cstr(&msg.payload).map_or(&[][..], |(portal, _)| portal)
}

/// How many result formats a `Bind` carries; `None` if it is malformed.
fn result_formats(msg: &Message) -> Option<u16> {
    fn number(rest: &mut &[u8]) -> Option<u16> {
        let (n, after) = rest.split_first_chunk::<2>()?;
        *rest = after;
        Some(u16::from_be_bytes(*n))
    }
    let (_, rest) = split_cstr(&msg.payload)?;
    let (_, mut rest) = split_cstr(rest)?;
    let formats = number(&mut rest)?;
    rest = rest.get(2 * usize::from(formats)..)?;
    for _ in 0..number(&mut rest)? {
        let (len, after) = rest.split_first_chunk::<4>()?;
        // A null has length -1 and no bytes.
        let len = usize::try_from(i32::from_be_bytes(*len)).unwrap_or(0);
        rest = after.get(len..)?;
    }
    number(&mut rest)
}

/// For [`crate::fuzzing`]: what is read of a message beyond [`decode`].
pub(crate) fn parse_any(msg: &Message) {
    portal_name(msg);
    result_formats(msg);
    sqlstate(&msg.payload);
}

/// The SQL text of a simple Query message (without its terminating NUL).
pub(crate) fn query_text(msg: &Message) -> &[u8] {
    msg.payload.strip_suffix(&[0]).unwrap_or(&msg.payload)
}

/// The SQLSTATE of an ErrorResponse payload.
fn sqlstate(payload: &[u8]) -> Option<&[u8]> {
    payload
        .split(|b| *b == 0)
        .find_map(|f| f.strip_prefix(b"C"))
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
    poisoned: bool,
    /// The server refused a shared statement as stale and the client was told.
    stale_reported: bool,
    /// The batch may be sent again.
    armed: Option<Armed>,
}

struct Armed {
    /// [`Plan::described`]: a second send is only for one of these.
    described: Vec<StatementId>,
    /// The changes to the client's statements made by the slots already passed.
    passed: Vec<Undo>,
}

impl Replies {
    pub(crate) fn push(&mut self, slots: Vec<Slot>) {
        if self.slots.is_empty() {
            self.slots = slots.into();
        } else {
            self.slots.extend(slots);
        }
    }

    /// Gives back the room of the slots, all answered.
    pub(crate) fn free(&mut self) {
        debug_assert!(self.slots.is_empty());
        self.slots = VecDeque::new();
    }

    /// Watches the batch about to be pushed, which may be sent again as long as this stays armed. `described`: from its
    /// [`Plan`].
    pub(crate) fn arm(&mut self, described: Vec<StatementId>) {
        self.armed = Some(Armed {
            described,
            passed: Vec::new(),
        });
    }

    /// From here on the batch must not be sent again.
    pub(crate) fn disarm(&mut self) {
        self.armed = None;
    }

    pub(crate) fn armed(&self) -> bool {
        self.armed.is_some()
    }

    /// Takes `msg` if it says that the shared statement of the `Bind` or `Describe` it answers is stale and the batch
    /// may be sent again; returns the statement. The server now skips to the batch's `Sync`.
    pub(crate) fn stale(
        &mut self,
        msg: &Message,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) -> Option<StatementId> {
        if msg.tag != b'E' || sqlstate(&msg.payload) != Some(b"0A000") {
            return None;
        }
        let id = self.slots.front()?.uses?;
        if !self.armed.as_ref()?.described.contains(&id) {
            return None;
        }
        self.fail_head(client, server);
        Some(id)
    }

    /// After [`Replies::stale`] and the ReadyForQuery that followed: takes back what the batch changed in the
    /// client's statements, so that it can be planned again. What it prepared or closed on the server stays so.
    pub(crate) fn rewind(
        &mut self,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) -> Result<(), Violation> {
        let records = self.armed.take().ok_or(Violation)?.passed;
        let sync = self.slots.pop_front().ok_or(Violation)?;
        if !matches!(sync.kind, Kind::Server(Expect::Sync)) || !self.slots.is_empty() {
            return Err(Violation);
        }
        undo(records, client, server);
        self.discarding = false;
        Ok(())
    }

    /// The head slot was answered.
    fn pass_head(&mut self) {
        let Some(slot) = self.slots.pop_front() else {
            return;
        };
        if let Some(armed) = &mut self.armed {
            armed.passed.extend(
                slot.undo
                    .into_iter()
                    .filter(|u| matches!(u, Undo::ClientAdded { .. } | Undo::ClientRemoved { .. })),
            );
        }
    }

    /// No reply is outstanding.
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Some reply is outstanding that the server will send without hearing from the client again: a `Sync`,
    /// `Flush` or simple `Query` is still ahead of it.
    pub(crate) fn awaiting(&self) -> bool {
        // It ends the batch, so the last one tells, however many come before it.
        self.slots.iter().rev().any(|s| {
            matches!(
                s.kind,
                Kind::Server(Expect::Sync | Expect::Query) | Kind::Flush
            )
        })
    }

    /// What the statement of the `Execute` whose replies come next does to session parameters.
    pub(crate) fn head_set(&self) -> Option<&Arc<SetStmt>> {
        self.slots.front().and_then(|s| s.set.as_ref())
    }

    /// An error was reported and nothing up to the next `Sync` will be answered.
    pub(crate) fn discarding(&self) -> bool {
        self.discarding
    }

    /// The proxy itself reported an error for a batch that never reached a server.
    pub(crate) fn start_discarding(&mut self) {
        self.discarding = true;
    }

    /// The server reported a shared statement missing that the proxy believed prepared, or present that it believed
    /// absent: something outside the proxy (SQL it cannot see, such as dynamic SQL in a function) changed the
    /// connection's statements. The connection must not be reused once its transaction ends. Reading clears it.
    pub(crate) fn take_poisoned(&mut self) -> bool {
        std::mem::take(&mut self.poisoned)
    }

    /// The server refused a shared statement with `0A000` and the client got the error. Reading clears it.
    pub(crate) fn take_stale_reported(&mut self) -> bool {
        std::mem::take(&mut self.stale_reported)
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
                    self.pass_head();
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

    /// The head slot failed: the server skips everything up to `Sync`. The changes made while planning are undone in
    /// the reverse of the order they were made: first the skipped slots (latest first), then the failed one.
    fn fail_head(&mut self, client: &mut ClientStatements, server: &mut ServerStatements) {
        let head = self.slots.pop_front();
        self.skip_until_sync(client, server);
        if let Some(slot) = head {
            undo(slot.undo, client, server);
        }
        self.discarding = true;
    }

    /// Notes an error from the server that shows the proxy's record of the connection's statements is wrong, or that
    /// a shared statement went stale: after a schema change (or with tables of another shape on the search path)
    /// PostgreSQL answers `0A000 cached plan must not change result type` for as long as the connection keeps it.
    fn check_error(&mut self, expect: Expect, shared: bool, payload: &[u8]) {
        let code = sqlstate(payload);
        let out_of_step = match expect {
            Expect::Parse => code == Some(b"42P05"),
            Expect::Bind | Expect::DescribeStatement => {
                code == Some(b"26000") || code == Some(b"0A000")
            }
            Expect::Execute => code == Some(b"0A000"),
            _ => false,
        };
        if shared && out_of_step {
            self.poisoned = true;
            self.stale_reported |= code == Some(b"0A000");
        }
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
        let (head, shared) = match self.slots.front() {
            Some(s) => (
                match &s.kind {
                    Kind::Server(e) => Head::Server(*e),
                    Kind::Swallow(e) => Head::Swallow(*e),
                    Kind::Replace(err) => Head::Replace(err.clone()),
                    _ => return Err(Violation),
                },
                s.shared,
            ),
            None => return Err(Violation),
        };
        // Only these replies leave a batch that has had no effect. Everything else ends the watch.
        let harmless = matches!(
            head,
            Head::Server(
                Expect::Parse
                    | Expect::Bind
                    | Expect::Close
                    | Expect::DescribeStatement
                    | Expect::DescribePortal
            ) | Head::Swallow(_)
        ) && msg.tag != b'E';
        if !harmless {
            self.disarm();
        }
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
                    self.pass_head();
                    if msg.tag == b'Z' {
                        self.discarding = false;
                        Event::Ready(*msg.payload.first().ok_or(Violation)?)
                    } else {
                        Event::Relayed
                    }
                }
                Step::Error => {
                    write_message(out, msg.tag, &msg.payload);
                    self.check_error(expect, shared, &msg.payload);
                    self.fail_head(client, server);
                    Event::Relayed
                }
                Step::Bad => return Err(Violation),
            },
            Head::Swallow(expect) => match classify(expect, msg.tag) {
                Step::End => {
                    self.pass_head();
                    Event::Relayed
                }
                Step::Error => {
                    write_message(out, msg.tag, &msg.payload);
                    self.check_error(expect, shared, &msg.payload);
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
    use crate::session::statements::{ClientStatements, ParseBody, ServerStatements, StatementKey};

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
        ParseBody::decode(&parse("x", sql).payload, &key(), None)
            .unwrap()
            .1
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

    fn key() -> StatementKey {
        StatementKey::from_bytes([3; 32])
    }

    fn decode_test(msg: Message) -> Result<Request, &'static str> {
        decode(msg, &key(), None)
    }

    struct World {
        failed_tx: bool,
        client: ClientStatements,
        server: ServerStatements,
        replies: Replies,
        out: BytesMut,
        /// Watch the batches sent.
        arm: bool,
    }

    impl World {
        fn new(capacity: usize) -> Self {
            Self {
                failed_tx: false,
                client: ClientStatements::new(),
                server: ServerStatements::new(capacity),
                replies: Replies::default(),
                out: BytesMut::new(),
                arm: false,
            }
        }

        /// Plans `msgs`, returns what goes to the server.
        fn send(&mut self, msgs: Vec<Message>) -> Vec<(char, String)> {
            let reqs: Vec<Request> = msgs.into_iter().map(|m| decode_test(m).unwrap()).collect();
            let plan = plan(
                &reqs,
                &mut self.client,
                &mut self.server,
                self.failed_tx,
                self.arm,
            );
            if self.arm {
                self.replies.arm(plan.described);
            }
            self.replies.push(plan.slots);
            self.replies
                .advance(&mut self.out, &mut self.client, &mut self.server);
            sent(&plan.out.parts().concat())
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

    /// It is asked at each reply, so it must not take longer the more replies are still to come.
    #[test]
    fn awaiting_is_known_at_once() {
        const MANY: usize = 20_000;
        let mut w = World::new(10);
        let mut msgs: Vec<Message> = (0..MANY).map(|_| execute()).collect();
        msgs.push(ok(b'S'));
        w.send(msgs);
        let start = std::time::Instant::now();
        assert!((0..MANY).all(|_| w.replies.awaiting()));
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_millis(500), "{took:?}");
    }

    /// A shown name is no longer than 63 bytes and than the name, whatever its bytes, and ends with a whole character.
    #[test]
    fn a_shown_name_is_short() {
        let of = |name: &[u8]| shown(name);
        assert_eq!(of(b""), "");
        assert_eq!(of("s\u{e9}1".as_bytes()), "s\u{e9}1");
        assert_eq!(of(&[0xFF; 1024]), "?".repeat(63));
        assert_eq!(of(b"a\xE9b\xFF"), "a?b?");
        assert_eq!(of(&[b'x'; 64]), "x".repeat(63));
        let long = |n: usize, c: &str| ["x".repeat(n).as_str(), c, "yyyyyyyy"].concat();
        assert_eq!(of(long(61, "\u{e9}").as_bytes()), long(61, "\u{e9}")[..63]);
        for c in ["\u{e9}", "\u{20ac}", "\u{1F600}"] {
            assert_eq!(of(long(62, c).as_bytes()), "x".repeat(62));
        }
        for len in 0..80 {
            for byte in [0xE2, 0x80, 0xF0, b'x'] {
                let name = [&vec![b'x'; len][..], &[byte; 9]].concat();
                assert!(of(&name).len() <= name.len().min(63));
            }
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
        assert!(w.client.get(b"s1").is_some());
    }

    #[test]
    fn synthesised_replies_wait_for_earlier_server_replies() {
        let mut w = World::new(10);
        w.server.insert(body("select 1").id());
        w.client.insert(b"old", body("select 9"));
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
        assert!(w.client.get(b"old").is_none());
    }

    #[test]
    fn error_before_synthesised_reply_suppresses_it() {
        let mut w = World::new(10);
        w.server.insert(body("select 1").id());
        w.client.insert(b"old", body("select 9"));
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
        assert!(w.client.get(b"s1").is_none());
        assert!(w.client.get(b"old").is_some());
    }

    #[test]
    fn injected_parse_success_is_swallowed() {
        let mut w = World::new(10);
        let id = w.client.insert(b"s1", body("select 1"));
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
        let id = w.client.insert(b"s1", body("select n from dropped"));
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
        assert!(
            w.client.get(b"s1").is_some(),
            "the client's statement stays"
        );
    }

    #[test]
    fn eviction_closes_in_the_same_batch() {
        let mut w = World::new(1);
        let a = w.client.insert(b"a", body("select 1"));
        let b = w.client.insert(b"b", body("select 2"));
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
        let a = w.client.insert(b"a", body("select 1"));
        let b = w.client.insert(b"b", body("select 2"));
        w.server.insert(a);
        let to_server = w.send(vec![bind(""), execute(), bind("b"), execute(), ok(b'S')]);
        assert_eq!(tags(&to_server), "BECPBES");
        w.reply(vec![ok(b'2'), err(), rfq()]);
        assert_eq!(tags(&w.seen()), "2EZ");
        assert!(w.server.contains(a), "the Close never ran");
        assert!(!w.server.contains(b), "nor did the Parse");
    }

    /// Batch `Parse(s1, bad)`, `Close(S, s1)`, `Parse(s1, good)`, `Sync`: the first Parse fails, the rest is
    /// skipped, so PostgreSQL holds no `s1`.
    #[test]
    fn failed_head_is_undone_after_the_skipped_slots_client_map() {
        let mut w = World::new(10);
        w.send(vec![
            parse("s1", "selec 1"),
            target(b'C', b'S', "s1"),
            parse("s1", "select 2"),
            ok(b'S'),
        ]);
        w.reply(vec![err(), rfq()]);
        assert_eq!(tags(&w.seen()), "EZ");
        assert!(w.client.get(b"s1").is_none(), "PostgreSQL has no s1");
        assert!(w.client.is_empty());
    }

    /// Cache of one holding `x`; `Parse(a)` evicts `x`, `Parse(b)` evicts `a`. The Close of `x` succeeds, `Parse(a)`
    /// fails, the rest is skipped: the server holds none of them.
    #[test]
    fn failed_head_is_undone_after_the_skipped_slots_server_cache() {
        let mut w = World::new(1);
        let x = body("select 0").id();
        w.server.insert(x);
        let to_server = w.send(vec![
            parse("a", "selec 1"),
            parse("b", "select 2"),
            ok(b'S'),
        ]);
        assert_eq!(tags(&to_server), "CPCPS");
        w.reply(vec![ok(b'3'), err(), rfq()]);
        assert_eq!(tags(&w.seen()), "EZ");
        for q in ["select 0", "selec 1", "select 2"] {
            assert!(!w.server.contains(body(q).id()), "{q} is not on the server");
        }
        assert!(w.client.is_empty());
    }

    #[test]
    fn new_named_parse_failure_forgets_the_name() {
        let mut w = World::new(10);
        let to_server = w.send(vec![parse("s1", "selec 1"), ok(b'S')]);
        assert_eq!(to_server[0], ('P', body("selec 1").id().server_name()));
        w.reply(vec![err(), rfq()]);
        assert_eq!(tags(&w.seen()), "EZ");
        assert!(w.client.get(b"s1").is_none());
        assert!(!w.server.contains(body("selec 1").id()));
        // The name is free again.
        assert_eq!(tags(&w.send(vec![parse("s1", "select 1"), ok(b'S')])), "PS");
    }

    #[test]
    fn duplicate_and_unknown_statement_errors_are_synthesised_in_place() {
        let mut w = World::new(10);
        w.client.insert(b"s1", body("select 1"));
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
            w.client
                .insert(format!("s{i}").as_bytes(), body("select 1"));
        }
        let to_server = w.send(vec![parse("one_more", "select 1"), ok(b'S')]);
        assert_eq!(tags(&to_server), "ES");
        w.reply(vec![err(), rfq()]);
        assert_eq!(w.seen()[0], ('E', "53400".to_string()));
        assert!(w.client.get(b"one_more").is_none());
    }

    fn error_with(code: &str) -> Message {
        let e = error_response("ERROR", code, "boom");
        m(b'E', &e[5..])
    }

    fn rfq_with(status: u8) -> Message {
        m(b'Z', &ready_for_query(status)[5..])
    }

    #[test]
    fn parse_of_a_known_statement_in_a_failed_transaction_is_refused() {
        let mut w = World::new(10);
        w.failed_tx = true;
        w.server.insert(body("select 1").id());
        let to_server = w.send(vec![parse("s1", "select 1"), ok(b'S')]);
        assert_eq!(
            tags(&to_server),
            "ES",
            "probe instead of a synthesised ParseComplete"
        );
        assert_eq!(tags(&w.seen()), "");
        w.reply(vec![err(), rfq_with(b'E')]);
        assert_eq!(w.seen(), vec![('E', "25P02".into()), ('Z', String::new())]);
        assert!(w.client.get(b"s1").is_none(), "the name is not recorded");
        // A duplicate name gets the same error PostgreSQL gives first.
        w.client.insert(b"dup", body("select 2"));
        w.send(vec![parse("dup", "select 3"), ok(b'S')]);
        w.reply(vec![err(), rfq_with(b'E')]);
        assert_eq!(w.seen()[0], ('E', "25P02".into()));
        // A statement the server lacks goes to the server, which refuses it.
        let to_server = w.send(vec![parse("s2", "select 4"), ok(b'S')]);
        assert_eq!(tags(&to_server), "PS");
        w.reply(vec![error_with("25P02"), rfq_with(b'E')]);
        assert!(w.client.get(b"s2").is_none());
        assert!(!w.server.contains(body("select 4").id()));
        assert_eq!(tags(&w.seen()), "EZ");
        // A transaction-exit statement the server has is accepted, as PostgreSQL accepts it.
        w.server.insert(body("ROLLBACK").id());
        let to_server = w.send(vec![parse("rb", "ROLLBACK"), ok(b'S')]);
        assert_eq!(tags(&to_server), "S");
        assert_eq!(tags(&w.seen()), "1");
        w.reply(vec![rfq_with(b'E')]);
        assert!(w.client.get(b"rb").is_some());
        // One it lacks is forwarded, and recorded only on the server's ParseComplete.
        let to_server = w.send(vec![parse("c", "COMMIT"), ok(b'S')]);
        assert_eq!(tags(&to_server), "PS");
        w.reply(vec![ok(b'1'), rfq_with(b'E')]);
        assert!(w.client.get(b"c").is_some());
        assert!(w.server.contains(body("COMMIT").id()));
    }

    #[test]
    fn missing_shared_statement_poisons_the_connection() {
        // Bind of a statement the proxy believes prepared, which the server no longer has.
        let mut w = World::new(10);
        w.client.insert(b"s1", body("select 1"));
        w.server.insert(body("select 1").id());
        w.send(vec![bind("s1"), execute(), ok(b'S')]);
        w.reply(vec![error_with("26000"), rfq()]);
        assert_eq!(
            w.seen()[0],
            ('E', "26000".into()),
            "the client gets the error in place"
        );
        assert!(w.replies.take_poisoned());
        assert!(!w.replies.take_poisoned(), "reading clears it");

        // Describe as well.
        w.send(vec![target(b'D', b'S', "s1"), ok(b'S')]);
        w.reply(vec![error_with("26000"), rfq()]);
        assert!(w.replies.take_poisoned());

        // An injected Parse of a statement the server already has.
        let mut w = World::new(10);
        w.client.insert(b"s1", body("select 1"));
        w.send(vec![bind("s1"), execute(), ok(b'S')]);
        w.reply(vec![error_with("42P05"), rfq()]);
        assert_eq!(w.seen()[0], ('E', "42P05".into()));
        assert!(w.replies.take_poisoned());

        // The client's own errors do not: the unnamed statement, an ordinary failure.
        let mut w = World::new(10);
        w.send(vec![bind(""), ok(b'S')]);
        w.reply(vec![error_with("26000"), rfq()]);
        w.client.insert(b"s1", body("select 1"));
        w.server.insert(body("select 1").id());
        w.send(vec![bind("s1"), execute(), ok(b'S')]);
        w.reply(vec![ok(b'2'), error_with("22012"), rfq()]);
        assert!(!w.replies.take_poisoned());
    }

    /// `0A000 cached plan must not change result type`: a schema change made the connection's copy of a shared
    /// statement stale. The client gets the error; the connection is not reused.
    #[test]
    fn stale_shared_statement_poisons_the_connection() {
        let mut w = World::new(10);
        w.client.insert(b"s1", body("select * from t"));
        w.server.insert(body("select * from t").id());
        w.send(vec![bind("s1"), execute(), ok(b'S')]);
        w.reply(vec![error_with("0A000"), rfq()]);
        assert_eq!(w.seen()[0], ('E', "0A000".into()), "relayed in place");
        assert!(w.replies.take_poisoned(), "Bind");

        w.send(vec![target(b'D', b'S', "s1"), ok(b'S')]);
        w.reply(vec![error_with("0A000"), rfq()]);
        assert_eq!(w.seen()[0], ('E', "0A000".into()));
        assert!(w.replies.take_poisoned(), "Describe of the statement");

        w.send(vec![bind("s1"), execute(), ok(b'S')]);
        w.reply(vec![ok(b'2'), error_with("0A000"), rfq()]);
        assert_eq!(
            w.seen(),
            vec![
                ('2', String::new()),
                ('E', "0A000".into()),
                ('Z', String::new())
            ]
        );
        assert!(
            w.replies.take_poisoned(),
            "Execute of a portal bound from it"
        );

        // The client's own unnamed statement is not the proxy's to vouch for.
        w.send(vec![parse("", "select 1"), bind(""), execute(), ok(b'S')]);
        w.reply(vec![ok(b'1'), ok(b'2'), error_with("0A000"), rfq()]);
        assert!(
            !w.replies.take_poisoned(),
            "Execute of the unnamed statement"
        );
        w.send(vec![bind(""), ok(b'S')]);
        w.reply(vec![error_with("0A000"), rfq()]);
        assert!(!w.replies.take_poisoned(), "Bind of the unnamed statement");
    }

    #[test]
    fn sql_touching_shared_names_is_refused_in_place() {
        let mut w = World::new(10);
        let q = |sql: &str| {
            let mut p = sql.as_bytes().to_vec();
            p.push(0);
            m(b'Q', &p)
        };
        let to_server = w.send(vec![
            parse("", "select 1"),
            q("DEALLOCATE \"ARCO_0123456789abcdef\""),
        ]);
        assert_eq!(
            tags(&to_server),
            "PES",
            "probe and Sync in place of the query"
        );
        w.reply(vec![ok(b'1'), err(), rfq()]);
        assert_eq!(
            w.seen(),
            vec![
                ('1', String::new()),
                ('E', "42939".into()),
                ('Z', String::new())
            ]
        );
        assert!(w.replies.is_empty());
        // In a Parse, named or not.
        for name in ["", "s9"] {
            let to_server = w.send(vec![
                parse(name, "PREPARE \"ARCO_0123456789abcdef\" AS select 1"),
                ok(b'S'),
            ]);
            assert_eq!(tags(&to_server), "ES");
            w.reply(vec![err(), rfq()]);
            assert_eq!(w.seen()[0], ('E', "42939".into()));
        }
        assert!(w.client.is_empty());
    }

    #[test]
    fn statement_names_are_compared_as_bytes() {
        let mut w = World::new(10);
        let named = |name: &[u8], sql: &str| {
            let mut p = name.to_vec();
            p.push(0);
            cstr(&mut p, sql);
            p.extend_from_slice(&0i16.to_be_bytes());
            m(b'P', &p)
        };
        // Both would read "\u{FFFD}a" if decoded lossily.
        w.send(vec![
            named(&[0xff, b'a'], "select 1"),
            named(&[0xfe, b'a'], "select 2"),
            ok(b'S'),
        ]);
        w.reply(vec![ok(b'1'), ok(b'1'), rfq()]);
        assert_eq!(tags(&w.seen()), "11Z");
        assert_eq!(w.client.len(), 2);
        assert_eq!(
            w.client.get(&[0xff, b'a']).unwrap().0,
            body("select 1").id()
        );
        assert_eq!(
            w.client.get(&[0xfe, b'a']).unwrap().0,
            body("select 2").id()
        );
    }

    #[test]
    fn close_of_a_statement_is_answered_by_the_proxy() {
        let mut w = World::new(10);
        w.client.insert(b"s1", body("select 1"));
        let to_server = w.send(vec![target(b'C', b'S', "s1"), ok(b'S')]);
        assert_eq!(tags(&to_server), "S");
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "3Z");
        assert!(w.client.get(b"s1").is_none());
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
        w.client.insert(b"old", body("select 9"));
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
        assert!(w.client.get(b"s1").is_none());
        assert!(w.client.get(b"old").is_some());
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
        assert!(decode_test(m(b'P', b"s1\0select 1")).is_err());
        assert!(decode_test(m(b'B', b"portal")).is_err());
        assert!(decode_test(m(b'D', b"X\0")).is_err());
        assert!(decode_test(m(b'C', b"S")).is_err());
        assert!(decode_test(m(b'D', b"Sname\0")).is_ok());
        assert!(decode_test(m(b'S', b"")).is_ok());
    }

    /// Before the first `Execute` a batch sent again must not depend on what its first send left on the connection.
    #[test]
    fn repeatable_batches() {
        let s = || ok(b'S');
        let cases = [
            (true, vec![bind("s1"), execute(), s()]),
            (true, vec![parse("s1", "x"), target(b'D', b'S', "s1"), s()]),
            (
                true,
                vec![parse("", "x"), bind(""), bind("s1"), execute(), s()],
            ),
            (true, vec![target(b'C', b'S', ""), bind("s1"), s()]),
            (
                true,
                vec![bind("s1"), execute(), target(b'C', b'P', ""), bind(""), s()],
            ),
            // Without its Sync.
            (false, vec![bind("s1"), execute(), ok(b'H')]),
            (false, vec![bind("s1"), execute(), m(b'Q', b"x\0")]),
            // The second send would bind "x" where the first bound an older unnamed statement.
            (false, vec![bind(""), parse("", "x"), bind("s1"), s()]),
            (
                false,
                vec![target(b'D', b'S', ""), parse("", "x"), bind("s1"), s()],
            ),
            // The portal of a held cursor would be gone.
            (false, vec![target(b'C', b'P', "c"), bind("s1"), s()]),
        ];
        for (i, (want, msgs)) in cases.into_iter().enumerate() {
            let reqs: Vec<Request> = msgs.into_iter().map(|m| decode_test(m).unwrap()).collect();
            assert_eq!(repeatable(&reqs), want, "case {i}");
        }
    }

    fn stale_error() -> Message {
        let e = error_response("ERROR", "0A000", "stale");
        m(b'E', &e[5..])
    }

    impl World {
        fn stale(&mut self) -> Option<StatementId> {
            self.replies
                .stale(&stale_error(), &mut self.client, &mut self.server)
        }
    }

    /// Taking a batch back restores the client's statements, whether their messages were answered or skipped, and
    /// keeps what the server did prepare.
    #[test]
    fn rewind_restores_the_client_statements() {
        let mut w = World::new(10);
        let stale = body("select stale").id();
        w.server.insert(stale);
        w.client.insert(b"gone", body("select 1"));
        w.client.insert(b"late", body("select 2"));
        w.arm = true;
        w.send(vec![
            target(b'C', b'S', "gone"),
            parse("gone", "select 3"),
            parse("s1", "select stale"),
            bind("s1"),
            target(b'C', b'S', "late"),
            parse("late", "select 4"),
            target(b'D', b'S', "s1"),
            execute(),
            ok(b'S'),
        ]);
        w.reply(vec![ok(b'1')]);
        assert_eq!(w.stale(), Some(stale));
        assert!(w.replies.awaiting());
        assert!(w.replies.rewind(&mut w.client, &mut w.server).is_ok());
        assert!(w.replies.is_empty() && !w.replies.discarding() && !w.replies.take_poisoned());
        assert_eq!(w.client.len(), 2);
        assert_eq!(w.client.get(b"gone").unwrap().0, body("select 1").id());
        assert_eq!(w.client.get(b"late").unwrap().0, body("select 2").id());
        assert!(w.server.contains(body("select 3").id()));
        assert!(!w.server.contains(body("select 4").id()));
    }

    #[test]
    fn stale_is_only_reported_before_anything_ran() {
        let mut w = World::new(10);
        w.client.insert(b"a", body("select 1"));
        w.server.insert(body("select 1").id());
        let batch = || {
            let describe = target(b'D', b'P', "");
            vec![
                bind("a"),
                describe,
                execute(),
                bind("a"),
                execute(),
                ok(b'S'),
            ]
        };
        // Not watched.
        w.send(batch());
        assert_eq!(w.stale(), None);
        w.reply(vec![stale_error(), rfq()]);
        assert!(w.replies.take_poisoned());

        // The first Execute was answered.
        w.arm = true;
        w.send(batch());
        w.reply(vec![ok(b'2'), ok(b'n')]);
        assert!(w.replies.armed());
        w.reply(vec![m(b'D', b"\0\0")]);
        assert!(!w.replies.armed());
        w.reply(vec![m(b'C', b"SELECT 1\0")]);
        assert_eq!(w.stale(), None);
        w.reply(vec![stale_error(), rfq()]);
        assert!(w.replies.take_poisoned());

        // The error answers an Execute.
        w.send(batch());
        w.reply(vec![ok(b'2'), ok(b'n')]);
        assert_eq!(w.stale(), None);
        w.reply(vec![stale_error(), rfq()]);
        assert!(!w.replies.armed());
    }

    #[test]
    fn stale_is_only_reported_for_a_described_statement() {
        let portal = || target(b'D', b'P', "");
        let statement = |name| target(b'D', b'S', name);
        for (want, msgs) in [
            (true, vec![bind("a"), portal(), execute()]),
            (true, vec![bind("a"), statement("a"), execute()]),
            (false, vec![bind("a"), execute()]),
            (false, vec![bind("a"), execute(), portal()]),
            (false, vec![bind("a"), bind("b"), portal(), execute()]),
            (false, vec![bind("a"), statement("b"), execute()]),
        ] {
            let mut w = World::new(10);
            for (name, sql) in [("a", "select 1"), ("b", "select 2")] {
                w.client.insert(name.as_bytes(), body(sql));
                w.server.insert(body(sql).id());
            }
            w.arm = true;
            let mut msgs = msgs;
            msgs.push(ok(b'S'));
            let what = format!("{:?}", w.send(msgs));
            assert_eq!(w.stale().is_some(), want, "{what}");
        }
    }
}
