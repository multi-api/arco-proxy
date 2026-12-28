use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::plan::{Slot, Undo};
use super::replies::{portal_name, result_formats, sqlstate};
use crate::memory::Reservation;
use crate::protocol::{Message, close_complete, ready_for_query};
#[cfg(doc)]
use crate::server::Outgoing;
use crate::server::{BY_REFERENCE, SHARED_TEXT};
use crate::session::params::{Act, Effect, SetStmt};
#[cfg(doc)]
use crate::session::startup::MAX_SHOWN_NAME;
use crate::session::statements::{
    ClientStatements, ParseBody, PathInForce, STATEMENT_OVERHEAD, ServerStatements, StatementId,
    StatementKey, Stored, kept_cost, split_cstr,
};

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
        + 2 * size_of::<Act>()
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
/// The part of it that is held until the messages are answered: the slots, and how to undo them. Under another `search_path`
/// that takes the client's entry of before, beside the new one. The two share the text.
const PREPARE_HELD: usize =
    2 * (REPLY_COST + ALLOCATION + 2 * size_of::<Undo>()) + size_of::<Stored>() + ALLOCATION;
const _: () = assert!(PREPARE_HELD <= PREPARE_COST);
/// A message answered with an error of the proxy: what makes the server fail there, and the error.
const FAILURE_COST: usize = 256 + ERROR_COST;

/// A `DISCARD ALL` that had something to clear: how to undo it, with the tables of the statements that were there.
const CLEAR_COST: usize = 2 * size_of::<Undo>()
    + size_of::<ClientStatements>()
    + size_of::<ServerStatements>()
    + 3 * ALLOCATION
    + SMALL_TABLES;
/// The tables of a client and a connection with one statement each. What more of them take is counted with the statements.
const SMALL_TABLES: usize = 768;

/// The `Close` of a statement that waited for it on the connection: its slot, how to undo it, and the message.
pub(crate) const WAITING_CLOSE_COST: usize = REPLY_COST + size_of::<Undo>() + 2 * ALLOCATION;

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
/// there are more, or something in the batch clears them all or moves the `search_path`: then it can happen at every
/// message. `unsettled`: a statement or portal of an earlier batch may do that.
pub(crate) fn repreparing_cost(
    reqs: &[Request],
    client: &ClientStatements,
    cache: usize,
    unsettled: bool,
) -> PlanCost {
    if unsettled || reqs.iter().any(|r| unsettles(r, client)) {
        return clearing_cost(reqs);
    }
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

/// Whether the message brings a statement that [unsettles](Effect::unsettles) what comes behind it, or binds one the client
/// has.
fn unsettles(r: &Request, client: &ClientStatements) -> bool {
    match r {
        Request::Parse { body, .. } => match body.effect() {
            Some(effect) => effect.unsettles(),
            None => Effect::of(body.query()).unsettles(),
        },
        Request::Bind { stmt, .. } => client.effect(stmt).is_some_and(Effect::unsettles),
        _ => false,
    }
}

/// [`repreparing_cost`] of a batch that clears the statements on its way, not looked at closely: every message that names
/// one prepares it again or fails, and only an `Execute` with such a message before it finds something to clear, except for
/// the first.
fn clearing_cost(reqs: &[Request]) -> PlanCost {
    let names = |r: &&Request| match r {
        Request::Parse { name, .. }
        | Request::Bind { stmt: name, .. }
        | Request::Describe {
            kind: b'S', name, ..
        } => !name.is_empty(),
        _ => false,
    };
    let uses = reqs.iter().filter(names).count();
    let executes = reqs.iter().filter(|r| matches!(r, Request::Execute(_)));
    let clears = executes.count().min(uses + 1) * CLEAR_COST;
    PlanCost {
        all: uses * PREPARE_COST.max(FAILURE_COST) + clears,
        unanswered: uses * PREPARE_HELD.max(ERROR_COST) + clears,
    }
}

/// Decodes a message of a batch. Messages whose names the proxy reads are checked in full. Names stay bytes, as
/// PostgreSQL compares them, and are slices of the message, which has a buffer of its own ([`detached`]). `search_path`: the one in
/// force, part of a statement's identity.
pub(crate) fn decode(
    msg: Message,
    key: &StatementKey,
    search_path: PathInForce<'_>,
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

#[cfg(test)]
mod tests {
    use super::super::tests::*;

    #[test]
    fn malformed_messages_are_rejected_before_planning() {
        assert!(decode_test(m(b'P', b"s1\0select 1")).is_err());
        assert!(decode_test(m(b'B', b"portal")).is_err());
        assert!(decode_test(m(b'D', b"X\0")).is_err());
        assert!(decode_test(m(b'C', b"S")).is_err());
        assert!(decode_test(m(b'D', b"Sname\0")).is_ok());
        assert!(decode_test(m(b'S', b"")).is_ok());
    }
}
