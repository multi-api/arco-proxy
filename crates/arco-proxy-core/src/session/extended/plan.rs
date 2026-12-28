use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;

#[cfg(doc)]
use super::replies::Replies;
use super::replies::{portal_name, result_formats, shown};
use super::request::{Request, query_text};
use crate::memory::Reservation;
use crate::protocol::{Message, close_complete, error_response, parse_complete};
use crate::server::Outgoing;
use crate::session::params::{Act, SetStmt, Tags};
use crate::session::statements::{
    BatchPath, ClientStatements, MAX_CLIENT_STATEMENTS, ParseBody, ServerStatements, StatementId,
    StatementKey, Stored, is_transaction_exit, rewrite_bind_parts, rewrite_describe, shifts_names,
    touches_server_names,
};

/// The portal the proxy executes to make the server fail at a given position. Nothing creates it.
const PROBE_PORTAL: &str = "ARCO_PROBE";
const TOO_MANY_STATEMENTS: &str =
    "too many prepared statements for this client session (limit 10000)";
const STATEMENTS_TOO_LARGE: &str = "prepared statements of this client session exceed 64 MiB";
pub(crate) const RESERVED_NAME: &str =
    "statement names of the form ARCO_ followed by 16 hex digits are reserved by the proxy";
pub(crate) const IN_FAILED_TRANSACTION: &str =
    "current transaction is aborted, commands ignored until end of transaction block";

/// What the server's replies to a forwarded message look like.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Expect {
    Parse,
    Bind,
    Close,
    DescribeStatement,
    DescribePortal,
    Execute,
    Sync,
    Query,
}

pub(super) enum Kind {
    Server(Expect),
    Synth(Bytes),
    Swallow(Expect),
    Replace(Bytes),
    Copy { end: bool },
    Flush,
}

/// One expected reply position; see the module documentation.
pub(crate) struct Slot {
    pub(super) kind: Kind,
    pub(super) undo: Vec<Undo>,
    /// The message names one of the proxy's shared server-side statements (or, for an `Execute`, a portal bound from
    /// one): an error saying it is missing, already there, or stale (`0A000`, its result type changed under it) means
    /// the connection's copy cannot be trusted.
    pub(super) shared: bool,
    /// For a `Bind` or `Describe` of a shared statement: which.
    pub(super) uses: Option<StatementId>,
    /// For an `Execute`: what its statement does to session parameters, set by [`Plan::tag_executes`].
    pub(super) set: Option<Arc<SetStmt>>,
    /// An `Execute` that was planned to leave no prepared statements: those in the maps came after it.
    pub(super) clears: bool,
    /// For an `Execute`: what its statement does, as far as it was read.
    pub(super) act: Act,
}

impl Slot {
    /// For a `Sync`.
    pub(super) fn sync() -> Self {
        Self {
            kind: Kind::Server(Expect::Sync),
            undo: Vec::new(),
            shared: false,
            uses: None,
            set: None,
            clears: false,
            act: Act::Other,
        }
    }
}

/// How to take back a change to the statement maps made while planning. Records taken before a `clear` that was not
/// planned (whose generation no longer matches) are ignored.
pub(super) enum Undo {
    ClientAdded {
        name: Bytes,
        generation: u64,
    },
    /// Or it has another id now.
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
    /// One that had waited for it was closed.
    ServerClosed {
        id: StatementId,
        generation: u64,
    },
    /// All of them were cleared. They keep their reservations.
    ClientCleared(Box<ClientStatements>),
    ServerCleared(Box<ServerStatements>),
}

pub(super) fn undo(
    records: Vec<Undo>,
    client: &mut ClientStatements,
    server: &mut ServerStatements,
) {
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
            Undo::ServerClosed { id, generation } if generation == server.generation() => {
                server.close_later(id);
            }
            Undo::ClientCleared(was) => client.put_back(*was),
            Undo::ServerCleared(was) => server.put_back(*was),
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

/// What a batch finds where it runs.
pub(crate) struct Start<'a> {
    /// The connection's transaction is aborted (status `E`), where PostgreSQL refuses every `Parse`.
    pub(crate) failed_tx: bool,
    pub(crate) key: &'a StatementKey,
    /// The one its messages were decoded with, unless that was not known.
    pub(crate) path: BatchPath,
    /// There is room for the messages that close what waits for it on the connection. They go first: to close a statement
    /// is no error in any state of a transaction.
    pub(crate) closes: bool,
}

/// Plans `reqs` against the client's statements and those of the server connection that will run them. Changes both
/// maps as if every message succeeds; [`Replies`] undoes what fails or is skipped. `tags`: what each
/// `Execute` does, in order: the messages after it are planned for that. `may_repeat`: the batch can be sent
/// again, so [`Plan::described`] is wanted; it is empty otherwise.
pub(crate) fn plan(
    reqs: &[Request],
    client: &mut ClientStatements,
    server: &mut ServerStatements,
    start: Start<'_>,
    tags: &Tags,
    may_repeat: bool,
) -> Plan {
    let mut p = Planner {
        client,
        server,
        failed_tx: start.failed_tx,
        key: start.key,
        path: start.path,
        acts: tags.acts.iter(),
        sets: tags.sets.iter(),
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
    if start.closes {
        p.close_waiting();
    }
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
        clears: false,
        act: Act::Other,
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
        clears: false,
        act: Act::Other,
    });
}

fn refusal(out: &mut Outgoing, slots: &mut Vec<Slot>, sqlstate: &str, message: &str) {
    probe(out, slots, sqlstate, message);
    // A failed simple Query ends with ReadyForQuery and leaves nothing to skip: the Sync does both.
    out.message(b'S', &Bytes::new());
    slots.push(Slot::sync());
}

/// A shared statement and the client's name for it.
type Named<'a> = (StatementId, &'a [u8]);

struct Planner<'a> {
    client: &'a mut ClientStatements,
    server: &'a mut ServerStatements,
    failed_tx: bool,
    key: &'a StatementKey,
    /// Where the next message runs.
    path: BatchPath,
    acts: std::slice::Iter<'a, Act>,
    sets: std::slice::Iter<'a, Option<Arc<SetStmt>>>,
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
                if let Some((id, undo)) = self.statement(stmt) {
                    self.shared_portals.insert(portal_name(msg), (id, stmt));
                    if self.may_repeat {
                        self.bound.push((id, stmt));
                        self.column_formats |= result_formats(msg).is_none_or(|n| n > 1);
                    }
                    for part in rewrite_bind_parts(msg, &id.server_name()) {
                        self.out.bytes(part);
                    }
                    self.shared_slot(Kind::Server(Expect::Bind), undo, Some(id));
                }
            }
            Request::Describe {
                kind: b'S',
                name,
                msg,
            } if !name.is_empty() => {
                if let Some((id, undo)) = self.statement(name) {
                    self.describes((id, name));
                    self.out.bytes(rewrite_describe(msg, &id.server_name()));
                    self.shared_slot(Kind::Server(Expect::DescribeStatement), undo, Some(id));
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
                self.act();
            }
            Request::Execute(msg) => {
                self.raw(msg, Expect::Execute);
                self.act();
            }
            Request::Sync(msg) => self.raw(msg, Expect::Sync),
            Request::Query(msg) if touches_server_names(query_text(msg)) => {
                refusal(&mut self.out, &mut self.slots, "42939", RESERVED_NAME);
            }
            Request::Query(msg) => {
                self.raw(msg, Expect::Query);
                // Whichever of its statements does it. The rest is told by their tags.
                if let (Some(shift), Some(slot)) =
                    (shifts_names(query_text(msg)), self.slots.last_mut())
                {
                    slot.act = Act::Shifts(shift);
                }
            }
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

    /// The `Execute` just planned changes what the rest of the batch finds. Should it fail, that is undone with it.
    fn act(&mut self) {
        let act = self.acts.next().copied().unwrap_or_default();
        let set = self.sets.next().and_then(Option::as_deref);
        self.path.ran(self.key, set, act, self.failed_tx);
        if let Some(slot) = self.slots.last_mut() {
            slot.act = act;
        }
        match act {
            Act::ClearsStatements | Act::DiscardsAll => self.clear(),
            // Nothing to undo: if it fails, the rest is skipped.
            Act::EndsFailedBlock | Act::Commits | Act::RollsBackTo => self.failed_tx = false,
            Act::Calls | Act::Shifts(_) | Act::Unforeseen | Act::Other => {}
        }
    }

    fn clear(&mut self) {
        let mut undo = Vec::new();
        if !self.client.is_empty() {
            undo.push(Undo::ClientCleared(Box::new(self.client.set_aside())));
        }
        if !self.server.is_empty() {
            undo.push(Undo::ServerCleared(Box::new(self.server.set_aside())));
        }
        undo.shrink_to_fit();
        let slot = self.slots.last_mut().expect("the slot of the Execute");
        slot.undo = undo;
        slot.clears = true;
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
        // It was decoded for the start of the batch.
        let here = self.path.moved().then(|| self.here(body));
        let body = here.as_ref().unwrap_or(body);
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
            clears: false,
            act: Act::Other,
        });
    }

    fn shared_slot(&mut self, kind: Kind, undo: Vec<Undo>, uses: Option<StatementId>) {
        self.slots.push(Slot {
            kind,
            undo,
            shared: true,
            uses,
            set: None,
            clears: false,
            act: Act::Other,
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

    /// The statement as it is prepared where the next message runs.
    fn here(&self, body: &ParseBody) -> ParseBody {
        body.under(self.key, self.path.now())
    }

    /// The server-side id of the client's statement `name`, prepared on the server first if the connection lacks
    /// it, and how to undo what that changed, if no slot has it yet; `None` (with a failure planned) if the client has no
    /// such statement.
    ///
    /// The `search_path` can be another than when the client prepared it. What is prepared now has the id that goes with the
    /// one in force, or others who have the path of before would get it.
    fn statement(&mut self, name: &[u8]) -> Option<(StatementId, Vec<Undo>)> {
        let Some((id, body)) = self.client.get(name) else {
            self.fail(
                "26000",
                &format!("prepared statement \"{}\" does not exist", shown(name)),
            );
            return None;
        };
        if self.server.contains(id) {
            return Some((id, Vec::new()));
        }
        let body = self.here(&body);
        let id = body.id();
        let parse = body.message_parts(&id.server_name());
        let mut undo = Vec::new();
        if self.client.id(name) != Some(id) {
            let generation = self.client.generation();
            let was = self.client.replace(name, body);
            undo.extend(was.map(|(name, entry)| Undo::ClientRemoved {
                name,
                entry,
                generation,
            }));
            undo.shrink_to_fit();
        }
        if self.server.contains(id) {
            return Some((id, undo));
        }
        self.prepare(id, parse, Kind::Swallow(Expect::Parse), undo);
        Some((id, Vec::new()))
    }

    /// Sends `parse` for `id`, preceded by a `Close` of the statement the cache evicts for it.
    fn prepare(&mut self, id: StatementId, parse: [Bytes; 2], kind: Kind, mut undo: Vec<Undo>) {
        let generation = self.server.generation();
        if let Some(old) = self.server.insert(id) {
            let undo = Undo::ServerEvicted {
                id: old,
                generation,
            };
            self.close_shared(old, vec![undo]);
        }
        if self.server.distrusted() {
            // It may be there all the same. To close one that is not is no error.
            self.close_shared(id, Vec::new());
        }
        undo.reserve_exact(1);
        undo.push(Undo::ServerAdded { id, generation });
        let [head, text] = parse;
        self.out.bytes(head);
        self.out.text(text);
        self.shared_slot(kind, undo, None);
    }

    /// Closes the statements of transactions that are over.
    fn close_waiting(&mut self) {
        let generation = self.server.generation();
        for id in self.server.take_closing() {
            self.close_shared(id, vec![Undo::ServerClosed { id, generation }]);
        }
    }

    fn close_shared(&mut self, id: StatementId, undo: Vec<Undo>) {
        let mut close = vec![b'S'];
        close.extend_from_slice(id.server_name().as_bytes());
        close.push(0);
        self.out.message(b'C', &Bytes::from(close));
        self.slot(Kind::Swallow(Expect::Close), undo);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::protocol::ready_for_query;
    use crate::session::statements::PathInForce;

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

    fn done(tag: &str) -> Message {
        m(b'C', &[tag.as_bytes(), b"\0"].concat())
    }

    /// The batch goes out in one piece, planned for what a `DISCARD ALL` in it leaves.
    #[test]
    fn what_follows_a_discard_all_is_prepared_again() {
        let mut w = World::new(10);
        let (one, all) = (body("select 1").id(), body("discard all").id());
        w.client.insert(b"old", body("select 1"));
        w.server.insert(one);
        w.server.insert(all);
        let to_server = w.send(vec![
            parse("d", "discard all"),
            bind("d"),
            execute(),
            parse("s1", "select 1"),
            bind("s1"),
            execute(),
            ok(b'S'),
        ]);
        assert_eq!(tags(&to_server), "BEPBES");
        assert_eq!(to_server[2].1, one.server_name());
        w.reply(vec![ok(b'2'), done("DISCARD ALL"), ok(b'1'), ok(b'2')]);
        w.reply(vec![done("SELECT 1"), rfq()]);
        assert_eq!(tags(&w.seen()), "12C12CZ");
        assert_eq!(w.client.len(), 1);
        assert_eq!(w.client.id(b"s1"), Some(one));
        assert!(w.server.contains(one) && !w.server.contains(all));
        // A name of before is unknown to the rest of the batch.
        w.send(vec![parse("", "deallocate all"), bind(""), execute()]);
        let to_server = w.send(vec![bind("s1"), ok(b'S')]);
        assert_eq!(tags(&to_server), "ES", "a probe");
    }

    /// Whatever of a batch fails, the statements are those that the messages before it left.
    #[test]
    fn a_discard_all_that_did_not_run_is_undone() {
        let discard = |name| [parse(name, "discard all"), bind(name), execute()];
        let replies = |tag| [ok(b'1'), ok(b'2'), done(tag)];
        // How many of the statements before the error run.
        for ran in 0..3 {
            let mut w = World::new(10);
            w.client.insert(b"old", body("select 1"));
            w.server.insert(body("select 1").id());
            let mut batch = Vec::new();
            for name in ["d0", "d1", "d2"] {
                batch.extend(discard(name));
                batch.push(parse(&format!("after {name}"), "select 1"));
            }
            batch.push(ok(b'S'));
            assert_eq!(tags(&w.send(batch)), "PBEPPBEPPBEPS");
            for _ in 0..ran {
                w.reply(replies("DISCARD ALL").into());
                w.reply(vec![ok(b'1')]);
            }
            w.reply(vec![ok(b'1'), ok(b'2'), err(), rfq()]);
            assert_eq!(w.client.len(), 2, "after {ran}");
            let left = match ran {
                0 => "old".to_string(),
                n => format!("after d{}", n - 1),
            };
            let failed = format!("d{ran}");
            for name in [&left, &failed] {
                let id = w.client.id(name.as_bytes()).expect(name);
                assert!(w.server.contains(id), "{name}");
            }
            assert_eq!(w.server.len(), 2);
        }
    }

    /// What follows a `ROLLBACK` is planned for a block that is not failed, in the same batch or after a Flush.
    #[test]
    fn a_parse_after_the_end_of_a_failed_block_is_answered() {
        for exit in ["rollback", "commit and chain", "rollback to a"] {
            for flushed in [false, true] {
                let mut w = World::new(10);
                w.failed_tx = true;
                w.server.insert(body("select 1").id());
                w.client.insert(b"dup", body("select 1"));
                let mut end = vec![parse("", exit), bind(""), execute()];
                let next = [parse("s1", "select 1"), bind("s1"), ok(b'S')];
                if flushed {
                    end.push(ok(b'H'));
                    assert_eq!(tags(&w.send(end)), "PBEH");
                    w.reply(vec![ok(b'1'), ok(b'2'), done("ROLLBACK")]);
                    assert!(w.replies.block_ended());
                    w.failed_tx = false;
                    assert_eq!(tags(&w.send(next.into())), "BS");
                } else {
                    end.extend(next);
                    assert_eq!(tags(&w.send(end)), "PBEBS");
                    w.reply(vec![ok(b'1'), ok(b'2'), done("ROLLBACK")]);
                }
                w.reply(vec![ok(b'2'), rfq()]);
                assert_eq!(tags(&w.seen()), "12C12Z", "{exit}");
                assert!(!w.replies.block_ended(), "ReadyForQuery tells");
                // A name in use is that, and not the fault of the block.
                w.failed_tx = true;
                w.send(vec![
                    parse("", exit),
                    bind(""),
                    execute(),
                    parse("dup", "select 1"),
                    ok(b'S'),
                ]);
                w.reply(vec![ok(b'1'), ok(b'2'), done("ROLLBACK"), err(), rfq()]);
                assert_eq!(w.seen()[3], ('E', "42P05".into()));
            }
        }
        // Another statement ends nothing.
        let mut w = World::new(10);
        w.failed_tx = true;
        w.server.insert(body("select 1").id());
        let to_server = w.send(vec![
            parse("", "rollback prepared 'x'"),
            bind(""),
            execute(),
            parse("s1", "select 1"),
            ok(b'S'),
        ]);
        assert_eq!(tags(&to_server), "PBEES", "a probe");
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

    /// What waits on the connection to be closed goes ahead of the batch, and waits on if the server skips it.
    #[test]
    fn what_waits_to_be_closed_goes_first() {
        let mut w = World::new(10);
        let ids = [(); 2].map(|()| body("select 1").under(&key(), PathInForce::unknown()).id());
        for id in ids {
            w.server.insert(id);
        }
        assert!(w.server.retire_unshared());
        // The server skips up to a Sync.
        w.replies.start_discarding();
        let to_server = w.send(vec![parse("s", "select 2"), ok(b'S')]);
        assert_eq!(tags(&to_server), "CCPS");
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "Z");
        assert_eq!(w.server.closing(), 2);
        let to_server = w.send(vec![bind("none"), ok(b'S')]);
        assert_eq!(tags(&to_server), "CCES");
        let closed: Vec<_> = to_server[..2].iter().map(|(_, n)| n.clone()).collect();
        for id in ids {
            assert!(closed.contains(&format!("S{}", id.server_name())));
        }
        // They are closed, whatever becomes of the batch, and the client hears nothing of it.
        w.reply(vec![ok(b'3'), ok(b'3'), err(), rfq()]);
        assert_eq!(tags(&w.seen()), "EZ");
        assert_eq!(w.server.closing(), 0);
        assert_eq!(tags(&w.send(vec![ok(b'S')])), "S");
    }

    /// Where a batch moves the path, what it prepares behind it is another statement; so is one of before that the connection
    /// lacks. If the batch fails first, all is as it was.
    #[test]
    fn what_is_prepared_goes_with_the_path_in_force() {
        let under = |sql: &str| body(sql).under(&key(), PathInForce::Is("a")).id();
        let (one, two) = (body("select 1").id(), body("select 2").id());
        for fails in [false, true] {
            let mut w = World::new(10);
            w.client.insert(b"known", body("select 1"));
            w.client.insert(b"lacking", body("select 2"));
            w.server.insert(one);
            // Of another client.
            w.server.insert(body("select 3").id());
            let to_server = w.send(vec![
                parse("", "set search_path = a"),
                bind(""),
                execute(),
                parse("new", "select 3"),
                bind("known"),
                bind("lacking"),
                bind("lacking"),
                ok(b'S'),
            ]);
            assert_eq!(tags(&to_server), "PBEPBPBBS");
            assert_eq!(to_server[3].1, under("select 3").server_name());
            assert_eq!(to_server[4].1, one.server_name(), "as in PostgreSQL");
            for (_, name) in &to_server[5..8] {
                assert_eq!(*name, under("select 2").server_name());
            }
            if fails {
                w.reply(vec![ok(b'1'), ok(b'2'), err(), rfq()]);
                assert_eq!(w.client.id(b"new"), None);
                assert_eq!(w.client.id(b"lacking"), Some(two));
                assert!(!w.server.contains(under("select 2")));
            } else {
                w.reply(vec![ok(b'1'), ok(b'2'), done("SET"), ok(b'1'), ok(b'2')]);
                w.reply(vec![ok(b'1'), ok(b'2'), ok(b'2'), rfq()]);
                assert_eq!(tags(&w.seen()), "12C1222Z");
                assert_eq!(w.client.id(b"new"), Some(under("select 3")));
                assert_eq!(w.client.id(b"lacking"), Some(under("select 2")));
            }
            assert!(!w.server.contains(two));
        }
    }

    /// A batch waits for a reply only behind an `Execute` nobody can tell of, and only if something depends on it.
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
}
