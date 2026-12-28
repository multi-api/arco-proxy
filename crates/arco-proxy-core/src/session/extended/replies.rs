use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

#[cfg(doc)]
use super::plan::Plan;
use super::plan::{Expect, Kind, Slot, Undo, undo};
use crate::protocol::{Message, write_message};
use crate::session::params::SetStmt;
use crate::session::startup::{MAX_SHOWN_NAME, truncate};
use crate::session::statements::{ClientStatements, ServerStatements, StatementId, split_cstr};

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
pub(super) fn portal_name(msg: &Message) -> &[u8] {
    split_cstr(&msg.payload).map_or(&[][..], |(portal, _)| portal)
}

/// How many result formats a `Bind` carries; `None` if it is malformed.
pub(super) fn result_formats(msg: &Message) -> Option<u16> {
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

/// The SQLSTATE of an ErrorResponse payload.
pub(super) fn sqlstate(payload: &[u8]) -> Option<&[u8]> {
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

/// Each correction of the records looks through the rest of the batch, so there are only so many before the connection is
/// given up.
const MAX_CORRECTIONS: usize = 64;

/// Adds what a clear put `aside` to records that others may have joined since.
fn put_back(
    aside: Vec<Undo>,
    mut client: Option<&mut ClientStatements>,
    mut server: Option<&mut ServerStatements>,
) {
    for u in aside {
        match (u, &mut client, &mut server) {
            (Undo::ClientCleared(was), Some(client), _) => client.absorb(*was),
            (Undo::ServerCleared(was), _, Some(server)) => server.absorb(*was),
            _ => {}
        }
    }
}

/// Replies owed to the client, in order, and whether the server is skipping messages until `Sync`. Survives across
/// batches: a batch that ends with `Flush` can leave the server skipping.
#[derive(Default)]
pub(crate) struct Replies {
    slots: VecDeque<Slot>,
    discarding: bool,
    poisoned: bool,
    /// An `Execute` completed since the last ReadyForQuery.
    executed: bool,
    /// How often [`Self::check_clear`] had something to correct since the last ReadyForQuery.
    corrected: usize,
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

    /// Gives back the slots and their room: all are answered, or none will be.
    pub(crate) fn free(&mut self) {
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

    /// The statement whose replies come next completed; `cleared`: and left no prepared statements. To be called before
    /// [`Self::on_server`]. Usually that is what was planned, or nothing behind it depends on it, and the records are made to
    /// say so. If the messages behind it were planned for something else, they are made as true as can be and the
    /// connection counts as poisoned: some of what is prepared on it may not be what the records say.
    pub(crate) fn check_clear(
        &mut self,
        cleared: bool,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) {
        let Some(head) = self.slots.front_mut() else {
            return;
        };
        if head.clears == cleared {
            return;
        }
        head.clears = cleared;
        // What a wrongly planned clear put aside.
        let aside = std::mem::take(&mut head.undo);
        self.corrected += 1;
        if self.corrected > MAX_CORRECTIONS {
            self.poisoned = true;
            if cleared {
                client.clear();
                server.clear();
            }
            put_back(aside, Some(client), Some(server));
            return;
        }
        // The records of here are in force up to the next clear that was planned, which put them aside.
        let next = self.slots.iter().skip(1).position(|s| s.clears);
        let behind = next.unwrap_or(self.slots.len() - 1);
        let as_planned =
            |s: &Slot| s.undo.is_empty() && !s.shared && !matches!(s.kind, Kind::Replace(_));
        let exact = self.slots.range(1..=behind).all(as_planned);
        if exact && next.is_none() {
            if cleared {
                client.clear();
                server.clear();
            } else {
                undo(aside, client, server);
            }
            return;
        }
        self.poisoned |= !exact;
        let (mut names, mut ids) = (HashSet::new(), HashSet::new());
        for slot in self.slots.range_mut(1..=behind) {
            slot.undo.retain(|u| match u {
                Undo::ClientAdded { name, .. } => {
                    names.insert(name.clone());
                    true
                }
                Undo::ServerAdded { id, .. } => {
                    ids.insert(*id);
                    true
                }
                // To be taken back only if what they removed is still there.
                _ => !cleared,
            });
        }
        let (mut client, mut server) = (Some(client), Some(server));
        if next.is_some() {
            (client, server) = (None, None);
            for u in &mut self.slots[behind + 1].undo {
                match u {
                    Undo::ClientCleared(was) => client = Some(was),
                    Undo::ServerCleared(was) => server = Some(was),
                    _ => {}
                }
            }
        }
        if cleared {
            if let Some(client) = client {
                client.retain(&names);
            }
            if let Some(server) = server {
                server.retain(&ids);
            }
            return;
        }
        put_back(aside, client, server);
    }

    /// Whether the transaction block that the last ReadyForQuery reported as failed is failed no more: in such a block
    /// nothing completes but a statement that ends it, or goes back to a savepoint.
    pub(crate) fn block_ended(&self) -> bool {
        self.executed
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
                    self.executed |= expect == Expect::Execute && msg.tag == b'C';
                    if msg.tag == b'Z' {
                        self.discarding = false;
                        self.executed = false;
                        self.corrected = 0;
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
    use super::super::tests::*;
    use super::*;
    use crate::protocol::error_response;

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

    /// A clear that was not planned, with messages behind it that were: what they prepared is known, what was there before
    /// is not, and the connection is given up.
    #[test]
    fn an_unforeseen_clear_keeps_what_came_after_it() {
        for foreseen_later in [false, true] {
            for fails in [false, true] {
                let mut w = World::new(10);
                w.client.insert(b"old", body("select 1"));
                w.server.insert(body("select 1").id());
                // Nobody told what the portal does.
                let mut batch = vec![execute(), parse("s", "select 2")];
                let mut replies = vec![m(b'C', b"DEALLOCATE ALL\0"), ok(b'1')];
                if foreseen_later {
                    batch.extend([parse("", "discard all"), bind(""), execute()]);
                    replies.extend([ok(b'1'), ok(b'2')]);
                    let end = m(b'C', b"DISCARD ALL\0");
                    replies.push(if fails { err() } else { end });
                } else if fails {
                    batch.push(parse("bad", "selec"));
                    replies.push(err());
                }
                batch.push(ok(b'S'));
                w.send(batch);
                replies.push(rfq());
                w.reply(replies);
                assert!(w.replies.take_poisoned());
                let kept = !foreseen_later || fails;
                assert_eq!(w.client.len(), usize::from(kept));
                assert_eq!(w.client.contains(b"s"), kept);
                assert_eq!(w.server.len(), usize::from(kept));
                assert_eq!(w.server.contains(body("select 2").id()), kept);
            }
        }
        // With nothing behind it the records are simply cleared.
        let mut w = World::new(10);
        w.client.insert(b"old", body("select 1"));
        w.server.insert(body("select 1").id());
        w.send(vec![execute(), ok(b'S')]);
        w.reply(vec![m(b'C', b"DEALLOCATE ALL\0"), rfq()]);
        assert!(!w.replies.take_poisoned());
        assert!(w.client.is_empty() && w.server.is_empty());
    }

    /// However many corrections a batch asks for, they do not take longer the longer it is.
    #[test]
    fn many_corrections_give_the_connection_up() {
        const MANY: usize = 20_000;
        let mut w = World::new(10);
        w.client.insert(b"old", body("select 1"));
        let mut batch: Vec<Message> = (0..MANY).map(|_| execute()).collect();
        batch.push(ok(b'S'));
        w.send(batch);
        let start = std::time::Instant::now();
        for _ in 0..MANY {
            w.reply(vec![m(b'C', b"DEALLOCATE ALL\0")]);
        }
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_millis(500), "{took:?}");
        assert!(w.replies.take_poisoned() && w.client.is_empty());
    }

    /// A clear that was planned, but the portal ran something else: what was put aside is there again.
    #[test]
    fn a_planned_clear_that_was_none_is_taken_back() {
        let start = |behind: Vec<Message>| {
            let mut w = World::new(1);
            w.client.insert(b"old", body("select 1"));
            w.client.insert(b"other", body("select 3"));
            w.server.insert(body("select 1").id());
            let mut batch = vec![parse("", "deallocate all"), bind(""), execute()];
            batch.extend(behind);
            batch.push(ok(b'S'));
            w.send(batch);
            assert!(!w.client.contains(b"old"));
            w.reply(vec![ok(b'1'), ok(b'2'), m(b'C', b"SELECT 1\0")]);
            w
        };
        let mut w = start(vec![]);
        w.reply(vec![rfq()]);
        assert!(!w.replies.take_poisoned(), "nothing depended on it");
        assert!(w.client.contains(b"old") && w.client.contains(b"other"));
        assert!(w.server.contains(body("select 1").id()));

        let mut w = start(vec![parse("s", "select 2")]);
        assert!(w.replies.take_poisoned());
        w.reply(vec![ok(b'1'), rfq()]);
        for name in [&b"old"[..], b"other", b"s"] {
            assert!(w.client.contains(name));
        }
        for sql in ["select 1", "select 2"] {
            assert!(w.server.contains(body(sql).id()), "{sql}");
        }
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
