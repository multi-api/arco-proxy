use std::collections::VecDeque;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

#[cfg(doc)]
use super::plan::Plan;
use super::plan::{Expect, Kind, Slot, Undo, undo};
use crate::protocol::{Message, write_message};
use crate::session::params::{Act, SetStmt};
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
pub(in crate::session) fn sqlstate(payload: &[u8]) -> Option<&[u8]> {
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
    /// [`Self::check_clear`] found a reply that was not planned for: none of the slots has an effect on the records any more.
    settled: bool,
    /// An `Execute` completed since the last ReadyForQuery.
    executed: bool,
    /// The server refused a shared statement as stale and the client was told.
    stale_reported: bool,
    /// The batch may be sent again.
    armed: Option<Armed>,
    /// The `Sync` sent with the `Execute` at the head was taken for input of its COPY ([`Self::copy_in_started`]).
    sync_dropped: bool,
    /// That COPY failed, and it is not known whether the server answers that `Sync`.
    unsettled: Option<Unsettled>,
}

/// What is known of a COPY that failed until [`Replies::settle`].
#[derive(Default)]
struct Unsettled {
    /// Each ReadyForQuery that has come since.
    ready: Vec<Message>,
    /// The client has sent more behind the COPY than `Sync`, `Flush` and copy messages. What of it the proxy answers itself
    /// does not show in what the server says.
    more: bool,
    /// The server was sent a `Close` among that.
    closes: bool,
}

/// At most this many come before the CloseComplete of the session's question: for the `Sync` that was sent with the COPY, for
/// the one that the client sent after it, and for the first of the question itself.
const MOST_READY: usize = 3;

struct Armed {
    /// [`Plan::described`]: a second send is only for one of these.
    described: Vec<StatementId>,
    /// The changes to the client's statements made by the slots already passed.
    passed: Vec<Undo>,
}

impl Replies {
    pub(crate) fn push(&mut self, slots: Vec<Slot>) {
        self.settled = false;
        if self.slots.is_empty() {
            self.slots = slots.into();
        } else {
            self.slots.extend(slots);
        }
    }

    /// Gives back the slots and their room: all are answered, or none will be.
    pub(crate) fn free(&mut self) {
        self.slots = VecDeque::new();
        self.sync_dropped = false;
        self.unsettled = None;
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

    /// What that statement does, as far as it was read.
    pub(crate) fn head_act(&self) -> Act {
        self.slots.front().map_or(Act::Other, |s| s.act)
    }

    /// The statement whose replies come next completed; `cleared`: and left no prepared statements. To be called before
    /// [`Self::on_server`].
    ///
    /// Usually that is what was planned. If it was not planned for a clear and nothing behind it changed the records or
    /// relied on them (as with a simple Query, which ends its batch), they are cleared now. Otherwise the messages behind it
    /// were planned with the wrong records, and there is no telling what they leave: both sides forget all they know, and
    /// the connection counts as poisoned.
    pub(crate) fn check_clear(
        &mut self,
        cleared: bool,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) {
        let Some(head) = self.slots.front() else {
            return;
        };
        if head.clears == cleared || self.settled {
            return;
        }
        self.settled = true;
        // A `Close` succeeds with or without its statement.
        let independent = |s: &Slot| {
            let closes = |u: &Undo| matches!(u, Undo::ClientRemoved { .. });
            s.uses.is_none() && s.undo.iter().all(closes)
        };
        let foreseeable = cleared && self.slots.iter().skip(1).all(independent);
        // Nothing of before may come back, whatever fails from here on.
        for slot in &mut self.slots {
            slot.undo = Vec::new();
        }
        client.clear();
        server.clear();
        if !foreseeable {
            server.distrust();
            self.poisoned = true;
        }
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
        if std::mem::take(&mut self.sync_dropped) {
            let close = |s: &Slot| {
                matches!(
                    s.kind,
                    Kind::Server(Expect::Close) | Kind::Swallow(Expect::Close)
                )
            };
            let silent = |s: &Slot| {
                matches!(
                    s.kind,
                    Kind::Server(Expect::Sync) | Kind::Flush | Kind::Copy { .. }
                )
            };
            self.unsettled = Some(Unsettled {
                ready: Vec::new(),
                more: !self.slots.iter().all(silent),
                closes: self.slots.iter().any(close),
            });
        }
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

    /// Whether a message of this kind goes to the client, before any of it is sent. For a large one, which is then given to
    /// [`Self::on_server`] once the client has all of it.
    pub(crate) fn forwards(&self, tag: u8) -> Result<bool, Violation> {
        if matches!(tag, b'N' | b'A' | b'S') {
            return Ok(true);
        }
        let kind = self.slots.front().map(|s| &s.kind);
        match kind.ok_or(Violation)? {
            Kind::Server(expect) => match classify(*expect, tag) {
                Step::Bad => Err(Violation),
                Step::CopyBoth => Ok(false),
                _ => Ok(true),
            },
            Kind::Swallow(expect) => match classify(*expect, tag) {
                Step::End => Ok(false),
                Step::Error => Ok(true),
                _ => Err(Violation),
            },
            Kind::Replace(_) if tag == b'E' => Ok(false),
            _ => Err(Violation),
        }
    }

    /// Takes one server message: writes what the client should see to `out` and moves along the slots. Of a `large` one,
    /// which is passed on apart from this, only the kind and the SQLSTATE are looked at, and it is not written.
    pub(crate) fn on_server(
        &mut self,
        msg: &Message,
        large: bool,
        out: &mut BytesMut,
        client: &mut ClientStatements,
        server: &mut ServerStatements,
    ) -> Result<Event, Violation> {
        let relay = |out: &mut BytesMut| {
            if !large {
                write_message(out, msg.tag, &msg.payload);
            }
        };
        // NoticeResponse, NotificationResponse and ParameterStatus can come at any time.
        if matches!(msg.tag, b'N' | b'A' | b'S') {
            relay(out);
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
                    relay(out);
                    Event::Relayed
                }
                Step::CopyIn => {
                    relay(out);
                    Event::CopyIn
                }
                Step::CopyBoth => Event::CopyBoth,
                Step::End => {
                    relay(out);
                    self.pass_head();
                    self.executed |= expect == Expect::Execute && msg.tag == b'C';
                    if expect == Expect::Execute {
                        self.sync_dropped = false;
                    }
                    if msg.tag == b'Z' {
                        self.discarding = false;
                        self.executed = false;
                        Event::Ready(*msg.payload.first().ok_or(Violation)?)
                    } else {
                        Event::Relayed
                    }
                }
                Step::Error => {
                    relay(out);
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
                    relay(out);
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
    ///
    /// If the COPY fails the server may not have read that far: see [`Self::unsettled`].
    pub(crate) fn copy_in_started(&mut self) -> Result<bool, Violation> {
        while self.slots.len() > 1 {
            match self.slots[1].kind {
                Kind::Server(Expect::Sync) => {
                    self.slots.remove(1);
                    self.sync_dropped = true;
                }
                Kind::Flush | Kind::Copy { end: false } => {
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

    /// A COPY failed whose `Sync` was taken for its input, which it is only if the server came to read it. If it did not, it
    /// answers that `Sync`. The session has to find out, and calls [`Self::settle`], before anything else is sent.
    pub(crate) fn unsettled(&self) -> bool {
        self.unsettled.is_some()
    }

    /// As it is between the error of such a COPY and the answer to the session's question.
    #[cfg(test)]
    pub(crate) fn of_failed_copy() -> Self {
        Self {
            discarding: true,
            unsettled: Some(Unsettled::default()),
            ..Self::default()
        }
    }

    /// The COPY has failed or can still fail in that way: a ReadyForQuery may come that no slot stands for.
    pub(crate) fn may_owe_ready(&self) -> bool {
        self.sync_dropped || self.unsettled()
    }

    /// Keeps a ReadyForQuery that came while [`Self::unsettled`]. An error if none can be due any more.
    pub(crate) fn keep_ready(&mut self, msg: Message) -> Result<(), Violation> {
        let unsettled = self.unsettled.as_mut().ok_or(Violation)?;
        if unsettled.ready.len() == MOST_READY {
            return Err(Violation);
        }
        unsettled.ready.push(msg);
        Ok(())
    }

    /// The session has sent a `Sync`, a `Close` and another `Sync`, and has read the reply to the `Close`: every
    /// ReadyForQuery before it is here, the one for that first `Sync` the last. `end`: the one after it.
    ///
    /// Returns those that are the client's, for the `Sync` sent with the COPY, if the server answered it, and for the one the
    /// client sent since, if it did. The last of them is to go through [`Self::on_server`]. If there is none, the server
    /// waits for the client's next `Sync` as after any error. An error if they are not what the server can have sent, or if the
    /// client is owed more than them.
    pub(crate) fn settle(&mut self, end: &Message) -> Result<Vec<Message>, Violation> {
        let Unsettled {
            mut ready,
            more,
            closes,
        } = self.unsettled.take().ok_or(Violation)?;
        // Nothing was answered in between that could change it.
        if ready.iter().any(|z| z.payload != end.payload) {
            return Err(Violation);
        }
        ready.pop().ok_or(Violation)?;
        // Skipping up to it has left nothing before it, and it ended its batch.
        let sent_since = !self.slots.is_empty();
        match ready.len().checked_sub(usize::from(sent_since)) {
            // The reply to a `Close` of the client's would have been taken for that to the session's.
            Some(0) if closes && !sent_since => return Err(Violation),
            Some(0) => {}
            // The server went on behind the COPY, so the client is owed the replies to all of that, and the slots that knew
            // them are gone, with what they did to the records.
            Some(1) if more => return Err(Violation),
            Some(1) if !sent_since => self.slots.push_front(Slot::sync()),
            Some(1) => {}
            _ => return Err(Violation),
        }
        Ok(ready)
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
    /// Whatever the reply is that was not planned for, and whatever becomes of the rest of the batch: the records claim
    /// nothing afterwards, and if anything behind it was planned with them the connection is given up.
    #[test]
    fn a_reply_that_was_not_planned_for_leaves_no_record() {
        let clear = |id: &str| vec![parse(id, "deallocate all"), bind(id), execute()];
        let done = |text: &[u8]| m(b'C', text);
        for planned in [false, true] {
            for clears_again in [false, true] {
                for fails in [false, true] {
                    let mut w = World::new(1);
                    w.client.insert(b"old", body("select 1"));
                    w.server.insert(body("select 1").id());
                    let (mut batch, mut replies) = match planned {
                        true => (clear(""), vec![ok(b'1'), ok(b'2'), done(b"SELECT 1\0")]),
                        false => (vec![execute()], vec![done(b"DEALLOCATE ALL\0")]),
                    };
                    batch.push(parse("s", "select 2"));
                    // Without a record the connection has room; with one, `old` makes some.
                    replies.extend((!planned).then(|| ok(b'3')));
                    replies.push(ok(b'1'));
                    if clears_again {
                        batch.extend(clear(""));
                        replies.extend([ok(b'1'), ok(b'2')]);
                    } else {
                        batch.push(execute());
                    }
                    batch.extend([target(b'C', b'S', "s"), ok(b'S')]);
                    replies.push(match (fails, clears_again) {
                        (true, _) => err(),
                        (_, true) => done(b"DEALLOCATE ALL\0"),
                        _ => done(b"SELECT 1\0"),
                    });
                    replies.push(rfq());
                    w.send(batch);
                    w.reply(replies);
                    assert!(w.replies.take_poisoned());
                    assert!(w.client.is_empty() && w.server.is_empty());
                    // What is prepared from now on may be there already.
                    let to_server = w.send(vec![parse("x", "select 1"), ok(b'S')]);
                    assert_eq!(tags(&to_server), "CPS");
                    w.reply(vec![ok(b'3'), ok(b'1'), rfq()]);
                    assert!(w.client.contains(b"x"));
                }
            }
        }
    }

    /// A clear that nobody foresaw is no reason to give the connection up if nothing behind it needs the records.
    #[test]
    fn an_unforeseen_clear_with_nothing_behind_it_is_true() {
        for behind in [
            vec![],
            vec![target(b'C', b'S', "old")],
            vec![parse("", "select 3")],
        ] {
            let mut w = World::new(10);
            w.client.insert(b"old", body("select 1"));
            w.server.insert(body("select 1").id());
            let unnamed = behind.iter().any(|m| m.tag == b'P');
            let mut batch = vec![execute()];
            batch.extend(behind);
            batch.push(ok(b'S'));
            w.send(batch);
            w.reply(vec![m(b'C', b"DEALLOCATE ALL\0")]);
            // An error takes nothing back.
            w.reply(match unnamed {
                true => vec![err(), rfq()],
                false => vec![rfq()],
            });
            assert!(!w.replies.take_poisoned());
            assert!(w.client.is_empty() && w.server.is_empty());
            let to_server = w.send(vec![parse("x", "select 1"), ok(b'S')]);
            assert_eq!(tags(&to_server), "PS");
        }
    }

    /// However many replies of a batch were not planned for, they do not take longer the longer it is.
    #[test]
    fn many_unforeseen_clears_are_quick() {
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
        assert!(!w.replies.take_poisoned() && w.client.is_empty());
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

    /// Which ReadyForQuery are the client's once a COPY has failed, by how many came and what the client had sent.
    #[test]
    fn a_failed_copy_is_settled_by_what_came() {
        let copy = |behind: Vec<Message>| {
            let mut w = World::new(10);
            let batch = [parse("", "copy t from stdin"), bind(""), execute()];
            w.send(batch.into_iter().chain([ok(b'S')]).collect());
            w.reply(vec![ok(b'1'), ok(b'2'), m(b'G', b"\0\0\0")]);
            assert!(!w.replies.may_owe_ready());
            assert!(w.replies.copy_in_started().unwrap());
            assert!(w.replies.may_owe_ready() && !w.replies.unsettled());
            w.send(behind);
            w.reply(vec![m(b'E', &error_response("ERROR", "P0001", "no")[5..])]);
            assert!(w.replies.unsettled());
            w
        };
        let done = || m(b'c', b"");
        let since = || vec![done(), ok(b'S')];
        let closing = || vec![done(), m(b'C', b"Pnone\0"), ok(b'H')];
        let own = |end| vec![done(), m(b'C', b"Sx\0"), ok(end)];
        for (behind, came, given) in [
            (vec![], 0, None),
            (vec![], 1, Some(0)),
            (vec![], 2, Some(1)),
            (vec![], 3, None),
            (since(), 1, None),
            (since(), 2, Some(1)),
            (since(), 3, Some(2)),
            (closing(), 1, None),
            // A message that the proxy answers itself: the server got only the `Sync` or the `Flush` behind it.
            (own(b'S'), 2, Some(1)),
            (own(b'S'), 3, None),
            (own(b'H'), 1, Some(0)),
            (own(b'H'), 2, None),
        ] {
            let mut w = copy(behind);
            for _ in 0..came {
                w.replies.keep_ready(rfq()).unwrap();
            }
            let owed = w.replies.settle(&rfq());
            assert_eq!(owed.ok().map(|z| z.len()), given, "{came}");
            if let Some(given) = given {
                assert_eq!(
                    w.replies.awaiting(),
                    given > 0,
                    "one goes through the slots"
                );
            }
            assert!(!w.replies.may_owe_ready());
        }
        let mut w = copy(vec![]);
        w.replies.keep_ready(rfq()).unwrap();
        assert!(w.replies.settle(&m(b'Z', b"E")).is_err());
        let mut w = copy(vec![]);
        assert!((0..MOST_READY).all(|_| w.replies.keep_ready(rfq()).is_ok()));
        assert!(w.replies.keep_ready(rfq()).is_err());
        w.replies.free();
        assert!(!w.replies.may_owe_ready());
    }

    #[test]
    fn unexpected_server_message_is_a_violation() {
        let mut w = World::new(10);
        w.send(vec![parse("", "select 1"), ok(b'S')]);
        assert!(
            w.replies
                .on_server(&rfq(), false, &mut w.out, &mut w.client, &mut w.server)
                .is_err()
        );
        let mut w = World::new(10);
        assert!(
            w.replies
                .on_server(&ok(b'1'), false, &mut w.out, &mut w.client, &mut w.server)
                .is_err(),
            "nothing was asked"
        );
    }

    /// Whether a large message is for the client is known before any of it is sent, and is what becomes of a short one.
    #[test]
    fn what_is_forwarded_is_what_would_be_written() {
        let batches: [fn(&mut World) -> Vec<Message>; 6] = [
            // Swallowed: the `Parse` of a statement the connection lacks.
            |w| {
                w.client.insert(b"s1", body("select 1"));
                vec![bind("s1"), execute(), ok(b'S')]
            },
            // Replaced: a statement that is not there.
            |_| vec![bind("none"), ok(b'S')],
            |_| vec![execute(), ok(b'S')],
            |_| vec![parse("", "select 1"), ok(b'S')],
            |w| {
                w.server.insert(body("select 1").id());
                vec![parse("s", "select 1"), target(b'D', b'S', "s"), ok(b'S')]
            },
            |_| vec![],
        ];
        let mut seen = [0; 3];
        for batch in batches {
            for &tag in b"123CDEGHINSTWZcdnst" {
                let mut w = World::new(10);
                let msgs = batch(&mut w);
                if !msgs.is_empty() {
                    w.send(msgs);
                }
                w.seen();
                let forwards = w.replies.forwards(tag);
                let msg = match tag {
                    b'E' => err(),
                    b'Z' => rfq(),
                    _ => ok(tag),
                };
                let (out, client) = (&mut w.out, &mut w.client);
                let taken = w.replies.on_server(&msg, false, out, client, &mut w.server);
                assert_eq!(forwards.is_err(), taken.is_err(), "{}", tag as char);
                let Ok(forwards) = forwards else {
                    seen[2] += 1;
                    continue;
                };
                // The error the proxy puts in the place of another has a SQLSTATE of its own.
                let first = w.seen().into_iter().next();
                let first = first.is_some_and(|m| m.0 == tag as char && m.1 != "26000");
                assert_eq!(forwards, first, "{}", tag as char);
                seen[usize::from(forwards)] += 1;
            }
        }
        assert!(seen.iter().all(|&n| n >= 3), "{seen:?}");
    }

    /// A large message moves the slots as a short one does, and only what the proxy adds behind it is written.
    #[test]
    fn a_large_message_is_not_written_again() {
        let mut w = World::new(10);
        w.server.insert(body("select 1").id());
        w.send(vec![
            target(b'D', b'P', ""),
            parse("s1", "select 1"),
            execute(),
            ok(b'S'),
        ]);
        let take = |w: &mut World, msg: Message| {
            assert!(w.replies.forwards(msg.tag).unwrap());
            let (out, client) = (&mut w.out, &mut w.client);
            let taken = w.replies.on_server(&msg, true, out, client, &mut w.server);
            assert_eq!(taken.unwrap(), Event::Relayed);
        };
        take(&mut w, ok(b'T'));
        assert_eq!(tags(&w.seen()), "1", "the synthesised reply alone");
        take(&mut w, ok(b'D'));
        take(&mut w, m(b'E', b"C22012\0\0"));
        assert_eq!(tags(&w.seen()), "");
        assert!(w.replies.discarding());
        w.reply(vec![rfq()]);
        assert_eq!(tags(&w.seen()), "Z");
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
