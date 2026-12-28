use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use bytes::BytesMut;

use super::super::extended::{Replies, Request};
use super::super::statements::{ClientStatements, split_cstr};
use super::classify::tracks;
use super::startup::e_literal;
use super::{
    Act, Effect, MAX_HELD, MAX_PARAM_BYTES, MAX_PORTAL_NAME, MAX_PORTALS, NOT_RESET, ParamState,
    ServerSession, SetStmt, classify_bytes,
};
use crate::protocol::{Message, parameter_status, write_message};

/// What is known of the statement behind a portal.
#[derive(Clone, Default)]
struct Known {
    set: Option<Arc<SetStmt>>,
    act: Act,
}

impl Known {
    fn len(&self) -> usize {
        self.set.as_ref().map_or(0, |set| set.len())
    }
}

/// What each `Execute` of a batch does, in order.
pub(crate) struct Tags {
    /// To session parameters.
    pub(crate) sets: Vec<Option<Arc<SetStmt>>>,
    pub(crate) acts: Vec<Act>,
}

/// One client session's parameters, and the changes its current transaction made.
pub(crate) struct SessionParams {
    /// From the startup packet: what `RESET` returns to.
    startup: ParamState,
    client: ParamState,
    /// Changes waiting for their transaction to end.
    held: Vec<Held>,
    /// Bytes of names and values in `held`.
    held_bytes: usize,
    /// There were too many of them: none counts.
    too_many: bool,
    /// An error was reported since the last ReadyForQuery.
    failed: bool,
    /// A savepoint was created in the current transaction block.
    savepoint: bool,
    /// The simple Query being relayed.
    query: Option<Arc<SetStmt>>,
    /// The unnamed prepared statement of this transaction, classified. The next one may find another client's: a `SET` run
    /// from it then is one the proxy does not know.
    unnamed: Known,
    /// The portals of a `SET` or `RESET`, or of a statement with an [`Act`], and the bytes of their names and statements.
    /// However many share a statement, each counts it.
    portals: HashMap<Vec<u8>, Known>,
    portal_bytes: usize,
    /// The last value the client was told for each reported parameter.
    told: BTreeMap<String, String>,
    /// What the client was told at login of the parameters it gave: the values they have when it does not change them.
    login: BTreeMap<String, String>,
    /// Something other than tracked statements ran, or may have, since the last ReadyForQuery.
    mixed: bool,
    /// A parameter went back to what it was at login since the client was last outside a transaction.
    restored: bool,
    /// A `SET datestyle` was committed whose whole value is not known yet.
    half_datestyle: bool,
}

/// A tracked statement whose transaction has not ended.
struct Held {
    stmt: Arc<SetStmt>,
    gives: Gives,
}

/// The reported values that a statement leaves in force. PostgreSQL reports what changed, once, right before
/// ReadyForQuery: only if nothing but tracked statements ran up to there is a value certainly theirs.
enum Gives {
    /// Its ReadyForQuery has not come.
    Open,
    /// Something else ran along with it.
    Unknown,
    /// Of the parameters it names: none if PostgreSQL does not report it.
    Seen(Vec<(String, String)>),
}

impl SessionParams {
    pub(crate) fn new(startup: ParamState) -> Self {
        Self {
            client: startup.clone(),
            startup,
            held: Vec::new(),
            held_bytes: 0,
            too_many: false,
            failed: false,
            savepoint: false,
            query: None,
            unnamed: Known::default(),
            portals: HashMap::new(),
            portal_bytes: 0,
            told: BTreeMap::new(),
            login: BTreeMap::new(),
            mixed: false,
            restored: false,
            half_datestyle: false,
        }
    }

    /// Whether the startup packet set any parameter: then the login takes its reported values from a connection
    /// brought to them.
    pub(crate) fn has_startup(&self) -> bool {
        !self.startup.is_empty()
    }

    /// The ParameterStatus set sent at login.
    pub(crate) fn told_at_login(&mut self, reported: &[(String, String)]) {
        self.told = reported.iter().cloned().collect();
        let given = |name: &str| self.startup.0.keys().any(|k| k.eq_ignore_ascii_case(name));
        let login = self.told.iter().filter(|(name, _)| given(name));
        self.login = login.map(|(k, v)| (k.clone(), v.clone())).collect();
    }

    /// A ParameterStatus from the connection this client holds: written to `out` unless the client was already told
    /// this value.
    pub(crate) fn relay_status(&mut self, msg: &Message, out: &mut BytesMut) {
        let text = |b| std::str::from_utf8(b).ok();
        let name = split_cstr(&msg.payload).and_then(|(name, _)| text(name));
        let pair = split_cstr(&msg.payload).and_then(|(name, rest)| {
            let (value, _) = split_cstr(rest)?;
            Some((text(name)?, text(value)?))
        });
        match pair {
            Some((name, value)) if self.told.get(name).map(String::as_str) == Some(value) => {}
            // Not remembered, so it is told again if it is still so.
            Some((name, value)) if value.len() > MAX_PARAM_BYTES => {
                self.told.remove(name);
                out.extend_from_slice(&parameter_status(name, value));
            }
            Some((name, value)) => {
                self.told.insert(name.to_string(), value.to_string());
                out.extend_from_slice(&parameter_status(name, value));
            }
            // Not readable as text: passed on as it came. The client has to be told again whatever comes next.
            None => {
                name.map(|name| self.told.remove(name));
                write_message(out, msg.tag, &msg.payload);
            }
        }
    }

    /// After checkout (and replay): tells the client each value the connection reports that differs from what the
    /// client was told.
    pub(crate) fn report_differences(
        &mut self,
        reported: &BTreeMap<String, String>,
        out: &mut BytesMut,
    ) {
        for (name, value) in reported {
            if self.told.get(name) != Some(value) {
                if value.len() > MAX_PARAM_BYTES {
                    self.told.remove(name);
                } else {
                    self.told.insert(name.clone(), value.clone());
                }
                out.extend_from_slice(&parameter_status(name, value));
            }
        }
    }

    /// To be called at a ReadyForQuery outside a transaction, before it is written. `RESET` gives the server's default,
    /// but the client's next statement runs with what it gave at login: it is told that now, in time to write it.
    pub(crate) fn tell_restored(&mut self, out: &mut BytesMut) {
        if !std::mem::take(&mut self.restored) {
            return;
        }
        for (name, value) in &self.login {
            let key = name.to_ascii_lowercase();
            if self.client.get(&key) == self.startup.get(&key) && self.told.get(name) != Some(value)
            {
                self.told.insert(name.clone(), value.clone());
                out.extend_from_slice(&parameter_status(name, value));
            }
        }
    }

    /// The client's `search_path` in force (SQL text), counting changes held by the open transaction; `None` if
    /// it has none, so the server's default applies.
    pub(crate) fn search_path(&self) -> Option<&str> {
        for h in self.held.iter().rev() {
            match &*h.stmt {
                SetStmt::Set { name, value } if name == "search_path" => return Some(value),
                SetStmt::Reset { name } if name == "search_path" => {
                    return self.startup.get("search_path");
                }
                SetStmt::ResetAll => return self.startup.get("search_path"),
                _ => {}
            }
        }
        self.client.get("search_path")
    }

    /// The SQL that brings `server` to the client's parameters, `None` if nothing differs.
    pub(crate) fn diff_sql(&self, server: &ServerSession) -> Option<String> {
        self.client.diff_sql(&server.state)
    }

    /// `server` ran [`SessionParams::diff_sql`].
    pub(crate) fn replayed(&self, server: &mut ServerSession) {
        server.state = self.client.clone();
        // Nothing but the proxy's statements ran: whatever was reported goes with the record.
        server.due.clear();
    }

    /// A simple Query is about to be relayed.
    pub(crate) fn start_query(&mut self, sql: &[u8]) {
        self.query = classify_bytes(sql).map(Arc::new);
    }

    /// A server message relayed for a simple Query.
    pub(crate) fn on_query_reply(&mut self, msg: &Message, server: &mut ServerSession) {
        let stmt = if sets(msg) { self.query.clone() } else { None };
        self.on_reply(msg, server, stmt);
    }

    /// A server message of an extended-protocol batch; call before `replies` takes it.
    pub(crate) fn on_batch_reply(
        &mut self,
        msg: &Message,
        server: &mut ServerSession,
        replies: &Replies,
    ) {
        let stmt = if sets(msg) {
            replies.head_set().cloned()
        } else {
            None
        };
        self.on_reply(msg, server, stmt);
    }

    /// Classifies what each `Execute` of `reqs` runs, in order, from the `Parse` behind its portal. Notes whether anything
    /// else in the batch can run a function: preparing a statement evaluates its constants, and binding it plans it and
    /// checks the values, with no CommandComplete to tell. (What is executed has one.)
    ///
    /// The `Execute`s of one portal share what is known of it. A named statement was read when it was decoded, and is not
    /// read again however often it is bound.
    ///
    /// The reply slots hold the `SET`s until the batch is answered, also those of a `Parse` that is refused or of a
    /// statement that is forgotten meanwhile, for which nothing is reserved. So the `Execute`s of a batch get no more of them
    /// than a transaction holds, [`MAX_HELD`] and [`MAX_PARAM_BYTES`]; beyond either they are `TooMany`. Those that share one
    /// record ([`SetStmt::record`]) take no room.
    pub(crate) fn tag_batch(&mut self, reqs: &[Request], statements: &ClientStatements) -> Tags {
        let mut parsed: HashMap<&[u8], &Effect> = HashMap::new();
        let mut executes = Vec::new();
        let mut acts = Vec::new();
        let (mut sets, mut bytes) = (0, 0);
        // The unnamed statement is a BEGIN of this batch.
        let mut begins = false;
        for r in reqs {
            match r {
                Request::Parse { name, body, .. } => {
                    if let Some(effect) = body.effect() {
                        self.mixed |= effect.mixes;
                        parsed.insert(name, effect);
                        continue;
                    }
                    let Effect { set, mixes, act } = Effect::of(body.query());
                    self.mixed |= mixes;
                    begins = !mixes && set.is_none();
                    self.unnamed = Known { set, act };
                }
                Request::Bind { stmt, msg } => {
                    let s = if stmt.is_empty() {
                        self.mixed |= !tracks(self.unnamed.set.as_deref()) && !begins;
                        self.unnamed.clone()
                    } else {
                        let effect = parsed.get(&stmt[..]).copied();
                        let effect = effect.or_else(|| statements.effect(stmt));
                        // The `Bind` of none is an error.
                        self.mixed |= effect.is_none_or(|e| e.mixes);
                        effect.map_or_else(Known::default, |e| Known {
                            set: e.set.clone(),
                            act: e.act,
                        })
                    };
                    let portal = split_cstr(&msg.payload).map_or(&[][..], |(p, _)| p);
                    self.remember_portal(portal, s);
                }
                Request::Close {
                    kind: b'P', name, ..
                } => self.forget_portal(name),
                Request::Execute(msg) => {
                    let portal = split_cstr(&msg.payload).map_or(&[][..], |(p, _)| p);
                    let known = self.portals.get(portal);
                    let set = known.and_then(|k| k.set.as_ref()).map(|set| {
                        sets += usize::from(set.len() > 0);
                        bytes += set.len();
                        let too_many = sets > MAX_HELD || bytes > MAX_PARAM_BYTES;
                        if too_many && set.len() > 0 {
                            SetStmt::TooMany.record()
                        } else {
                            set.clone()
                        }
                    });
                    executes.push(set);
                    acts.push(known.map_or(Act::Other, |k| k.act));
                }
                _ => {}
            }
        }
        Tags {
            sets: executes,
            acts,
        }
    }

    /// Whether an `Execute` of the next batch can run a statement of an earlier one that clears the statements.
    pub(crate) fn may_clear_statements(&self) -> bool {
        let clears = |k: &Known| k.act == Act::ClearsStatements;
        clears(&self.unnamed) || self.portals.values().any(clears)
    }

    /// The messages after an error were skipped, so a portal, or the unnamed statement, may not be what the batch made of
    /// it: none counts as one that clears the statements.
    fn doubt_clears(&mut self) {
        let portals = self.portals.values_mut();
        for known in portals.chain([&mut self.unnamed]) {
            if known.act == Act::ClearsStatements {
                known.act = Act::Other;
            }
        }
    }

    /// `portal` was bound to `stmt`.
    fn remember_portal(&mut self, portal: &[u8], stmt: Known) {
        self.forget_portal(portal);
        if stmt.set.is_none() && stmt.act == Act::Other {
            return;
        }
        let bytes = self.portal_bytes + portal.len() + stmt.len();
        if portal.len() <= MAX_PORTAL_NAME
            && self.portals.len() < MAX_PORTALS
            && bytes <= MAX_PARAM_BYTES
        {
            self.portals.insert(portal.to_vec(), stmt);
            self.portal_bytes = bytes;
        }
    }

    /// `portal` is no more, or another.
    fn forget_portal(&mut self, portal: &[u8]) {
        let portal = &portal[..portal.len().min(MAX_PORTAL_NAME)];
        if let Some(stmt) = self.portals.remove(portal) {
            self.portal_bytes -= portal.len() + stmt.len();
        }
    }

    fn forget_portals(&mut self) {
        self.portals = HashMap::new();
        self.portal_bytes = 0;
    }

    /// Holds a change until its transaction ends, if there is room for it.
    fn hold(&mut self, stmt: Arc<SetStmt>) -> bool {
        self.held_bytes += stmt.len();
        self.too_many |= self.held.len() >= MAX_HELD || self.held_bytes > MAX_PARAM_BYTES;
        if !self.too_many {
            self.held.push(Held {
                stmt,
                gives: Gives::Open,
            });
        }
        !self.too_many
    }

    /// Hands out the held changes, and whether there were too many. There are none afterwards.
    fn take_held(&mut self) -> (Vec<Held>, bool) {
        self.held_bytes = 0;
        let too_many = std::mem::take(&mut self.too_many);
        (std::mem::take(&mut self.held), too_many)
    }

    /// The connection is gone: whatever its transaction changed went with it.
    pub(crate) fn forget_transaction(&mut self) {
        self.take_held();
        self.failed = false;
        self.savepoint = false;
        self.unnamed = Known::default();
        self.forget_portals();
        self.mixed = false;
        self.restored = false;
        self.half_datestyle = false;
    }

    /// The client is gone, and the proxy ends its transaction. What it held is rolled back, except for a `DISCARD ALL`,
    /// which counted at once, or whatever a statement that commits by itself took along: marked, to be sure.
    pub(crate) fn abandon(&mut self, server: &mut ServerSession) {
        if !self.held.is_empty() {
            server.mark_dirty();
        }
        self.forget_transaction();
    }

    /// What PostgreSQL last reported of the parameters `stmt` names.
    fn reported_of(&self, stmt: &SetStmt) -> Vec<(String, String)> {
        let named = |k: &str| match stmt {
            SetStmt::Set { name, .. } | SetStmt::Reset { name } => name.eq_ignore_ascii_case(k),
            SetStmt::ResetAll => !NOT_RESET.contains(&k),
            SetStmt::Local | SetStmt::Unreadable | SetStmt::TooMany => false,
        };
        let of = self.told.iter().filter(|(k, _)| named(k));
        of.map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    /// Settles what the held statements since the last ReadyForQuery give: this one has come, or, with `mixed`, their
    /// transaction ends before it.
    fn settle(&mut self) {
        for i in 0..self.held.len() {
            if matches!(self.held[i].gives, Gives::Open) {
                self.held[i].gives = if self.mixed || self.too_many {
                    Gives::Unknown
                } else {
                    let seen = self.reported_of(&self.held[i].stmt);
                    self.held_bytes += seen.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
                    self.too_many = self.held_bytes > MAX_PARAM_BYTES;
                    Gives::Seen(seen)
                };
            }
        }
    }

    /// The held changes were rolled back. A `DISCARD ALL` counted at once, and what it left was not seen. With `mixed`
    /// something that ran since the last ReadyForQuery may have committed them first: a procedure can.
    fn roll_back(&mut self, server: &mut ServerSession) {
        let committed = self.mixed && !self.held.is_empty();
        if committed || self.held.iter().any(|h| *h.stmt == SetStmt::ResetAll) {
            server.mark_dirty();
        }
        self.take_held();
    }

    /// `stmt`: what the statement that a CommandComplete `SET`/`RESET` answers does (`None` if unknown).
    fn on_reply(&mut self, msg: &Message, server: &mut ServerSession, stmt: Option<Arc<SetStmt>>) {
        match msg.tag {
            b'C' => {
                match command_tag(msg) {
                    b"SET" | b"RESET" => match stmt {
                        Some(stmt) if *stmt == SetStmt::Local => {}
                        Some(stmt) if *stmt == SetStmt::TooMany => {
                            self.too_many = true;
                            server.mark_dirty();
                        }
                        Some(stmt) if *stmt != SetStmt::Unreadable => {
                            if self.hold(stmt) {
                                return;
                            }
                            server.mark_dirty();
                        }
                        _ => server.mark_dirty(),
                    },
                    // Triggers put off until now may have run, and with `AND CHAIN` more may follow.
                    b"COMMIT" => {
                        self.mixed = true;
                        self.commit(server);
                    }
                    b"ROLLBACK" => {
                        // A ROLLBACK TO SAVEPOINT has the same tag and leaves the block open.
                        if self.savepoint && !self.held.is_empty() {
                            server.mark_dirty();
                        }
                        self.roll_back(server);
                    }
                    b"SAVEPOINT" => self.savepoint = true,
                    b"PREPARE TRANSACTION" => {
                        if !self.held.is_empty() {
                            server.mark_dirty();
                        }
                        self.take_held();
                    }
                    b"DISCARD ALL" => {
                        self.client = self.startup.clone();
                        self.restored = true;
                        self.half_datestyle = false;
                        server.state = ParamState::default();
                        server.dirty = false;
                        // For the values it leaves.
                        self.take_held();
                        self.hold(Arc::new(SetStmt::ResetAll));
                        return;
                    }
                    // It may have ended transactions, with the changes before it committed or rolled back.
                    b"CALL" | b"DO" if !self.held.is_empty() => server.mark_dirty(),
                    b"BEGIN" | b"START TRANSACTION" => return,
                    _ => {}
                }
                self.mixed = true;
            }
            // A portal that ran in part.
            b's' => self.mixed = true,
            b'E' => self.failed = true,
            b'Z' => {
                self.settle();
                if msg.payload.first() == Some(&b'I') {
                    // The transaction ended: an implicit one commits unless it failed.
                    if self.failed {
                        self.roll_back(server);
                    } else {
                        self.commit(server);
                    }
                    if std::mem::take(&mut self.half_datestyle)
                        && self.client.get("datestyle").is_some()
                        && let Some(whole) = self.told.get("DateStyle").and_then(|v| e_literal(v))
                    {
                        self.client.0.insert("datestyle".into(), whole);
                    }
                    self.savepoint = false;
                    self.unnamed = Known::default();
                    self.forget_portals();
                } else if self.failed {
                    self.doubt_clears();
                }
                self.failed = false;
                self.mixed = false;
            }
            _ => {}
        }
    }

    fn commit(&mut self, server: &mut ServerSession) {
        self.settle();
        let (held, too_many) = self.take_held();
        if too_many {
            // Not some of them: the client goes on with what it had before the transaction, and is told what differs.
            server.mark_dirty();
            self.restored = true;
            return;
        }
        for Held { stmt, gives } in held {
            let mut stmt = Arc::unwrap_or_clone(stmt);
            // A `SET` may name one half of it; the record needs both.
            if let SetStmt::Set { name, value } = &mut stmt
                && name == "datestyle"
            {
                match &gives {
                    Gives::Seen(seen) => {
                        if let Some(whole) = seen.first().and_then(|(_, v)| e_literal(v)) {
                            *value = whole;
                        }
                        self.half_datestyle = false;
                    }
                    // The connection is marked below; the client's value is known when all is reported.
                    Gives::Open | Gives::Unknown => self.half_datestyle = true,
                }
            }
            match &stmt {
                SetStmt::Reset { name } => {
                    self.restored = true;
                    self.half_datestyle &= name != "datestyle";
                }
                SetStmt::ResetAll => {
                    self.restored = true;
                    self.half_datestyle = false;
                }
                _ => {}
            }
            let mut next = self.client.clone();
            next.apply_over(&stmt, &self.startup);
            if !next.within_limits() {
                server.mark_dirty();
                continue;
            }
            self.client = next;
            server.state.apply(&stmt);
            match gives {
                Gives::Seen(values) => {
                    server
                        .due
                        .extend(values.into_iter().map(|(k, v)| (k, Some(v))));
                }
                Gives::Open | Gives::Unknown => {
                    if !self.reported_of(&stmt).is_empty() {
                        server.mark_dirty();
                    }
                }
            }
        }
    }
}

fn command_tag(msg: &Message) -> &[u8] {
    msg.payload.strip_suffix(&[0]).unwrap_or(&msg.payload)
}

/// CommandComplete of a `SET` or `RESET`.
fn sets(msg: &Message) -> bool {
    msg.tag == b'C' && matches!(command_tag(msg), b"SET" | b"RESET")
}

#[cfg(test)]
mod tests;
