use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::super::extended::{Replies, Request, query_text};
use super::super::statements::{
    BatchPath, ClientStatements, PathInForce, StatementKey, split_cstr,
};
use super::acts::Acts;
use super::ask::{Known, answer};
use super::classify::tracks;
use super::startup::e_literal;
use super::state::Touched;
use super::{
    Act, Effect, MAX_HELD, MAX_PARAM_BYTES, MAX_PARAMS, MAX_PORTAL_NAME, MAX_PORTALS, NOT_RESET,
    ParamState, ServerSession, SetStmt, classify_bytes,
};
use crate::protocol::{Message, parameter_status, write_message};
use crate::server::IN_HOT_STANDBY;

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
    /// The first of them is what a `DISCARD ALL` left, and nothing else ran since. It counted at once, and all that is not
    /// known is what the server reported of it.
    discarded: bool,
    /// There were too many of them: none counts.
    too_many: bool,
    /// An error was reported since the last ReadyForQuery.
    failed: bool,
    /// A savepoint was created in the current transaction block.
    savepoint: bool,
    /// What the simple Query in hand does, up to its first CommandComplete: its first statement does it.
    query_act: Act,
    /// The last word of the transaction so far was a `ROLLBACK` that was not read: it was taken for one to a savepoint.
    unread_rollback: bool,
    /// The simple Query being relayed.
    query: Option<Arc<SetStmt>>,
    /// The unnamed prepared statement of this transaction, classified. The next one may find another client's: a `SET` run
    /// from it then is one the proxy does not know.
    unnamed: Option<Arc<SetStmt>>,
    /// The unnamed statement was prepared in this transaction.
    unnamed_ours: bool,
    /// One that was not was bound in this transaction: what it set may be another client's value.
    foreign: bool,
    /// The portals of a `SET` or `RESET`, and the bytes of their names and statements. However many share a statement, each
    /// counts it.
    portals: HashMap<Vec<u8>, Arc<SetStmt>>,
    portal_bytes: usize,
    acts: Acts,
    /// The last value the client was told for each reported parameter.
    told: BTreeMap<String, String>,
    /// What the client was told at login of the parameters it gave: the values they have when it does not change them.
    login: BTreeMap<String, String>,
    /// Something other than tracked statements ran, or may have, since the last ReadyForQuery.
    mixed: bool,
    /// A parameter went back to what it was at login since the client was last outside a transaction.
    restored: bool,
    /// What this transaction made of the settings is not known. The connection is marked too.
    doubt: bool,
    /// A `SET` that the proxy cannot read ran in this transaction.
    unreadable: bool,
    /// So did one of another client, which was the unnamed statement: see `foreign`.
    foreign_set: bool,
    /// The names this transaction's statements may have set, run or not.
    touched: Touched,
    /// `client` as it was before this transaction first changed it.
    before: Option<ParamState>,
    /// What the client had been told, before this transaction, of the parameters it was told anew since. `None` after a
    /// `DISCARD ALL`: that is not what it goes back to.
    told_before: Option<BTreeMap<String, String>>,
    /// The same, once the record has gone back: the client is still to be told.
    undone: BTreeMap<String, String>,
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
            discarded: false,
            too_many: false,
            failed: false,
            savepoint: false,
            query_act: Act::Other,
            unread_rollback: false,
            query: None,
            unnamed: None,
            unnamed_ours: false,
            foreign: false,
            portals: HashMap::new(),
            portal_bytes: 0,
            acts: Acts::default(),
            told: BTreeMap::new(),
            login: BTreeMap::new(),
            mixed: false,
            restored: false,
            doubt: false,
            unreadable: false,
            foreign_set: false,
            touched: Touched::default(),
            before: None,
            told_before: Some(BTreeMap::new()),
            undone: BTreeMap::new(),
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
                self.keep_told(name);
                self.told.remove(name);
                out.extend_from_slice(&parameter_status(name, value));
            }
            Some((name, value)) => {
                self.keep_told(name);
                self.told.insert(name.to_string(), value.to_string());
                out.extend_from_slice(&parameter_status(name, value));
            }
            // Not readable as text: passed on as it came. The client has to be told again whatever comes next.
            None => {
                if let Some(name) = name {
                    self.keep_told(name);
                    self.told.remove(name);
                }
                write_message(out, msg.tag, &msg.payload);
            }
        }
    }

    /// The client is about to be told of `name` anew.
    fn keep_told(&mut self, name: &str) {
        if let (Some(before), Some(value)) = (&mut self.told_before, self.told.get(name))
            && !before.contains_key(name)
        {
            before.insert(name.to_string(), value.clone());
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

    /// To be called at a ReadyForQuery outside a transaction, before it is written. The client is told what its next
    /// statement will find where that is not what the connection has now, in time to write it: what it had before the
    /// transaction, if its record went back to that; and what it gave at login, where `RESET` gives the server's default.
    pub(crate) fn tell_restored(&mut self, out: &mut BytesMut) {
        for (name, value) in std::mem::take(&mut self.undone) {
            // The role of the server is nothing a client changes.
            if name != IN_HOT_STANDBY && self.told.get(&name) != Some(&value) {
                out.extend_from_slice(&parameter_status(&name, &value));
                self.told.insert(name, value);
            }
        }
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

    /// The `search_path` in force on `server`, the connection the client holds, counting changes held by the open transaction;
    /// without one, that of its next transaction. Each time it is not known it is another.
    pub(crate) fn search_path<'a>(&'a self, server: Option<&'a ServerSession>) -> PathInForce<'a> {
        if self.path_unknown() {
            return PathInForce::unknown();
        }
        let held = self.held.iter().rev().find_map(|h| h.stmt.path());
        // Not the client's record: after a `RESET` that was committed `AND CHAIN` it has the value of the login.
        let record = server.map_or(&self.client, |s| &s.state);
        held.unwrap_or_else(|| record.get("search_path").into())
    }

    /// Whether the transaction may have changed the `search_path` in a way the proxy cannot follow. Up to its end: what is
    /// set after that can be undone as well. The connection is marked.
    fn path_unknown(&self) -> bool {
        let touched = self.touched.over || self.touched.touches("search_path");
        self.unreadable || self.foreign_set || (self.doubt && touched)
    }

    /// Whether going back in the transaction can bring another `search_path`.
    fn path_changed(&self) -> bool {
        self.path_unknown() || self.held.iter().any(|h| h.stmt.path().is_some())
    }

    /// [`Self::search_path`] at the start of a batch, to be followed through it.
    pub(crate) fn batch_path(
        &self,
        key: &StatementKey,
        server: Option<&ServerSession>,
    ) -> BatchPath {
        BatchPath::new(key, self.search_path(server), self.path_changed())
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

    /// What to ask the server about: the names of the statements bound or sent in the transaction, and those in the
    /// client's record before it and now that the connection in hand reports, or all of these if it reset them all. `None` if
    /// they are more, or longer, than a record holds. `reported` is what that connection last reported, here and below:
    /// what the client was told may be of another server, which reported more.
    pub(crate) fn names_in_question(
        &self,
        reported: &BTreeMap<String, String>,
    ) -> Option<BTreeSet<String>> {
        if self.touched.over {
            return None;
        }
        let mut names: BTreeSet<String> = self.touched.names.keys().cloned().collect();
        let records = self.before.iter().chain([&self.client]);
        let recorded = records.flat_map(|r| r.0.keys());
        names.extend(
            recorded
                .filter(|n| self.touched.all || reports(reported, n))
                .cloned(),
        );
        let bytes: usize = names.iter().map(String::len).sum();
        (names.len() <= MAX_PARAMS && bytes <= MAX_PARAM_BYTES).then_some(names)
    }

    /// At the end of a transaction: `names` are those whose last reported value is not the one that goes with the record
    /// of the connection. What a function gave a parameter the client has set is the client's.
    pub(crate) fn compared(&mut self, names: &[String], reported: &BTreeMap<String, String>) {
        if !names.is_empty() {
            let asked = self.names_in_question(reported);
            let has = |n: &String| {
                asked
                    .as_ref()
                    .is_none_or(|a| a.contains(&n.to_ascii_lowercase()))
            };
            self.doubt |= names.iter().any(has);
        }
    }

    /// At a ReadyForQuery `I`, after `settle` and the comparison with what the server reported: whether the record is to
    /// be what the server says, because the proxy cannot be certain of it. Not if there is nothing to ask about, nor for
    /// a `SET` alone that the proxy cannot read, whose name it does not know.
    pub(crate) fn in_doubt(&self, reported: &BTreeMap<String, String>) -> bool {
        let touched = self.touched.over || !self.touched.names.is_empty();
        (self.doubt || (self.unreadable && touched))
            && self
                .names_in_question(reported)
                .is_none_or(|n| !n.is_empty())
    }

    /// Whether what the server says is the client's. It may not be if the transaction ran an unnamed statement of an
    /// earlier one, which can be another client's by now.
    pub(crate) fn may_ask(&self) -> bool {
        !self.foreign
    }

    /// What the client's record becomes by the server's answer about `names`, if it is one.
    pub(crate) fn record_of(
        &self,
        names: &BTreeSet<String>,
        rows: Vec<Vec<Option<Bytes>>>,
        reported: &BTreeMap<String, String>,
    ) -> Option<ParamState> {
        let known = Known {
            startup: &self.startup,
            before: self.before.as_ref().unwrap_or(&self.client),
            tracked: &self.client,
            touched: &self.touched,
            reported: &|name| reports(reported, name),
        };
        answer(names, rows, &known).ok()
    }

    /// The server said what the settings are.
    pub(crate) fn answered(&mut self, record: ParamState) {
        self.client = record;
        // Some may be the login's again.
        self.restored = true;
        self.transaction_over();
    }

    /// The record goes back to what it was before the transaction.
    pub(crate) fn unanswered(&mut self) {
        if let Some(before) = self.before.take() {
            self.client = before;
        }
        self.undone = self.told_before.take().unwrap_or_default();
        self.transaction_over();
    }

    /// The transaction is over, and its record is settled: what was kept to ask about it goes.
    pub(crate) fn transaction_over(&mut self) {
        self.touched = Touched::default();
        self.before = None;
        self.told_before = Some(BTreeMap::new());
        self.doubt = false;
        self.unreadable = false;
        self.foreign = false;
        self.foreign_set = false;
    }

    /// What this transaction does to the settings is no longer known. The server is asked when it ends, and the
    /// connection reset.
    fn lose_track(&mut self, server: &mut ServerSession) {
        server.mark_dirty();
        self.doubt = true;
    }

    /// The same for the held changes, if there are any that did not count yet.
    fn lose_held(&mut self, server: &mut ServerSession) {
        if !self.held.is_empty() {
            server.mark_dirty();
            self.doubt |= self.held.len() > usize::from(self.discarded);
        }
    }

    /// A simple Query is about to be relayed.
    pub(crate) fn start_query(&mut self, sql: &[u8]) {
        self.query = classify_bytes(sql).map(Arc::new);
        self.query_act = match self.query {
            Some(_) => Act::Other,
            None => Act::of(sql),
        };
        if let Some(stmt) = &self.query {
            self.touched.add(stmt);
        }
    }

    /// A server message relayed for a simple Query.
    pub(crate) fn on_query_reply(&mut self, msg: &Message, server: &mut ServerSession) {
        // Of a query of several statements none is known, nor any name.
        let unread = || SetStmt::Unreadable.record();
        let stmt = sets(msg).then(|| self.query.clone().unwrap_or_else(unread));
        let act = match msg.tag {
            b'C' => std::mem::take(&mut self.query_act),
            _ => Act::Other,
        };
        self.on_reply(msg, server, stmt, act);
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
        self.on_reply(msg, server, stmt, replies.head_act());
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
                    self.unnamed = set;
                    self.unnamed_ours = true;
                    self.acts.unnamed = act;
                }
                Request::Bind { stmt, msg } => {
                    let (s, act) = if stmt.is_empty() {
                        self.mixed |= !tracks(self.unnamed.as_deref()) && !begins;
                        self.foreign |= !self.unnamed_ours;
                        let act = match self.unnamed_ours {
                            true => self.acts.unnamed,
                            false => Act::Unforeseen,
                        };
                        (self.unnamed.clone(), act)
                    } else {
                        let effect = parsed.get(&stmt[..]).copied();
                        let effect = effect.or_else(|| statements.effect(stmt));
                        // The `Bind` of none is an error.
                        self.mixed |= effect.is_none_or(|e| e.mixes);
                        effect.map_or((None, Act::Other), |e| (e.set.clone(), e.act))
                    };
                    let portal = split_cstr(&msg.payload).map_or(&[][..], |(p, _)| p);
                    // Before the portal is remembered, or not: its name counts either way.
                    if let Some(stmt) = &s {
                        self.touched.add(stmt);
                    }
                    let act = match self.remember_portal(portal, s) {
                        true => act,
                        false => Act::Unforeseen,
                    };
                    self.acts.bind(portal, act);
                }
                Request::Close {
                    kind: b'P', name, ..
                } => {
                    self.forget_portal(name);
                    self.acts.close(name);
                }
                Request::Execute(msg) => {
                    let portal = split_cstr(&msg.payload).map_or(&[][..], |(p, _)| p);
                    let set = self.portals.get(portal).map(|set| {
                        sets += usize::from(set.len() > 0);
                        bytes += set.len();
                        let too_many = sets > MAX_HELD || bytes > MAX_PARAM_BYTES;
                        if too_many && set.len() > 0 {
                            SetStmt::TooMany.record()
                        } else {
                            set.clone()
                        }
                    });
                    acts.push(self.acts.of(portal));
                    executes.push(set);
                }
                // It ends the batch. What it sets is not followed, but it can be asked about.
                Request::Query(msg) => {
                    if let Some(stmt) = classify_bytes(query_text(msg)) {
                        self.touched.add(&stmt);
                    }
                }
                _ => {}
            }
        }
        Tags {
            sets: executes,
            acts,
        }
    }

    /// Whether an `Execute` of the next batch can run a statement of an earlier one that [unsettles](Effect::unsettles) what
    /// comes behind it, or go back to before such a one.
    pub(crate) fn may_unsettle(&self) -> bool {
        let mut sets = self.portals.values().chain(&self.unnamed);
        self.acts.may_clear() || self.path_changed() || sets.any(|s| s.moves_path())
    }

    /// `portal` was bound to a statement that does `stmt`. Returns whether that will be known.
    fn remember_portal(&mut self, portal: &[u8], stmt: Option<Arc<SetStmt>>) -> bool {
        self.forget_portal(portal);
        let Some(stmt) = stmt else { return true };
        let bytes = self.portal_bytes + portal.len() + stmt.len();
        let fits = portal.len() <= MAX_PORTAL_NAME
            && self.portals.len() < MAX_PORTALS
            && bytes <= MAX_PARAM_BYTES;
        if fits {
            self.portals.insert(portal.to_vec(), stmt);
            self.portal_bytes = bytes;
        }
        fits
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
        self.acts = Acts::default();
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
        self.discarded = false;
        let too_many = std::mem::take(&mut self.too_many);
        (std::mem::take(&mut self.held), too_many)
    }

    /// The connection is gone: whatever its transaction changed went with it.
    pub(crate) fn forget_transaction(&mut self) {
        self.take_held();
        self.failed = false;
        self.savepoint = false;
        self.unnamed = None;
        self.unnamed_ours = false;
        self.forget_portals();
        self.mixed = false;
        self.restored = false;
        self.undone = BTreeMap::new();
        self.transaction_over();
    }

    /// Changes the client's record, keeping what it was before its transaction's first change.
    fn set_record(&mut self, next: ParamState) {
        let old = std::mem::replace(&mut self.client, next);
        self.before.get_or_insert(old);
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
        if self.mixed || self.held.iter().any(|h| *h.stmt == SetStmt::ResetAll) {
            self.lose_held(server);
        }
        self.take_held();
    }

    /// `stmt`: what the statement that a CommandComplete `SET`/`RESET` answers does; `None` if it ran through a portal
    /// that is not remembered. `act`: what the statement does, as far as its text was read.
    fn on_reply(
        &mut self,
        msg: &Message,
        server: &mut ServerSession,
        stmt: Option<Arc<SetStmt>>,
        act: Act,
    ) {
        match msg.tag {
            b'C' => {
                match command_tag(msg) {
                    b"SET" | b"RESET" => match stmt {
                        Some(stmt) if *stmt == SetStmt::Local => self.touched.mask(),
                        Some(stmt) if *stmt == SetStmt::TooMany => {
                            self.too_many = true;
                            self.lose_track(server);
                        }
                        Some(stmt) if *stmt == SetStmt::Unreadable => {
                            self.unreadable = true;
                            self.touched.mask();
                            server.mark_dirty();
                        }
                        Some(stmt) => {
                            self.touched.ran(&stmt);
                            self.unread_rollback = false;
                            if self.hold(stmt) {
                                return;
                            }
                            self.lose_track(server);
                        }
                        // Nothing says that the value is the client's to keep.
                        None if self.foreign => {
                            self.foreign_set = true;
                            server.mark_dirty();
                        }
                        None => {
                            self.touched.mask();
                            self.lose_track(server);
                        }
                    },
                    // Triggers put off until now may have run, and with `AND CHAIN` more may follow.
                    b"COMMIT" => {
                        self.mixed = true;
                        self.touched.committed();
                        self.unread_rollback = false;
                        self.commit(server);
                    }
                    b"ROLLBACK" => {
                        // A ROLLBACK TO SAVEPOINT has the same tag and leaves the block open.
                        let ends = matches!(act, Act::EndsFailedBlock | Act::Commits);
                        if ends || !self.savepoint {
                            self.touched.back_to_begin();
                        } else {
                            self.touched.back_to_savepoint();
                            self.unread_rollback = act != Act::RollsBackTo;
                        }
                        if self.savepoint {
                            self.lose_held(server);
                        }
                        self.roll_back(server);
                    }
                    b"SAVEPOINT" => {
                        self.savepoint = true;
                        self.touched.savepoint();
                    }
                    b"PREPARE TRANSACTION" => {
                        self.lose_held(server);
                        self.take_held();
                    }
                    b"DISCARD ALL" => {
                        self.client = self.startup.clone();
                        self.restored = true;
                        // Whatever was in doubt is no more, and nothing of before comes back.
                        self.before = None;
                        self.told_before = None;
                        self.touched.ran(&SetStmt::ResetAll);
                        self.touched.committed();
                        self.doubt = false;
                        self.unreadable = false;
                        self.foreign_set = false;
                        server.state = ParamState::default();
                        server.dirty = false;
                        // For the values it leaves.
                        self.take_held();
                        self.hold(Arc::new(SetStmt::ResetAll));
                        self.discarded = true;
                        return;
                    }
                    // It may have ended transactions, with the changes before it committed or rolled back.
                    b"CALL" | b"DO" => {
                        self.touched.mask();
                        self.lose_held(server);
                    }
                    b"BEGIN" | b"START TRANSACTION" => return,
                    b"RELEASE" | b"SHOW" => {}
                    _ => self.touched.mask(),
                }
                self.mixed = true;
                self.discarded = false;
            }
            // A portal that ran in part.
            b's' => {
                self.touched.mask();
                self.mixed = true;
                self.discarded = false;
            }
            b'E' => self.failed = true,
            b'Z' => {
                self.settle();
                if msg.payload.first() == Some(&b'I') {
                    // The transaction ended: an implicit one commits unless it failed.
                    if self.failed || self.unread_rollback {
                        self.touched.back_to_begin();
                    }
                    if self.failed {
                        self.roll_back(server);
                    } else {
                        self.commit(server);
                    }
                    self.savepoint = false;
                    self.unnamed = None;
                    self.unnamed_ours = false;
                    self.forget_portals();
                }
                self.failed = false;
                self.mixed = false;
                self.unread_rollback = false;
            }
            _ => {}
        }
    }

    fn commit(&mut self, server: &mut ServerSession) {
        self.settle();
        let discarded = self.discarded;
        let (held, too_many) = self.take_held();
        if too_many {
            // Not some of them.
            self.lose_track(server);
            return;
        }
        for (i, Held { stmt, gives }) in held.into_iter().enumerate() {
            let mut stmt = Arc::unwrap_or_clone(stmt);
            // A `SET` may name one half of it; the record needs both. If they are not known the server is asked.
            if let SetStmt::Set { name, value } = &mut stmt
                && name == "datestyle"
                && let Gives::Seen(seen) = &gives
                && let Some(whole) = seen.first().and_then(|(_, v)| e_literal(v))
            {
                *value = whole;
            }
            self.restored |= matches!(stmt, SetStmt::Reset { .. } | SetStmt::ResetAll);
            let mut next = self.client.clone();
            next.apply_over(&stmt, &self.startup);
            if !next.within_limits() {
                self.lose_track(server);
                continue;
            }
            self.set_record(next);
            server.state.apply(&stmt);
            match gives {
                Gives::Seen(values) => {
                    server
                        .due
                        .extend(values.into_iter().map(|(k, v)| (k, Some(v))));
                }
                Gives::Open | Gives::Unknown => {
                    if discarded && i == 0 {
                        server.mark_dirty();
                    } else if !self.reported_of(&stmt).is_empty() {
                        self.lose_track(server);
                    }
                }
            }
        }
    }
}

/// Whether `name`, in lower case, is among the parameters `reported`.
fn reports(reported: &BTreeMap<String, String>, name: &str) -> bool {
    reported.keys().any(|k| k.eq_ignore_ascii_case(name))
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
