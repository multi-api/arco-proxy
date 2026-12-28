//! Session parameters in transaction pooling.
//!
//! Clients of a pool take turns on its server connections, so a `SET` by one would leak to the next. Each client
//! session keeps its own [`ParamState`] (lower-cased name -> SQL text of the value), seeded from its startup
//! parameters; each server connection keeps a [`ServerSession`]: the state it was last brought to, and whether
//! something the proxy could not read changed it (`dirty`). At checkout the proxy sends [`ParamState::diff_sql`] of
//! the two as one simple query whose replies the client never sees. A dirty connection runs [`RESET_SESSION`] before
//! it goes back to its pool.
//!
//! # What is tracked
//!
//! [`classify`] reads a statement with the proxy's tokenizer and tracks it only when that proves it is one `SET` or
//! `RESET` whose name is made of `[a-z0-9_.]` and whose value is a comma-separated list of complete tokens: plain
//! string literals, identifiers, key words, numbers. The statement must be ASCII with no backslash, comment, dollar
//! quote or parameter, so it reads the same under every client encoding and every `standard_conforming_strings`, and
//! its value replayed after `SET name = ` cannot become a second statement or another setting. Anything else that
//! starts with `SET`/`RESET` is `Unreadable`: it runs, and the connection becomes dirty. Startup parameters are not
//! SQL: their values are turned into `E'...'` literals here, all ASCII.
//!
//! # When a change counts
//!
//! A `SET` or `RESET` is held from its CommandComplete until its transaction ends: applied to the client and the
//! connection when it commits (a `COMMIT` tag, or ReadyForQuery `I` ending an implicit transaction without error),
//! dropped when it rolls back. After a `ROLLBACK` in a block that had a savepoint the proxy cannot tell which changes
//! survived: the held changes are dropped and the connection is marked dirty.
//!
//! What a function changed (`set_config()`, a `SET` in its body) has no `SET` tag. If PostgreSQL reports the parameter
//! it is noticed all the same. The record of a connection goes with the values it reported when it was last known to
//! match ([`ServerSession`] keeps those that were reported anew since). A tracked statement moves that value to what is
//! reported by its ReadyForQuery, provided nothing but tracked statements and `BEGIN` ran since the one before; if
//! anything else did, or a statement was only prepared or bound, which can run a function too, what the statement gave is
//! not known, even if nothing was reported (a value that changes and changes back is not). A connection is marked dirty
//! if a value that is not known has been committed, or if, on its way back to its pool, a value last reported is not the
//! one that goes with the record. That comparison ([`ServerSession::compare`]) is made of every connection that goes
//! back, whoever ended its transaction: the client, or the proxy after the client had gone. So for each parameter
//! PostgreSQL reports, a connection that is not marked has the value that belongs to its record. In doubt it costs a
//! reset, and then the replay of what the next client has set; the client keeps what its tracked statements set. A
//! transaction without a report or a tracked statement costs nothing but noting that something ran.
//!
//! `DateStyle` is the one reported parameter whose new value can depend on the one before: a `SET` may name one half of
//! it. What a client's `SET` left is recorded whole, as reported; what it gave at login is set after a `RESET`, so that
//! the other half is the server's default, as in a session of its own.
//!
//! Not noticed: a parameter PostgreSQL does not report (`statement_timeout`, `role`, `search_path` before 18, ...). A value
//! that a function gives it stays on the connection for the next clients of the pool. And no reset undoes `seed`: the
//! generator of `random()` stays as a `SET seed` or `setseed()` left it.
//!
//! A procedure or `DO` block outside a transaction block can commit, or roll back, the statements before it in its batch
//! (up to PostgreSQL 17, in a pipeline). If changes are held then, or the batch fails with anything but tracked statements in
//! it, whether they count is not known, and the connection is marked.
//!
//! # What the client is told
//!
//! Client libraries base their quoting and decoding on the reported parameters (`standard_conforming_strings`,
//! `client_encoding`, ...). The session keeps the last value it told the client for each one: at login the set it
//! sends is taken from a connection already brought to the client's startup parameters, and while the client holds a
//! connection every reported value that differs from what it was told is sent to it, whether it changed through the
//! client's own statement, the replay, or an earlier client. So when the replies to the client's statements reach it,
//! what it was told is what is in force on the connection, with one exception, at the end of a transaction:
//!
//! A `RESET` (or `RESET ALL`, `DISCARD ALL`) of a parameter that the client gave at login puts the server's default in
//! force, up to the end of the transaction; from the next one on the login value is replayed. The client is told both, the
//! second ahead of the ReadyForQuery that ends the transaction: then what it was told is what will be in force on the
//! connection of its next transaction, not on the one it has just used.
//!
//! It is not known to it in time in one place: the first statement on a connection is written before the connection is
//! chosen, and the differences are sent ahead of its reply, not before it runs. So that statement may have been composed
//! for values no longer in force:
//! - after a `SET` that is `Unreadable`, or a change by a function: the connection was reset when that transaction ended,
//!   and the client learns with the reply to its next statement that the value is gone. If it was `client_encoding`, that
//!   statement was encoded for the lost one, and the server reads its text in the other; if it was
//!   `standard_conforming_strings`, the same goes for its literals;
//! - after the pool was pointed at another server, whose own values differ. A parameter that only the old server reported
//!   is not retracted. A client that logs in later is told values of the new server from the start.
//!
//! Nothing here logs or formats statement text or values: `Debug` shows names at most.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock};

use bytes::BytesMut;

use super::extended::{Replies, Request};
use super::statements::{self, ClientStatements, Lexer, MAX_NAME_BYTES, Tok, Token, split_cstr};
use crate::protocol::{Message, parameter_status, write_message};
use crate::server::IN_HOT_STANDBY;

/// Parameters one client session may hold. A `SET` beyond it is treated as `Unreadable`.
pub const MAX_PARAMS: usize = 256;
/// Bytes of names and values one client session may hold. A `SET` beyond it is treated as `Unreadable`.
pub const MAX_PARAM_BYTES: usize = 64 * 1024;
/// Changes held in one transaction, and at most [`MAX_PARAM_BYTES`] of names and values, those they were seen to give
/// included; as many are kept of one batch. Beyond either, what the transaction changes is not known.
const MAX_HELD: usize = 1024;
/// Portals of `SET`s remembered per session until the transaction ends, with at most [`MAX_PARAM_BYTES`] of their names and
/// statements. A `SET` run through another one counts as `Unreadable`.
const MAX_PORTALS: usize = 1024;
/// PostgreSQL cuts the name of a portal to this length. A longer one is not remembered.
const MAX_PORTAL_NAME: usize = 63;
/// Reported parameters that `RESET ALL` leaves alone.
const NOT_RESET: [&str; 3] = [IN_HOT_STANDBY, "is_superuser", "session_authorization"];

/// Run on a dirty connection before it goes back to its pool. `RESET ALL` leaves the session authorization and the
/// role alone, so they are reset too; the session authorization first, so that `RESET ALL` runs as the pool's own
/// user. Prepared statements are not touched.
pub(crate) const RESET_SESSION: &str = "RESET SESSION AUTHORIZATION; RESET ALL; RESET ROLE";
pub(crate) const PARAMS_REJECTED: &str = "could not apply session parameters";
pub(crate) const UNSUPPORTED_OPTIONS: &str =
    "only -c name=value and --name=value are supported in the options startup parameter";
const REPLICATION_UNSUPPORTED: &str = "the proxy does not support replication connections";
pub(crate) const UNSUPPORTED_PARAMETER: &str = "unsupported startup parameter";
const NOT_CARRIED: &str = "unsupported startup parameter: RESET does not undo role, session_authorization, seed and \
     transaction_*, so the proxy cannot carry them";

/// Parameters whose string values PostgreSQL quotes as identifiers in `SET` (`GUC_LIST_QUOTE`): a startup value is a
/// list and is replayed element by element.
const LIST_QUOTE: [&str; 4] = [
    "search_path",
    "temp_tablespaces",
    "local_preload_libraries",
    "session_preload_libraries",
];

/// What a statement does to the session's parameters. `Debug` shows no value.
#[derive(Clone, PartialEq, Eq)]
pub enum SetStmt {
    /// `name` lower-cased; `value` the SQL text of the value, safe to replay after `SET name = `.
    Set {
        name: String,
        value: String,
    },
    Reset {
        name: String,
    },
    ResetAll,
    /// `SET LOCAL` and settings that end with the transaction: nothing to track.
    Local,
    /// A `SET`/`RESET` the proxy cannot replay safely.
    Unreadable,
    /// One of a batch that has more than the proxy keeps: nothing its transaction set is known.
    TooMany,
}

impl SetStmt {
    /// Bytes of its name and value.
    fn len(&self) -> usize {
        match self {
            Self::Set { name, value } => name.len() + value.len(),
            Self::Reset { name } => name.len(),
            Self::ResetAll | Self::Local | Self::Unreadable | Self::TooMany => 0,
        }
    }

    /// Its record. There is one for all of a kind that has neither name nor value.
    fn record(self) -> Arc<Self> {
        static PLAIN: LazyLock<[Arc<SetStmt>; 4]> = LazyLock::new(|| {
            [
                SetStmt::ResetAll,
                SetStmt::Local,
                SetStmt::Unreadable,
                SetStmt::TooMany,
            ]
            .map(Arc::new)
        });
        let plain = PLAIN.iter().find(|s| ***s == self).cloned();
        plain.unwrap_or_else(|| Arc::new(self))
    }
}

impl fmt::Debug for SetStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set { name, .. } => f
                .debug_struct("Set")
                .field("name", name)
                .finish_non_exhaustive(),
            Self::Reset { name } => f.debug_struct("Reset").field("name", name).finish(),
            Self::ResetAll => f.write_str("ResetAll"),
            Self::Local => f.write_str("Local"),
            Self::Unreadable => f.write_str("Unreadable"),
            Self::TooMany => f.write_str("TooMany"),
        }
    }
}

/// What a statement does to the session's parameters: read once, and kept with the text of a stored one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Effect {
    /// If it is a `SET` or `RESET`.
    set: Option<Arc<SetStmt>>,
    /// Preparing or binding it may run a function.
    mixes: bool,
}

impl Effect {
    pub(crate) fn of(sql: &[u8]) -> Self {
        let set = classify_bytes(sql);
        Self {
            mixes: !tracks(set.as_ref()) && !is_begin(sql),
            set: set.map(SetStmt::record),
        }
    }

    /// Bytes it takes beyond its own size.
    pub(crate) fn cost(&self) -> usize {
        // The shared record and up to two strings, with what the allocator adds.
        let set = |s: &Arc<SetStmt>| size_of::<SetStmt>() + 3 * 32 + s.len();
        self.set.as_ref().map_or(0, set)
    }
}

/// Classifies one statement. `None`: not a `SET`/`RESET` statement.
pub fn classify(sql: &str) -> Option<SetStmt> {
    classify_bytes(sql.as_bytes())
}

/// [`classify`] for statement text as it comes off the wire.
pub(crate) fn classify_bytes(sql: &[u8]) -> Option<SetStmt> {
    let mut toks = Lexer::new(sql, false);
    let mut first = toks.next()?.ok()?;
    let commented = first.kind == Tok::Comment;
    while first.kind == Tok::Comment {
        first = toks.next()?.ok()?;
    }
    let is_set = first.is("set");
    if !is_set && !first.is("reset") {
        return None;
    }
    let plain = !commented && sql.is_ascii() && !sql.contains(&b'\\');
    let parsed = plain.then(|| {
        let rest = Rest::after(toks)?;
        if is_set { rest.set() } else { rest.reset() }
    });
    Some(parsed.flatten().unwrap_or(SetStmt::Unreadable))
}

enum Value {
    Default,
    Text(String),
}

/// The one rule for what the proxy carries from connection to connection, for SQL and startup parameters: a change to
/// `name`, or `Local` for the characteristics of the current transaction, which end with it, or `None` (unreadable) for
/// what `RESET ALL` does not undo: the role, the session authorization, and `seed`. For the last and the characteristics
/// `RESET` is an error since PostgreSQL 16, so a connection that was given one could not be brought back. A login that
/// asks for any of them is refused.
fn tracked(name: &str, value: Value) -> Option<SetStmt> {
    match name {
        "role" | "session_authorization" | "seed" => return None,
        // By name: `transaction_timeout` (PostgreSQL 17) is a setting of the session like any other.
        "transaction_isolation" | "transaction_read_only" | "transaction_deferrable" => {
            return Some(SetStmt::Local);
        }
        _ => {}
    }
    let name = name.to_string();
    Some(match value {
        Value::Default => SetStmt::Reset { name },
        Value::Text(value) => SetStmt::Set { name, value },
    })
}

/// What is left of a statement known to be ASCII, read token by token. Trailing semicolons are its end. Everything that
/// returns `None` (a comment, a second statement, text that does not lex or is not of the expected form) makes the
/// statement unreadable. It allocates only for a name and a value short enough to be tracked.
#[derive(Clone)]
struct Rest<'a> {
    /// `None` at the end.
    token: Option<Token<'a>>,
    after: Lexer<'a>,
}

impl<'a> Rest<'a> {
    fn after(lexer: Lexer<'a>) -> Option<Self> {
        let mut rest = Self {
            token: None,
            after: lexer,
        };
        rest.advance()?;
        Some(rest)
    }

    fn advance(&mut self) -> Option<()> {
        self.token = self.after.next().transpose().ok()?;
        match self.token.map(|t| t.kind) {
            Some(Tok::Comment) => None,
            Some(Tok::Semi) => {
                self.token = None;
                let ends = |t: Result<Token<'_>, _>| t.is_ok_and(|t| t.kind == Tok::Semi);
                self.after.all(ends).then_some(())
            }
            _ => Some(()),
        }
    }

    fn at_end(&self) -> bool {
        self.token.is_none()
    }

    /// Whether the next token is `word`; if so it is passed.
    fn takes(&mut self, word: &str) -> Option<bool> {
        let is = self.token.is_some_and(|t| t.is(word));
        if is {
            self.advance()?;
        }
        Some(is)
    }

    /// As [`Self::takes`], for one byte of punctuation.
    fn takes_punct(&mut self, p: u8) -> Option<bool> {
        let is = self
            .token
            .is_some_and(|t| t.kind == Tok::Other && t.text == [p]);
        if is {
            self.advance()?;
        }
        Some(is)
    }

    /// Whether `words`, separated by spaces, are all that is left.
    fn is_just(&self, words: &str) -> bool {
        let mut rest = self.clone();
        words.split(' ').all(|w| rest.takes(w) == Some(true)) && rest.at_end()
    }

    /// `Local`, if the rest is part of the same statement.
    fn local(mut self) -> Option<SetStmt> {
        while !self.at_end() {
            self.advance()?;
        }
        Some(SetStmt::Local)
    }

    /// `SET` statements.
    fn set(mut self) -> Option<SetStmt> {
        if self.takes("local")? {
            return self.local();
        }
        if self.takes("session")? {
            if self.takes("characteristics")? {
                return self.characteristics();
            }
            if self.takes("authorization")? {
                return None;
            }
        }
        let mut zone = self.clone();
        if zone.takes("time")? && zone.takes("zone")? {
            return zone.time_zone();
        }
        if self.takes("names")? {
            return self.names();
        }
        if self.takes("transaction")? || self.takes("constraints")? {
            return self.local();
        }
        let name = self.name()?;
        if !(self.takes("to")? || self.takes_punct(b'=')?) {
            return None;
        }
        if self.is_just("default") {
            return tracked(&name, Value::Default);
        }
        tracked(&name, self.value()?)
    }

    /// `RESET` statements.
    fn reset(mut self) -> Option<SetStmt> {
        if self.is_just("all") {
            return Some(SetStmt::ResetAll);
        }
        if self.is_just("time zone") {
            return tracked("timezone", Value::Default);
        }
        if self.is_just("transaction isolation level") {
            return Some(SetStmt::Local);
        }
        let name = self.name()?;
        if !self.at_end() {
            return None;
        }
        tracked(&name, Value::Default)
    }

    /// A parameter name: identifiers joined by dots, lower-cased, at most [`MAX_NAME_BYTES`].
    fn name(&mut self) -> Option<String> {
        let mut name = String::new();
        loop {
            let word = self.token.filter(|t| t.kind == Tok::Word)?.text;
            let plain = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
            if name.len() + word.len() > MAX_NAME_BYTES || !word.iter().all(plain) {
                return None;
            }
            name.push_str(std::str::from_utf8(word).ok()?);
            self.advance()?;
            if !self.takes_punct(b'.')? {
                name.make_ascii_lowercase();
                return Some(name);
            }
            name.push('.');
        }
    }

    /// Items separated by commas up to the end of the statement, at most [`MAX_PARAM_BYTES`].
    fn value(self) -> Option<Value> {
        let mut len = 0;
        self.clone().items(&mut |piece| len += piece.len())?;
        if len > MAX_PARAM_BYTES {
            return None;
        }
        let mut value = String::with_capacity(len);
        self.items(&mut |piece| value.push_str(piece))?;
        Some(Value::Text(value))
    }

    /// Hands out the text of [`Self::value`] in pieces.
    fn items(mut self, put: &mut dyn FnMut(&str)) -> Option<()> {
        loop {
            self.item(put)?;
            if self.at_end() {
                return Some(());
            }
            if !self.takes_punct(b',')? {
                return None;
            }
            put(", ");
        }
    }

    /// One complete value token: a plain string literal, a quoted identifier, a word, or a number with an optional
    /// sign.
    fn item(&mut self, put: &mut dyn FnMut(&str)) -> Option<()> {
        if self.takes_punct(b'-')? {
            put("-");
            return self.number(put);
        }
        if self.takes_punct(b'+')? {
            put("+");
            return self.number(put);
        }
        let token = self.token?;
        // The statement was checked to be ASCII.
        let text = std::str::from_utf8(token.text).ok()?;
        let plain = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        match token.kind {
            Tok::Word if text.bytes().all(plain) => {}
            Tok::Quoted => {}
            Tok::Other if statements::is_one_piece(token.text) => {}
            _ => return self.number(put),
        }
        put(text);
        self.advance()
    }

    fn number(&mut self, put: &mut dyn FnMut(&str)) -> Option<()> {
        let token = self.token.filter(|t| t.kind == Tok::Other)?;
        put(std::str::from_utf8(token.text)
            .ok()
            .filter(|t| is_number(t))?);
        self.advance()
    }

    /// Whether one token is left.
    fn is_last(&self) -> bool {
        let mut rest = self.clone();
        !rest.at_end() && rest.advance().is_some() && rest.at_end()
    }

    /// `SET TIME ZONE`: `LOCAL`, `DEFAULT`, or one string or identifier (not a number: as an interval of hours it
    /// means something else than the same text given to `timezone`).
    fn time_zone(self) -> Option<SetStmt> {
        if self.is_just("local") || self.is_just("default") {
            return tracked("timezone", Value::Default);
        }
        if !self.is_last() || self.token?.text[0].is_ascii_digit() {
            return None;
        }
        tracked("timezone", self.value()?)
    }

    /// `SET NAMES [ 'encoding' | DEFAULT ]`.
    fn names(self) -> Option<SetStmt> {
        if self.at_end() || self.is_just("default") {
            return tracked("client_encoding", Value::Default);
        }
        if !self.is_last() || !self.token?.text.starts_with(b"'") {
            return None;
        }
        tracked("client_encoding", self.value()?)
    }

    /// `SET SESSION CHARACTERISTICS AS TRANSACTION` with exactly one mode.
    fn characteristics(mut self) -> Option<SetStmt> {
        const ISOLATION: &str = "default_transaction_isolation";
        const READ_ONLY: &str = "default_transaction_read_only";
        const DEFERRABLE: &str = "default_transaction_deferrable";
        const MODES: [(&str, &str, &str); 8] = [
            ("isolation level serializable", ISOLATION, "'serializable'"),
            (
                "isolation level repeatable read",
                ISOLATION,
                "'repeatable read'",
            ),
            (
                "isolation level read committed",
                ISOLATION,
                "'read committed'",
            ),
            (
                "isolation level read uncommitted",
                ISOLATION,
                "'read uncommitted'",
            ),
            ("read only", READ_ONLY, "on"),
            ("read write", READ_ONLY, "off"),
            ("deferrable", DEFERRABLE, "on"),
            ("not deferrable", DEFERRABLE, "off"),
        ];
        if !(self.takes("as")? && self.takes("transaction")?) {
            return None;
        }
        let (_, name, value) = MODES.iter().find(|(words, ..)| self.is_just(words))?;
        tracked(name, Value::Text(value.to_string()))
    }
}

/// `digits` or `digits.digits`, the only numbers the proxy replays.
fn is_number(t: &str) -> bool {
    let (int, frac) = t.split_once('.').unwrap_or((t, ""));
    !int.is_empty()
        && int.bytes().all(|c| c.is_ascii_digit())
        && frac.bytes().all(|c| c.is_ascii_digit())
}

/// Session parameters: lower-cased name -> SQL text of the value. `Debug` shows only the count.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ParamState(BTreeMap<String, String>);

impl fmt::Debug for ParamState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParamState")
            .field("len", &self.0.len())
            .finish()
    }
}

impl ParamState {
    pub fn apply(&mut self, s: &SetStmt) {
        self.apply_over(s, &Self::default());
    }

    /// [`ParamState::apply`] where `RESET` returns to `base` (a client's startup parameters), as in PostgreSQL.
    pub(crate) fn apply_over(&mut self, s: &SetStmt, base: &ParamState) {
        match s {
            SetStmt::Set { name, value } => {
                self.0.insert(name.clone(), value.clone());
            }
            SetStmt::Reset { name } => match base.0.get(name) {
                Some(v) => {
                    self.0.insert(name.clone(), v.clone());
                }
                None => {
                    self.0.remove(name);
                }
            },
            SetStmt::ResetAll => *self = base.clone(),
            SetStmt::Local | SetStmt::Unreadable | SetStmt::TooMany => {}
        }
    }

    /// The SQL that brings a server connection in state `server` to this state: `SET a = ..; RESET b; ..`, or
    /// `None` when they are equal. `search_path` comes first, since other settings (`default_text_search_config`)
    /// are checked against it. Values are compared as text: the same value spelled differently (`'UTC'` and `UTC`)
    /// costs a replay.
    pub fn diff_sql(&self, server: &ParamState) -> Option<String> {
        let mut stmts: Vec<(&str, String)> = Vec::new();
        for (name, value) in &self.0 {
            match server.0.get(name) {
                Some(there) if there == value => {}
                // A value given at login may be one half of it: the other is the default, not what is there.
                Some(_) if name == "datestyle" => {
                    stmts.push((name, format!("RESET {name}; SET {name} = {value}")));
                }
                _ => stmts.push((name, format!("SET {name} = {value}"))),
            }
        }
        for name in server.0.keys() {
            if !self.0.contains_key(name) {
                stmts.push((name, format!("RESET {name}")));
            }
        }
        stmts.sort_by_key(|(name, _)| *name != "search_path");
        let sql: Vec<String> = stmts.into_iter().map(|(_, s)| s).collect();
        (!sql.is_empty()).then(|| sql.join("; "))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn within_limits(&self) -> bool {
        let bytes: usize = self.0.iter().map(|(k, v)| k.len() + v.len()).sum();
        self.0.len() <= MAX_PARAMS && bytes <= MAX_PARAM_BYTES
    }
}

/// What the proxy knows of one server connection's session parameters.
#[derive(Debug, Default)]
pub struct ServerSession {
    state: ParamState,
    /// Something the proxy could not track changed the parameters: [`RESET_SESSION`] before reuse.
    dirty: bool,
    /// The parameters reported since the connection was last known to match its record, each with the value that goes
    /// with the record (`None`: it was not reported before): the one before, or the one a committed statement was seen
    /// to give.
    due: BTreeMap<String, Option<String>>,
    /// A parameter was reported since then that is not readable as text.
    unreadable: bool,
}

impl ServerSession {
    pub fn state(&self) -> &ParamState {
        &self.state
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// After [`RESET_SESSION`]: the connection has its defaults, and reports them.
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// The server reported the parameter `name`; before, it had reported `before`.
    pub(crate) fn reported(&mut self, name: String, before: Option<String>) {
        // The role of the server is nothing a client changes.
        if name != IN_HOT_STANDBY {
            self.due.entry(name).or_insert(before);
        }
    }

    /// The server reported a parameter whose name or value is not text.
    pub(crate) fn reported_unreadable(&mut self) {
        self.unreadable = true;
    }

    /// To be called when the connection is in no transaction, with what it last reported: marks it unless that is what
    /// goes with the record. Every connection passes here on its way back to its pool, however its transaction ended.
    pub(crate) fn compare(&mut self, reported: &BTreeMap<String, String>) {
        let due = std::mem::take(&mut self.due);
        // The client may know of a parameter that only another server reports.
        let differs = |(name, value): (&String, &Option<String>)| {
            reported
                .get(name)
                .is_some_and(|now| Some(now) != value.as_ref())
        };
        self.dirty |= std::mem::take(&mut self.unreadable) || due.iter().any(differs);
    }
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
    unnamed: Option<Arc<SetStmt>>,
    /// The portals of a `SET` or `RESET`, and the bytes of their names and statements. However many share a statement, each
    /// counts it.
    portals: HashMap<Vec<u8>, Arc<SetStmt>>,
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
            unnamed: None,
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
    pub(crate) fn tag_batch(
        &mut self,
        reqs: &[Request],
        statements: &ClientStatements,
    ) -> Vec<Option<Arc<SetStmt>>> {
        let mut parsed: HashMap<&[u8], &Effect> = HashMap::new();
        let mut executes = Vec::new();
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
                    let Effect { set, mixes } = Effect::of(body.query());
                    self.mixed |= mixes;
                    begins = !mixes && set.is_none();
                    self.unnamed = set;
                }
                Request::Bind { stmt, msg } => {
                    let s = if stmt.is_empty() {
                        self.mixed |= !tracks(self.unnamed.as_deref()) && !begins;
                        self.unnamed.clone()
                    } else {
                        let effect = parsed.get(&stmt[..]).copied();
                        let effect = effect.or_else(|| statements.effect(stmt));
                        // The `Bind` of none is an error.
                        self.mixed |= effect.is_none_or(|e| e.mixes);
                        effect.and_then(|e| e.set.clone())
                    };
                    let portal = split_cstr(&msg.payload).map_or(&[][..], |(p, _)| p);
                    self.remember_portal(portal, s);
                }
                Request::Close {
                    kind: b'P', name, ..
                } => self.forget_portal(name),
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
                    executes.push(set);
                }
                _ => {}
            }
        }
        executes
    }

    /// `portal` was bound to a statement that does `stmt`.
    fn remember_portal(&mut self, portal: &[u8], stmt: Option<Arc<SetStmt>>) {
        self.forget_portal(portal);
        let Some(stmt) = stmt else { return };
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
        self.unnamed = None;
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
                    self.unnamed = None;
                    self.forget_portals();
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

/// `BEGIN` or `START TRANSACTION`.
fn is_begin(sql: &[u8]) -> bool {
    let first = Lexer::new(sql, false).next();
    matches!(first, Some(Ok(t)) if t.is("begin") || t.is("start"))
}

/// A `SET` or `RESET` the proxy can read: preparing and binding it runs nothing.
fn tracks(stmt: Option<&SetStmt>) -> bool {
    stmt.is_some_and(|s| *s != SetStmt::Unreadable)
}

fn command_tag(msg: &Message) -> &[u8] {
    msg.payload.strip_suffix(&[0]).unwrap_or(&msg.payload)
}

/// CommandComplete of a `SET` or `RESET`.
fn sets(msg: &Message) -> bool {
    msg.tag == b'C' && matches!(command_tag(msg), b"SET" | b"RESET")
}

/// Whether the startup parameter `replication` asks for an ordinary connection: PostgreSQL's spellings of "false".
fn declines_replication(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    v == "0"
        || (!v.is_empty() && ("false".starts_with(&v) || "no".starts_with(&v)))
        || (v.len() > 1 && "off".starts_with(&v))
}

/// The client's parameters from its startup packet: every pair but `user`, `database`, `replication`, `options` and
/// `_pq_.*`, after the pairs of `options` (later pairs win, as in PostgreSQL). `Err` is fixed text for FATAL 0A000.
pub(crate) fn startup_state(params: &[(String, String)]) -> Result<ParamState, &'static str> {
    if params
        .iter()
        .any(|(k, v)| k == "replication" && !declines_replication(v))
    {
        return Err(REPLICATION_UNSUPPORTED);
    }
    let mut pairs = Vec::new();
    for (_, v) in params.iter().filter(|(k, _)| k == "options") {
        pairs.extend(parse_options(v).ok_or(UNSUPPORTED_OPTIONS)?);
    }
    pairs.extend(
        params
            .iter()
            .filter(|(k, _)| {
                !matches!(k.as_str(), "user" | "database" | "replication" | "options")
                    && !k.starts_with("_pq_.")
            })
            .cloned(),
    );
    let mut state = ParamState::default();
    for (name, raw) in pairs {
        let name = name.to_ascii_lowercase();
        if !valid_name(&name) {
            return Err(UNSUPPORTED_PARAMETER);
        }
        let value = startup_literal(&name, &raw).ok_or(UNSUPPORTED_PARAMETER)?;
        match tracked(&name, Value::Text(value)) {
            Some(set @ SetStmt::Set { .. }) => state.apply(&set),
            _ => return Err(NOT_CARRIED),
        }
        if !state.within_limits() {
            return Err(UNSUPPORTED_PARAMETER);
        }
    }
    Ok(state)
}

/// Identifiers of `[a-z_][a-z0-9_]*` joined by single dots.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|part| {
            part.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

/// The `-c name=value` and `--name=value` pairs of an `options` startup parameter, split at white space with
/// backslash escapes as libpq writes them; dashes in names become underscores, as in PostgreSQL. `None` if it holds
/// anything else.
pub(crate) fn parse_options(options: &str) -> Option<Vec<(String, String)>> {
    let mut words = split_options(options).into_iter();
    let mut pairs = Vec::new();
    while let Some(w) = words.next() {
        let pair = if w == "-c" {
            words.next()?
        } else {
            w.strip_prefix("--")?.to_string()
        };
        let (name, value) = pair.split_once('=')?;
        if name.is_empty() {
            return None;
        }
        pairs.push((name.replace('-', "_"), value.to_string()));
    }
    Some(pairs)
}

fn split_options(options: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = options.chars();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            words.extend(word.take());
            continue;
        }
        let w = word.get_or_insert_with(String::new);
        if c == '\\' {
            w.extend(chars.next());
        } else {
            w.push(c);
        }
    }
    words.extend(word);
    words
}

/// The SQL text of a startup value, for `SET name = `. A list parameter ([`LIST_QUOTE`]) is split as PostgreSQL
/// splits it and each element becomes a literal. `None` if the value contains NUL or the list does not parse.
fn startup_literal(name: &str, raw: &str) -> Option<String> {
    if LIST_QUOTE.contains(&name) && !raw.trim().is_empty() {
        let elements = split_identifiers(raw)?;
        let literals = elements
            .iter()
            .map(|e| e_literal(e))
            .collect::<Option<Vec<_>>>()?;
        return Some(literals.join(", "));
    }
    e_literal(raw)
}

/// `E'...'` holding `raw`, in ASCII only: `'` doubled, `\` escaped, and anything outside printable ASCII as `\u`
/// or `\U` escapes. It reads the same under every client encoding and every `standard_conforming_strings`.
fn e_literal(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len() + 3);
    out.push_str("E'");
    for c in raw.chars() {
        match c {
            '\0' => return None,
            '\'' => out.push_str("''"),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            c if (c as u32) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08X}", c as u32);
            }
        }
    }
    out.push('\'');
    Some(out)
}

/// A comma-separated list of identifiers as PostgreSQL's `SplitIdentifierString` reads it: double quotes keep case
/// (`""` for a quote), unquoted names fold to lower case.
fn split_identifiers(raw: &str) -> Option<Vec<String>> {
    let b = raw.as_bytes();
    let skip_ws = |mut i: usize| {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut out = Vec::new();
    let mut i = skip_ws(0);
    loop {
        if b.get(i) == Some(&b'"') {
            let mut name = Vec::new();
            i += 1;
            loop {
                match b.get(i) {
                    None => return None,
                    Some(b'"') if b.get(i + 1) == Some(&b'"') => {
                        name.push(b'"');
                        i += 2;
                    }
                    Some(b'"') => {
                        i += 1;
                        break;
                    }
                    Some(&c) => {
                        name.push(c);
                        i += 1;
                    }
                }
            }
            if name.is_empty() {
                return None;
            }
            out.push(String::from_utf8(name).ok()?);
        } else {
            let start = i;
            while i < b.len() && b[i] != b',' && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i == start {
                return None;
            }
            out.push(raw[start..i].to_ascii_lowercase());
        }
        i = skip_ws(i);
        match b.get(i) {
            None => return Some(out),
            Some(b',') => i = skip_ws(i + 1),
            Some(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(name: &str, value: &str) -> Option<SetStmt> {
        Some(SetStmt::Set {
            name: name.into(),
            value: value.into(),
        })
    }

    fn reset(name: &str) -> Option<SetStmt> {
        Some(SetStmt::Reset { name: name.into() })
    }

    #[test]
    fn classify_forms() {
        let table: &[(&str, Option<SetStmt>)] = &[
            (
                "set search_path to \"public\"",
                set("search_path", "\"public\""),
            ),
            ("SET TIME ZONE 'UTC'", set("timezone", "'UTC'")),
            (
                "set session characteristics as transaction isolation level read committed",
                set("default_transaction_isolation", "'read committed'"),
            ),
            ("set local x = 1", Some(SetStmt::Local)),
            ("SET a = $1", Some(SetStmt::Unreadable)),
            ("select 1", None),
            (
                "SET statement_timeout = 1234",
                set("statement_timeout", "1234"),
            ),
            (
                "SET SESSION statement_timeout TO 1234;",
                set("statement_timeout", "1234"),
            ),
            (
                "  set Statement_Timeout=1234 ; ;",
                set("statement_timeout", "1234"),
            ),
            ("set names 'utf8'", set("client_encoding", "'utf8'")),
            ("SET NAMES", reset("client_encoding")),
            ("set names default", reset("client_encoding")),
            (
                "set application_name to 'laravel'",
                set("application_name", "'laravel'"),
            ),
            (
                "set synchronous_commit to 'off'",
                set("synchronous_commit", "'off'"),
            ),
            ("SET myapp.tenant_id = 42", set("myapp.tenant_id", "42")),
            (
                "SET search_path = a, \"B c\", 'd'",
                set("search_path", "a, \"B c\", 'd'"),
            ),
            (
                "SET extra_float_digits = -1",
                set("extra_float_digits", "-1"),
            ),
            ("SET geqo_seed = 0.5", set("geqo_seed", "0.5")),
            ("SET x TO DEFAULT", reset("x")),
            ("SET x = default", reset("x")),
            ("SET TIME ZONE LOCAL", reset("timezone")),
            ("set time zone default", reset("timezone")),
            ("SET TIME ZONE UTC", set("timezone", "UTC")),
            ("SET TIME ZONE -8", Some(SetStmt::Unreadable)),
            (
                "SET TIME ZONE INTERVAL '-08:00' HOUR TO MINUTE",
                Some(SetStmt::Unreadable),
            ),
            (
                "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
                set("default_transaction_read_only", "on"),
            ),
            (
                "set session characteristics as transaction not deferrable",
                set("default_transaction_deferrable", "off"),
            ),
            (
                "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY",
                Some(SetStmt::Unreadable),
            ),
            ("SET LOCAL statement_timeout = 5", Some(SetStmt::Local)),
            (
                "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
                Some(SetStmt::Local),
            ),
            ("SET CONSTRAINTS ALL DEFERRED", Some(SetStmt::Local)),
            ("SET transaction_read_only = on", Some(SetStmt::Local)),
            // Named like them, but settings of the session.
            (
                "SET transaction_timeout = '5s'",
                set("transaction_timeout", "'5s'"),
            ),
            ("RESET transaction_timeout", reset("transaction_timeout")),
            // It cannot be reset.
            ("SET seed = 0.5", Some(SetStmt::Unreadable)),
            ("RESET statement_timeout", reset("statement_timeout")),
            ("reset ALL;", Some(SetStmt::ResetAll)),
            ("RESET TIME ZONE", reset("timezone")),
            ("RESET TRANSACTION ISOLATION LEVEL", Some(SetStmt::Local)),
            // Role and session authorization are not undone by RESET ALL: never tracked.
            ("SET ROLE admin", Some(SetStmt::Unreadable)),
            ("SET role = 'admin'", Some(SetStmt::Unreadable)),
            ("RESET ROLE", Some(SetStmt::Unreadable)),
            ("SET SESSION AUTHORIZATION 'x'", Some(SetStmt::Unreadable)),
            ("RESET SESSION AUTHORIZATION", Some(SetStmt::Unreadable)),
            (
                "SET statement_timeout = 1; SELECT 1",
                Some(SetStmt::Unreadable),
            ),
            ("SET", Some(SetStmt::Unreadable)),
            ("SET x =", Some(SetStmt::Unreadable)),
            ("SET x y", Some(SetStmt::Unreadable)),
            ("SET \"quoted\" = 1", Some(SetStmt::Unreadable)),
            ("RESET", Some(SetStmt::Unreadable)),
            ("RESET a b", Some(SetStmt::Unreadable)),
            ("settings_table", None),
            ("UPDATE t SET a = 1", None),
            ("select 1; set x = 1", None),
            ("", None),
        ];
        for (sql, want) in table {
            assert_eq!(&classify(sql), want, "{sql}");
        }
    }

    /// PostgreSQL makes one value of the pieces, but there may be a comment between them.
    #[test]
    fn a_value_in_pieces_is_unreadable() {
        for sql in [
            "SET a = 'x'\n'y'",
            "SET a = 'x' -- c\n'y'",
            "SET TIME ZONE 'U'\n'TC'",
        ] {
            assert_eq!(classify(sql), Some(SetStmt::Unreadable), "{sql}");
        }
        let whole = "'x\n''y'";
        assert_eq!(classify(&format!("SET a = {whole}")), set("a", whole));
    }

    /// Text a client controls never becomes a second statement or another setting in the replayed SQL: each hostile
    /// input is either tracked with a value that is one complete token list, or `Unreadable`.
    #[test]
    fn hostile_values_are_unreadable_or_safe() {
        for sql in [
            "SET a = 'x'; DROP TABLE t",
            "SET a = 'x'; DROP TABLE t; --",
            "SET a = 'x''; DROP TABLE t; --'",
            "SET a = 'unterminated",
            "SET a = $$x$$",
            "SET a = $q$'; DROP TABLE t; $q$",
            "SET a = /* c */ 'x'",
            "SET a = 'x' -- c",
            "SET a = 'x' /* ; DROP TABLE t */",
            "/* c */ SET a = 1",
            "SET a = E'x\\'; DROP TABLE t; --'",
            "SET a = E'\\\\'",
            "SET a = 'x\\'; DROP TABLE t; --'",
            "SET a = 'x\\'",
            "SET a = U&'d\\0061t'",
            "SET a = B'0101'",
            "SET a = 'x' 'y'",
            "SET a = 'x'\n'y'",
            "SET a = 'x' -- c\n'y'",
            "SET a = 'x' || 'y'",
            "SET a = (1)",
            "SET a = 1, , 2",
            "SET a = 1,",
            "SET a = 'caf\u{e9}'",
            "SET a = \"x\"\"y\"; RESET ALL",
            "SET a.b; = 1",
            "SET a$b = 1",
            "SET a = b$c",
            "SET a = 1e5",
            "SET a = - - 1",
        ] {
            match classify(sql) {
                Some(SetStmt::Unreadable) => {}
                Some(SetStmt::Set { name, value }) => {
                    let replay = format!("SET {name} = {value}");
                    assert!(
                        is_single_set(&replay),
                        "{sql} became unsafe replay text {replay}"
                    );
                }
                other => panic!("{sql}: {other:?}"),
            }
        }
        // A doubled quote stays inside one literal: tracked, value intact.
        assert_eq!(
            classify("SET application_name = 'it''s; RESET ALL'"),
            set("application_name", "'it''s; RESET ALL'")
        );
        assert_eq!(classify("SET a = \"x\"\"y\""), set("a", "\"x\"\"y\""));
    }

    /// The replayed text lexes as exactly one `SET name = item, ...` with no comment and no second statement.
    fn is_single_set(sql: &str) -> bool {
        let lex = |backslash_quotes| -> Vec<Token<'_>> {
            Lexer::new(sql.as_bytes(), backslash_quotes)
                .map(|t| t.expect("lexes"))
                .collect()
        };
        let toks = lex(true);
        toks == lex(false)
            && !toks
                .iter()
                .any(|t| matches!(t.kind, Tok::Semi | Tok::Comment))
            && toks[0].is("set")
    }

    fn state(pairs: &[(&str, &str)]) -> ParamState {
        let mut s = ParamState::default();
        for (n, v) in pairs {
            s.apply(&SetStmt::Set {
                name: n.to_string(),
                value: v.to_string(),
            });
        }
        s
    }

    #[test]
    fn diff_is_none_when_equal() {
        assert_eq!(ParamState::default().diff_sql(&ParamState::default()), None);
        let a = state(&[("search_path", "\"public\""), ("timezone", "'UTC'")]);
        let b = state(&[("timezone", "'UTC'"), ("search_path", "\"public\"")]);
        assert_eq!(a.diff_sql(&b), None);
    }

    #[test]
    fn diff_sets_and_resets() {
        let client = state(&[("a", "1"), ("b", "'x'"), ("c", "3")]);
        let server = state(&[("b", "'y'"), ("c", "3"), ("d", "4")]);
        assert_eq!(
            client.diff_sql(&server).as_deref(),
            Some("SET a = 1; SET b = 'x'; RESET d")
        );
        assert_eq!(
            ParamState::default().diff_sql(&server).as_deref(),
            Some("RESET b; RESET c; RESET d")
        );
        let mut s = client.clone();
        s.apply(&SetStmt::Reset { name: "a".into() });
        s.apply(&SetStmt::Local);
        s.apply(&SetStmt::Unreadable);
        assert_eq!(s, state(&[("b", "'x'"), ("c", "3")]));
        s.apply(&SetStmt::ResetAll);
        assert_eq!(s, ParamState::default());
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn options_parser() {
        assert_eq!(
            parse_options("-c statement_timeout=5  --lock-timeout=1s -c search_path=a,b"),
            Some(pairs(&[
                ("statement_timeout", "5"),
                ("lock_timeout", "1s"),
                ("search_path", "a,b")
            ]))
        );
        // Backslash-escaped spaces, as libpq writes them; dashes in names become underscores.
        assert_eq!(
            parse_options(r"-c application_name=my\ app\\x --my-app.x=a=b"),
            Some(pairs(&[
                ("application_name", r"my app\x"),
                ("my_app.x", "a=b")
            ]))
        );
        assert_eq!(parse_options(""), Some(vec![]));
        assert_eq!(parse_options("  "), Some(vec![]));
        for bad in [
            "-c",
            "-c x",
            "-cx=1",
            "--x",
            "--=1",
            "-c =1",
            "x=1",
            "-x",
            "-c a=1 -P",
            "-c a=1 b=2",
        ] {
            assert_eq!(parse_options(bad), None, "{bad}");
        }
    }

    #[test]
    fn startup_parameters_become_ascii_literals() {
        let s = startup_state(&pairs(&[
            ("user", "u"),
            ("database", "d"),
            ("replication", "off"),
            ("_pq_.x", "1"),
            ("options", "-c statement_timeout=5 -c datestyle=SQL"),
            ("DateStyle", "ISO, MDY"),
            ("application_name", "it's \\ caf\u{e9} \u{1F600}"),
            ("search_path", "\"$user\", Public,\"My \"\"S\"\"\""),
        ]))
        .unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!(s.get("statement_timeout"), Some("E'5'"));
        // A later pair wins over the options string; names fold to lower case.
        assert_eq!(s.get("datestyle"), Some("E'ISO, MDY'"));
        assert_eq!(
            s.get("application_name"),
            Some(r"E'it''s \\ caf\u00E9 \U0001F600'")
        );
        assert_eq!(
            s.get("search_path"),
            Some("E'$user', E'public', E'My \"S\"'")
        );
        for v in s.0.values() {
            assert!(v.is_ascii());
        }
        assert_eq!(
            startup_literal("search_path", "a,,b"),
            None,
            "empty element"
        );
        assert_eq!(startup_literal("search_path", ""), Some("E''".into()));
        assert_eq!(e_literal("a\0b"), None);
        // Hostile values stay one literal, whatever standard_conforming_strings is.
        assert_eq!(
            e_literal("x'; DROP TABLE t; --"),
            Some("E'x''; DROP TABLE t; --'".into())
        );
        assert_eq!(e_literal(r"x\'"), Some(r"E'x\\'''".into()));

        assert_eq!(
            startup_state(&pairs(&[("options", "-P")])),
            Err(UNSUPPORTED_OPTIONS)
        );
        for bad in [
            "role",
            "session_authorization",
            "seed",
            "SEED",
            "transaction_isolation",
            "transaction_read_only",
            "transaction_deferrable",
        ] {
            for given in [(bad, "1"), ("options", &*format!("-c {bad}=1"))] {
                let state = startup_state(&pairs(&[given]));
                assert_eq!(state, Err(NOT_CARRIED), "{given:?}");
            }
        }
        for bad in ["a b", "x;y", "1x", "a..b", ""] {
            assert_eq!(
                startup_state(&pairs(&[(bad, "1")])),
                Err(UNSUPPORTED_PARAMETER),
                "{bad}"
            );
        }
        let many: Vec<(String, String)> = (0..=MAX_PARAMS)
            .map(|i| (format!("x.p{i}"), "1".into()))
            .collect();
        assert_eq!(startup_state(&many), Err(UNSUPPORTED_PARAMETER));
    }

    fn cc(tag: &str) -> Message {
        let mut p = tag.as_bytes().to_vec();
        p.push(0);
        Message {
            tag: b'C',
            payload: p.into(),
        }
    }

    fn err() -> Message {
        Message {
            tag: b'E',
            payload: bytes::Bytes::from_static(b"SERROR\0C22012\0Mx\0\0"),
        }
    }

    fn rfq(status: u8) -> Message {
        Message {
            tag: b'Z',
            payload: vec![status].into(),
        }
    }

    fn timeout(v: &str) -> SetStmt {
        SetStmt::Set {
            name: "statement_timeout".into(),
            value: v.into(),
        }
    }

    /// What a connection does with a message of its server, of whose values `reported` is what it last said.
    fn arrives(m: &Message, srv: &mut ServerSession, reported: &mut BTreeMap<String, String>) {
        if m.tag != b'S' {
            return;
        }
        let mut parts = m.payload.split(|b| *b == 0).map(std::str::from_utf8);
        match (parts.next().unwrap(), parts.next().unwrap()) {
            (Ok(name), Ok(value)) => {
                let before = reported.insert(name.into(), value.into());
                srv.reported(name.into(), before);
            }
            _ => srv.reported_unreadable(),
        }
    }

    /// Feeds a simple Query `sql` and its replies.
    fn run(p: &mut SessionParams, server: &mut ServerSession, sql: &str, replies: &[Message]) {
        p.start_query(sql.as_bytes());
        for m in replies {
            p.on_query_reply(m, server);
        }
    }

    /// Only what stays changed after a transaction and was not tracked costs a reset.
    #[test]
    fn a_reported_change_nobody_tracked_marks_the_connection() {
        let status = |value: &str| Message {
            tag: b'S',
            payload: format!("TimeZone\0{value}\0").into_bytes().into(),
        };
        let mut p = SessionParams::new(ParamState::default());
        p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
        let mut srv = ServerSession::default();
        let mut reported = BTreeMap::from([("TimeZone".to_string(), "UTC".to_string())]);
        let mut step = |sql: &str, replies: &[Message]| {
            p.start_query(sql.as_bytes());
            for m in replies {
                arrives(m, &mut srv, &mut reported);
                p.on_query_reply(m, &mut srv);
                if m.tag == b'S' {
                    p.relay_status(m, &mut BytesMut::new());
                }
            }
            if replies.last().unwrap().payload[..] == b"I"[..] {
                srv.compare(&reported);
            }
            let dirty = srv.is_dirty();
            srv.dirty = false;
            dirty
        };
        let (idle, open) = (rfq(b'I'), rfq(b'T'));
        // Tracked, whichever name the statement gives it.
        for (sql, tag, value) in [
            ("set timezone = 'Asia/Tokyo'", "SET", "Asia/Tokyo"),
            ("set time zone 'Europe/Rome'", "SET", "Europe/Rome"),
            ("reset timezone", "RESET", "UTC"),
            ("set TimeZone to 'Asia/Tokyo'", "SET", "Asia/Tokyo"),
            ("reset all", "RESET", "UTC"),
            ("set TimeZone to 'Asia/Tokyo'", "SET", "Asia/Tokyo"),
            ("discard all", "DISCARD ALL", "UTC"),
        ] {
            assert!(!step(sql, &[cc(tag), status(value), idle.clone()]), "{sql}");
        }
        // Undone by the end of the transaction.
        assert!(!step("begin", &[cc("BEGIN"), open.clone()]));
        let local = [cc("SET"), status("Asia/Tokyo"), open.clone()];
        assert!(!step("set local timezone = 'Asia/Tokyo'", &local));
        assert!(!step(
            "commit",
            &[cc("COMMIT"), status("UTC"), idle.clone()]
        ));
        // By a function, at once and in a block.
        let call = "select set_config('timezone', 'Asia/Tokyo', false)";
        assert!(step(
            call,
            &[cc("SELECT 1"), status("Asia/Tokyo"), idle.clone()]
        ));
        assert!(!step("begin", &[cc("BEGIN"), open.clone()]));
        assert!(!step(call, &[cc("SELECT 1"), status("UTC"), open]));
        assert!(step("commit", &[cc("COMMIT"), idle.clone()]));
        assert!(!step("select 1", &[cc("SELECT 1"), idle]));
    }

    /// The value a tracked statement gives is known only from a ReadyForQuery before which nothing else ran.
    #[test]
    fn a_tracked_statement_vouches_only_for_what_it_was_seen_to_give() {
        let status = |name: &str, value: &str| Message {
            tag: b'S',
            payload: format!("{name}\0{value}\0").into_bytes().into(),
        };
        let tz = |value: &str| status("TimeZone", value);
        // Each inner list ends with a ReadyForQuery; whether the connection is to be reset at the end.
        let dirty = |cycles: &[(&str, &[Message])]| {
            let mut p = SessionParams::new(ParamState::default());
            let login = pairs(&[("TimeZone", "UTC"), ("is_superuser", "off")]);
            p.told_at_login(&login);
            let mut reported = login.into_iter().collect();
            let mut srv = ServerSession::default();
            for (sql, replies) in cycles {
                p.start_query(sql.as_bytes());
                for m in *replies {
                    arrives(m, &mut srv, &mut reported);
                    p.on_query_reply(m, &mut srv);
                    if m.tag == b'S' {
                        p.relay_status(m, &mut BytesMut::new());
                    }
                }
            }
            srv.compare(&reported);
            assert!(p.held.is_empty() && srv.due.is_empty() && !p.mixed);
            srv.is_dirty()
        };
        let (idle, open) = (rfq(b'I'), rfq(b'T'));
        let begin: (&str, &[Message]) = ("begin", &[cc("BEGIN"), open.clone()]);
        let set: (&str, &[Message]) = (
            "set timezone = 'Asia/Tokyo'",
            &[cc("SET"), tz("Asia/Tokyo"), open.clone()],
        );
        let commit: (&str, &[Message]) = ("commit", &[cc("COMMIT"), idle.clone()]);
        let chain: (&str, &[Message]) = ("commit and chain", &[cc("COMMIT"), open.clone()]);

        assert!(!dirty(&[begin, set, commit]));
        assert!(!dirty(&[begin, set, chain, commit]));
        assert!(!dirty(&[
            begin,
            set,
            ("select 1", &[cc("SELECT 1"), open.clone()]),
            commit
        ]));
        // Undone, and reported so.
        let rollback: (&str, &[Message]) = ("rollback", &[cc("ROLLBACK"), tz("UTC"), idle.clone()]);
        assert!(!dirty(&[begin, set, rollback]));

        let call: (&str, &[Message]) = (
            "select f()",
            &[cc("SELECT 1"), tz("Europe/Rome"), open.clone()],
        );
        assert!(dirty(&[begin, set, call, commit]));
        assert!(dirty(&[begin, set, chain, call, commit]));
        // Set back by the client itself.
        assert!(!dirty(&[begin, call, set, commit]));
        // Along with something else, whether or not that changed it: a report, or none, does not tell.
        assert!(dirty(&[(
            set.0,
            &[cc("SET"), cc("SELECT 1"), idle.clone()]
        )]));
        // But one that is never reported leaves nothing to compare.
        let other = "set statement_timeout = 1";
        assert!(!dirty(&[(
            other,
            &[cc("SET"), cc("SELECT 1"), idle.clone()]
        )]));
        // `RESET ALL` does not reset who the user is.
        let user: (&str, &[Message]) = (
            "select f()",
            &[cc("SELECT 1"), status("is_superuser", "on"), open.clone()],
        );
        assert!(dirty(&[
            begin,
            user,
            ("reset all", &[cc("RESET"), open.clone()]),
            commit
        ]));
        assert!(dirty(&[(
            "discard all",
            &[
                cc("DISCARD ALL"),
                cc("SELECT 1"),
                tz("Europe/Rome"),
                idle.clone()
            ]
        )]));
        // A value that is not text.
        let bytes = Message {
            tag: b'S',
            payload: b"TimeZone\0\xff\0".to_vec().into(),
        };
        assert!(dirty(&[("select f()", &[cc("SELECT 1"), bytes, idle])]));
    }

    #[test]
    fn changes_count_when_their_transaction_commits() {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 1",
            &[cc("SET"), rfq(b'I')],
        );
        assert_eq!(p.client.get("statement_timeout"), Some("1"));
        assert_eq!(srv.state(), &p.client);

        // Held in a block until COMMIT.
        run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 2",
            &[cc("SET"), rfq(b'T')],
        );
        assert_eq!(p.client.get("statement_timeout"), Some("1"));
        run(&mut p, &mut srv, "COMMIT", &[cc("COMMIT"), rfq(b'I')]);
        assert_eq!(p.client.get("statement_timeout"), Some("2"));

        // Dropped on ROLLBACK, and on a COMMIT of a failed block (tag ROLLBACK).
        for end in ["ROLLBACK", "COMMIT"] {
            run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
            run(
                &mut p,
                &mut srv,
                "set statement_timeout = 3",
                &[cc("SET"), rfq(b'T')],
            );
            run(&mut p, &mut srv, "select 1/0", &[err(), rfq(b'E')]);
            run(&mut p, &mut srv, end, &[cc("ROLLBACK"), rfq(b'I')]);
            assert_eq!(p.client.get("statement_timeout"), Some("2"), "{end}");
        }
        assert_eq!(srv.state(), &p.client);
        assert!(!srv.is_dirty());

        // A SET whose text the proxy does not know is unreadable.
        p.on_batch_reply(&cc("SET"), &mut srv, &Replies::default());
        assert!(srv.is_dirty());
        p.on_query_reply(&rfq(b'I'), &mut srv);
        srv.clear();
        // An implicit transaction that fails after the SET undoes it.
        p.hold(Arc::new(timeout("4")));
        p.on_query_reply(&err(), &mut srv);
        p.on_query_reply(&rfq(b'I'), &mut srv);
        assert_eq!(p.client.get("statement_timeout"), Some("2"));

        // SET LOCAL is ignored; a multi-statement query is unreadable.
        run(
            &mut p,
            &mut srv,
            "set local statement_timeout = 5",
            &[cc("SET"), rfq(b'I')],
        );
        assert!(!srv.is_dirty());
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 6; select 1",
            &[cc("SET"), cc("SELECT 1"), rfq(b'I')],
        );
        assert!(srv.is_dirty());
        assert_eq!(p.client.get("statement_timeout"), Some("2"));
    }

    #[test]
    fn search_path_is_the_effective_value() {
        let startup = state(&[("search_path", "E'app'")]);
        let mut p = SessionParams::new(startup);
        let mut srv = ServerSession::default();
        assert_eq!(p.search_path(), Some("E'app'"), "from the startup packet");
        run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
        run(
            &mut p,
            &mut srv,
            "set search_path = a",
            &[cc("SET"), rfq(b'T')],
        );
        assert_eq!(p.search_path(), Some("a"), "held inside the transaction");
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 1",
            &[cc("SET"), rfq(b'T')],
        );
        assert_eq!(p.search_path(), Some("a"), "other settings do not count");
        run(
            &mut p,
            &mut srv,
            "reset search_path",
            &[cc("RESET"), rfq(b'T')],
        );
        assert_eq!(
            p.search_path(),
            Some("E'app'"),
            "RESET returns to the startup value"
        );
        run(
            &mut p,
            &mut srv,
            "set search_path = b",
            &[cc("SET"), rfq(b'T')],
        );
        run(&mut p, &mut srv, "ROLLBACK", &[cc("ROLLBACK"), rfq(b'I')]);
        assert_eq!(p.search_path(), Some("E'app'"), "rolled back");
        run(
            &mut p,
            &mut srv,
            "set search_path = c",
            &[cc("SET"), rfq(b'I')],
        );
        assert_eq!(p.search_path(), Some("c"), "committed");
        run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
        run(&mut p, &mut srv, "RESET ALL", &[cc("RESET"), rfq(b'T')]);
        assert_eq!(p.search_path(), Some("E'app'"), "RESET ALL held");
        assert_eq!(
            SessionParams::new(ParamState::default()).search_path(),
            None
        );
    }

    #[test]
    fn rollback_after_a_savepoint_marks_dirty() {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
        run(
            &mut p,
            &mut srv,
            "SAVEPOINT s",
            &[cc("SAVEPOINT"), rfq(b'T')],
        );
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 1",
            &[cc("SET"), rfq(b'T')],
        );
        run(
            &mut p,
            &mut srv,
            "ROLLBACK TO s",
            &[cc("ROLLBACK"), rfq(b'T')],
        );
        assert!(srv.is_dirty());
        run(
            &mut p,
            &mut srv,
            "set lock_timeout = 2",
            &[cc("SET"), rfq(b'T')],
        );
        run(&mut p, &mut srv, "COMMIT", &[cc("COMMIT"), rfq(b'I')]);
        assert_eq!(p.client.get("statement_timeout"), None);
        assert_eq!(p.client.get("lock_timeout"), Some("2"));
        // The next block starts without the savepoint.
        srv.clear();
        run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
        run(
            &mut p,
            &mut srv,
            "set lock_timeout = 3",
            &[cc("SET"), rfq(b'T')],
        );
        run(&mut p, &mut srv, "ROLLBACK", &[cc("ROLLBACK"), rfq(b'I')]);
        assert!(!srv.is_dirty());
    }

    #[test]
    fn reset_returns_to_startup_values_and_discard_all_clears() {
        let startup = startup_state(&pairs(&[("application_name", "app")])).unwrap();
        let mut p = SessionParams::new(startup.clone());
        let mut srv = ServerSession::default();
        assert_eq!(
            p.diff_sql(&srv).as_deref(),
            Some("SET application_name = E'app'")
        );
        p.replayed(&mut srv);
        assert_eq!(p.diff_sql(&srv), None);
        run(
            &mut p,
            &mut srv,
            "set application_name = 'x'",
            &[cc("SET"), rfq(b'I')],
        );
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 1",
            &[cc("SET"), rfq(b'I')],
        );
        run(
            &mut p,
            &mut srv,
            "RESET application_name",
            &[cc("RESET"), rfq(b'I')],
        );
        assert_eq!(p.client.get("application_name"), Some("E'app'"));
        assert_eq!(srv.state().get("application_name"), None, "server default");
        run(&mut p, &mut srv, "RESET ALL", &[cc("RESET"), rfq(b'I')]);
        assert_eq!(p.client, startup);
        assert!(srv.state().is_empty());
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 1",
            &[cc("SET"), rfq(b'I')],
        );
        srv.mark_dirty();
        run(
            &mut p,
            &mut srv,
            "DISCARD ALL",
            &[cc("DISCARD ALL"), rfq(b'I')],
        );
        assert_eq!(p.client, startup);
        assert!(srv.state().is_empty() && !srv.is_dirty());
    }

    #[test]
    fn limits_make_a_set_unreadable() {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        for i in 0..MAX_PARAMS {
            run(
                &mut p,
                &mut srv,
                &format!("set x.p{i} = 1"),
                &[cc("SET"), rfq(b'I')],
            );
        }
        assert!(!srv.is_dirty());
        run(
            &mut p,
            &mut srv,
            "set x.one_more = 1",
            &[cc("SET"), rfq(b'I')],
        );
        assert!(srv.is_dirty());
        assert_eq!(p.client.len(), MAX_PARAMS);
        // Replacing a value keeps the count; a value too large does not fit.
        srv.clear();
        let big = format!("set x.p0 = '{}'", "v".repeat(MAX_PARAM_BYTES));
        run(&mut p, &mut srv, &big, &[cc("SET"), rfq(b'I')]);
        assert!(srv.is_dirty());
        assert_eq!(p.client.get("x.p0"), Some("1"));
    }

    #[test]
    fn executes_are_tagged_from_the_parse_behind_their_portal() {
        use crate::session::extended::decode;
        use crate::session::statements::{ParseBody, StatementKey};
        let key = StatementKey::from_bytes([1; 32]);
        let msg = |tag: u8, payload: Vec<u8>| Message {
            tag,
            payload: payload.into(),
        };
        let parse = |name: &str, sql: &str| {
            let mut v = format!("{name}\0{sql}\0").into_bytes();
            v.extend_from_slice(&[0, 0]);
            msg(b'P', v)
        };
        let bind = |portal: &str, stmt: &str| {
            let mut v = format!("{portal}\0{stmt}\0").into_bytes();
            v.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            msg(b'B', v)
        };
        let exec = |portal: &str| {
            let mut v = format!("{portal}\0").into_bytes();
            v.extend_from_slice(&[0, 0, 0, 0]);
            msg(b'E', v)
        };
        let mut statements = ClientStatements::new();
        let body = ParseBody::decode(&parse("old", "set lock_timeout = 1").payload, &key, None)
            .unwrap()
            .1;
        statements.insert(b"old", body);
        let reqs: Vec<Request> = [
            parse("", "set statement_timeout = 1"),
            bind("", ""),
            exec(""),
            parse("s1", "select 1"),
            bind("p", "s1"),
            bind("", "old"),
            exec("p"),
            exec(""),
            exec("nope"),
        ]
        .into_iter()
        .map(|m| decode(m, &key, None).unwrap())
        .collect();
        let mut p = SessionParams::new(ParamState::default());
        let lock = SetStmt::Set {
            name: "lock_timeout".into(),
            value: "1".into(),
        };
        assert_eq!(
            p.tag_batch(&reqs, &statements),
            [Some(timeout("1")), None, Some(lock), None].map(|s| s.map(Arc::new))
        );
        // The unnamed statement carries over to the next batch.
        let next: Vec<Request> = [bind("", ""), exec("")]
            .into_iter()
            .map(|m| decode(m, &key, None).unwrap())
            .collect();
        assert_eq!(
            p.tag_batch(&next, &statements),
            [Some(Arc::new(timeout("1")))]
        );
    }

    /// Whatever statements they come from: the reply slots hold them until the batch is answered, while the statements may
    /// be refused or forgotten meanwhile.
    #[test]
    fn a_batch_keeps_no_more_of_its_sets_than_a_transaction() {
        use crate::session::extended::decode;
        use crate::session::statements::{ParseBody, StatementKey};
        let key = StatementKey::from_bytes([1; 32]);
        let message = |tag, parts: &[&[u8]]| Message {
            tag,
            payload: parts.concat().into(),
        };
        let parse = |name: &str, sql: &str| {
            message(b'P', &[name.as_bytes(), b"\0", sql.as_bytes(), &[0; 3]])
        };
        let run = |name: &str| {
            [
                message(b'B', &[b"\0", name.as_bytes(), &[0; 7]]),
                message(b'E', &[&[0; 5]]),
            ]
        };
        let long = "v".repeat(MAX_PARAM_BYTES / 4);
        // How many of a batch are known: four values do not fit with their names.
        for (value, many, known) in [(&*long, 8, 3), ("v", MAX_HELD + 8, MAX_HELD)] {
            let sql = |i: usize| format!("set x.p{i} = '{value}'");
            let mut stored = ClientStatements::new();
            for i in 0..many {
                let name = format!("s{i}");
                let body = ParseBody::decode(&parse(&name, &sql(i)).payload, &key, None);
                stored.insert(name.as_bytes(), body.unwrap().1);
            }
            let each = |f: &dyn Fn(usize) -> Vec<Message>| (0..many).flat_map(f).collect();
            let batches: [(&str, Vec<Message>); 4] = [
                (
                    "unnamed",
                    each(&|i| [&[parse("", &sql(i))], &run("")[..]].concat()),
                ),
                (
                    "new",
                    each(&|i| {
                        let name = format!("n{i}");
                        [&[parse(&name, &sql(i))], &run(&name)[..]].concat()
                    }),
                ),
                (
                    "a name in use",
                    each(&|i| [&[parse("s0", &sql(i))], &run("s0")[..]].concat()),
                ),
                ("stored", each(&|i| run(&format!("s{i}")).to_vec())),
            ];
            for (kind, batch) in batches {
                let reqs: Vec<Request> = batch
                    .into_iter()
                    .map(|m| decode(m, &key, None).unwrap())
                    .collect();
                let mut p = SessionParams::new(ParamState::default());
                let sets = p.tag_batch(&reqs, &stored);
                assert_eq!(sets.len(), many);
                let unknown = Some(Arc::new(SetStmt::TooMany));
                let first = sets.iter().take_while(|s| **s != unknown).count();
                assert_eq!(first, known, "{kind}");
                assert!(sets[first..].iter().all(|s| *s == unknown), "{kind}");
            }
        }
    }

    /// Runs `sql` in one extended-protocol batch that ends with Sync, each from the unnamed statement or, if `named`, one of
    /// its own. The server answers all of them, reports `status` before ReadyForQuery, and is idle.
    fn run_batch(
        p: &mut SessionParams,
        server: &mut ServerSession,
        named: bool,
        sql: &[String],
        status: &[Message],
    ) {
        use crate::session::extended::{decode, plan};
        use crate::session::statements::{ServerStatements, StatementKey};
        let key = StatementKey::from_bytes([1; 32]);
        let message = |tag, parts: &[&[u8]]| Message {
            tag,
            payload: parts.concat().into(),
        };
        let mut reqs = Vec::new();
        for (i, sql) in sql.iter().enumerate() {
            let name = if named {
                format!("s{i}")
            } else {
                String::new()
            };
            let name = name.as_bytes();
            reqs.extend([
                message(b'P', &[name, b"\0", sql.as_bytes(), &[0; 3]]),
                message(b'B', &[b"\0", name, &[0; 7]]),
                message(b'E', &[&[0; 5]]),
            ]);
        }
        reqs.push(message(b'S', &[]));
        let reqs: Vec<Request> = reqs
            .into_iter()
            .map(|m| decode(m, &key, None).unwrap())
            .collect();
        let mut client = ClientStatements::new();
        let mut prepared = ServerStatements::new(sql.len());
        let sets = p.tag_batch(&reqs, &client);
        let mut plan = plan(&reqs, &mut client, &mut prepared, false, false);
        plan.tag_executes(sets);
        let mut replies = Replies::default();
        replies.push(plan.slots);
        let mut answer = |m: Message| {
            p.on_batch_reply(&m, server, &replies);
            let out = &mut BytesMut::new();
            let event = replies.on_server(&m, out, &mut client, &mut prepared);
            assert!(event.is_ok());
        };
        for sql in sql {
            answer(message(b'1', &[]));
            answer(message(b'2', &[]));
            let first = sql.split(' ').next().unwrap();
            answer(cc(&first.to_uppercase()));
        }
        status.iter().cloned().for_each(&mut answer);
        answer(rfq(b'I'));
        assert!(replies.is_empty());
    }

    /// As with simple queries: not with the first of them, whose last word may have been a `RESET` that is not known.
    #[test]
    fn too_many_changes_in_a_batch_are_unknown() {
        let status = |value: &str| Message {
            tag: b'S',
            payload: format!("TimeZone\0{value}\0").into_bytes().into(),
        };
        let big = "v".repeat(MAX_PARAM_BYTES / 4);
        let many = (0..=MAX_HELD).map(|i| format!("set x.a = {i}"));
        let long = (0..5).map(|i| format!("set x.a = '{big}{i}'"));
        for named in [false, true] {
            for changes in [many.clone().collect::<Vec<_>>(), long.clone().collect()] {
                let mut p = SessionParams::new(state(&[("timezone", "E'UTC'")]));
                p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
                let mut srv = ServerSession::default();
                run_batch(&mut p, &mut srv, named, &["set x.a = 0".into()], &[]);
                assert!(!srv.is_dirty());
                let mut batch = vec!["set timezone = 'Asia/Tokyo'".to_string()];
                batch.extend(changes);
                batch.push("reset x.a".into());
                p.relay_status(&status("Asia/Tokyo"), &mut BytesMut::new());
                run_batch(&mut p, &mut srv, named, &batch, &[]);
                assert!(srv.is_dirty());
                assert_eq!(p.client.get("x.a"), Some("0"), "named: {named}");
                assert_eq!(p.client.get("timezone"), Some("E'UTC'"));
                let mut told = BytesMut::new();
                p.tell_restored(&mut told);
                assert_eq!(told, parameter_status("TimeZone", "UTC"));
                // The next transaction starts afresh.
                srv.clear();
                run_batch(&mut p, &mut srv, named, &["set x.a = 5".into()], &[]);
                assert!(!srv.is_dirty());
                assert_eq!(p.client.get("x.a"), Some("5"));
            }
        }
    }

    /// Of a transaction before the one that has too many, everything counts.
    #[test]
    fn too_many_changes_in_a_batch_leave_what_was_committed_before() {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        let mut batch = ["begin", "set x.a = 1", "commit", "begin"]
            .map(String::from)
            .to_vec();
        batch.extend((0..=MAX_HELD).map(|_| "set x.a = 2".to_string()));
        batch.push("commit".into());
        run_batch(&mut p, &mut srv, false, &batch, &[]);
        assert!(srv.is_dirty());
        assert_eq!(p.client.get("x.a"), Some("1"));
    }

    /// `SET LOCAL` leaves nothing to hold, so it takes no room from what does.
    #[test]
    fn many_local_changes_in_a_batch_cost_nothing() {
        for named in [false, true] {
            let mut p = SessionParams::new(ParamState::default());
            let mut srv = ServerSession::default();
            let mut batch = vec!["begin".to_string()];
            for i in 0..1100 {
                batch.push(format!("set local x.tenant = {i}"));
                batch.push(format!("insert into t values ({i})"));
            }
            batch.extend(["set x.a = 'v'", "commit"].map(String::from));
            run_batch(&mut p, &mut srv, named, &batch, &[]);
            assert!(!srv.is_dirty(), "named: {named}");
            assert_eq!(p.client.get("x.a"), Some("'v'"));
        }
    }

    /// PostgreSQL cuts the names of portals, so a long one can be another name of a short one.
    #[test]
    fn a_portal_with_a_long_name_is_not_known() {
        use crate::session::extended::decode;
        use crate::session::statements::StatementKey;
        let key = StatementKey::from_bytes([1; 32]);
        let message = |tag, parts: &[&[u8]]| Message {
            tag,
            payload: parts.concat().into(),
        };
        let bind = |portal: &str, stmt: &str| {
            message(b'B', &[portal.as_bytes(), b"\0", stmt.as_bytes(), &[0; 7]])
        };
        let parse = |sql: &str| message(b'P', &[b"\0", sql.as_bytes(), &[0; 3]]);
        let exec = |portal: &str| message(b'E', &[portal.as_bytes(), &[0; 5]]);
        let close = |portal: &str| message(b'C', &[b"P", portal.as_bytes(), b"\0"]);
        let (cut, long) = ("p".repeat(63), "p".repeat(64));
        let mut p = SessionParams::new(ParamState::default());
        let mut tag = |messages: Vec<Message>| {
            let reqs: Vec<Request> = messages
                .into_iter()
                .map(|m| decode(m, &key, None).unwrap())
                .collect();
            p.tag_batch(&reqs, &ClientStatements::new())
        };
        let set = Some(Arc::new(timeout("1")));
        let batch = vec![
            parse("set statement_timeout = 1"),
            bind(&cut, ""),
            exec(&cut),
            exec(&long),
        ];
        assert_eq!(tag(batch), [set, None]);
        let batch = vec![
            close(&long),
            parse("set lock_timeout = 1"),
            bind(&long, ""),
            exec(&cut),
            exec(&long),
        ];
        assert_eq!(tag(batch), [None, None]);
    }

    /// The client goes on with what it had, not with some of what the transaction set, and hears of it.
    #[test]
    fn too_many_changes_in_a_transaction_are_unknown() {
        let status = |value: &str| Message {
            tag: b'S',
            payload: format!("TimeZone\0{value}\0").into_bytes().into(),
        };
        let big = "v".repeat(MAX_PARAM_BYTES / 2);
        let changes = [
            vec![format!("set x.a = '{big}'"), format!("set x.b = '{big}'")],
            (0..=MAX_HELD).map(|_| "set x.a = 1".to_string()).collect(),
        ];
        for changes in changes {
            let mut p = SessionParams::new(state(&[("timezone", "E'UTC'")]));
            p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
            let mut srv = ServerSession::default();
            run(&mut p, &mut srv, "set x.a = 0", &[cc("SET"), rfq(b'I')]);
            run(&mut p, &mut srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
            run(
                &mut p,
                &mut srv,
                "set timezone = 'Asia/Tokyo'",
                &[cc("SET")],
            );
            p.relay_status(&status("Asia/Tokyo"), &mut BytesMut::new());
            p.on_query_reply(&rfq(b'T'), &mut srv);
            for sql in &changes {
                run(&mut p, &mut srv, sql, &[cc("SET"), rfq(b'T')]);
            }
            assert!(p.held_bytes <= 2 * MAX_PARAM_BYTES && p.held.len() <= MAX_HELD);
            run(&mut p, &mut srv, "commit", &[cc("COMMIT"), rfq(b'I')]);
            assert!(srv.is_dirty());
            assert_eq!(p.client.get("x.a"), Some("0"));
            assert_eq!(p.client.get("timezone"), Some("E'UTC'"));
            let mut told = BytesMut::new();
            p.tell_restored(&mut told);
            assert_eq!(told, parameter_status("TimeZone", "UTC"));
            // The next transaction starts afresh.
            srv.clear();
            run(&mut p, &mut srv, "set x.a = 5", &[cc("SET"), rfq(b'I')]);
            assert!(!srv.is_dirty());
            assert_eq!(p.client.get("x.a"), Some("5"));
        }
    }

    /// The value of a parameter can be as long as a message. It is not kept with what the client was told.
    #[test]
    fn a_very_long_reported_value_is_told_and_not_kept() {
        let long = "a".repeat(MAX_PARAM_BYTES + 1);
        let mut p = SessionParams::new(ParamState::default());
        p.told_at_login(&pairs(&[("search_path", "x")]));
        let msg = Message {
            tag: b'S',
            payload: format!("search_path\0{long}\0").into_bytes().into(),
        };
        let mut out = BytesMut::new();
        p.relay_status(&msg, &mut out);
        let reported = BTreeMap::from([("search_path".to_string(), long.clone())]);
        p.report_differences(&reported, &mut out);
        let once = parameter_status("search_path", &long);
        assert!(out == [&once[..], &once[..]].concat());
        assert!(p.told.is_empty());
        out.clear();
        let reported = BTreeMap::from([("search_path".to_string(), "x".to_string())]);
        p.report_differences(&reported, &mut out);
        assert_eq!(out, parameter_status("search_path", "x"));
    }

    #[test]
    fn debug_shows_no_values() {
        let s = classify("set application_name = 'secret'").unwrap();
        assert!(!format!("{s:?}").contains("secret"));
        let mut st = ParamState::default();
        st.apply(&s);
        assert!(!format!("{st:?}").contains("secret"));
        assert!(!format!("{st:?}").contains("application_name"));
    }

    #[test]
    fn search_path_comes_first_in_a_diff() {
        let client = state(&[
            ("default_text_search_config", "'english'"),
            ("search_path", "app"),
            ("application_name", "'a'"),
        ]);
        assert_eq!(
            client.diff_sql(&ParamState::default()).as_deref(),
            Some(
                "SET search_path = app; SET application_name = 'a'; SET default_text_search_config = 'english'"
            )
        );
        let server = state(&[("search_path", "x"), ("a", "1")]);
        assert_eq!(
            ParamState::default().diff_sql(&server).as_deref(),
            Some("RESET search_path; RESET a")
        );
    }

    #[test]
    fn client_is_told_only_what_differs() {
        let status = |name: &str, value: &str| {
            let framed = parameter_status(name, value);
            Message {
                tag: b'S',
                payload: framed.slice(5..),
            }
        };
        let names = |out: &BytesMut| {
            let mut v = Vec::new();
            let mut rest = &out[..];
            while !rest.is_empty() {
                let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
                let (name, tail) = split_cstr(&rest[5..1 + len]).unwrap();
                let (value, _) = split_cstr(tail).unwrap();
                v.push(format!(
                    "{}={}",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(value)
                ));
                rest = &rest[1 + len..];
            }
            v
        };
        let mut p = SessionParams::new(ParamState::default());
        p.told_at_login(&pairs(&[("DateStyle", "ISO, MDY"), ("TimeZone", "UTC")]));
        let mut out = BytesMut::new();
        // The same value is not sent again; a different one is, once.
        p.relay_status(&status("DateStyle", "ISO, MDY"), &mut out);
        p.relay_status(&status("DateStyle", "German, DMY"), &mut out);
        p.relay_status(&status("DateStyle", "German, DMY"), &mut out);
        assert_eq!(names(&out), vec!["DateStyle=German, DMY"]);
        out.clear();
        // A connection that differs from what the client was told, in values the replay did not touch.
        let reported: BTreeMap<String, String> = pairs(&[
            ("DateStyle", "German, DMY"),
            ("TimeZone", "Asia/Tokyo"),
            ("application_name", "x"),
        ])
        .into_iter()
        .collect();
        p.report_differences(&reported, &mut out);
        assert_eq!(
            names(&out),
            vec!["TimeZone=Asia/Tokyo", "application_name=x"]
        );
        out.clear();
        p.report_differences(&reported, &mut out);
        assert!(out.is_empty(), "nothing new");
    }
}
