use std::fmt;
use std::sync::{Arc, LazyLock};

use super::super::statements::{self, Lexer, MAX_NAME_BYTES, PathInForce, Shift, Tok, Token};
use super::MAX_PARAM_BYTES;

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
    /// `SET LOCAL search_path`, with the SQL text of the value; `None` for `DEFAULT`.
    LocalPath(Option<String>),
    /// A `SET LOCAL` after which names may stand for something else, and the proxy cannot tell what: of the role, or of a
    /// name or path it cannot read. It ends with the transaction as well.
    LocalUnknown,
    /// A `SET`/`RESET` the proxy cannot replay safely.
    Unreadable,
    /// One of a batch that has more than the proxy keeps: nothing its transaction set is known. It is told apart from
    /// `Unreadable`, after which what was held before still counts: here the first ones would, without the rest.
    TooMany,
}

impl SetStmt {
    /// Bytes of its name and value.
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Set { name, value } => name.len() + value.len(),
            Self::Reset { name } => name.len(),
            Self::LocalPath(value) => value.as_ref().map_or(0, String::len),
            Self::ResetAll
            | Self::Local
            | Self::LocalUnknown
            | Self::Unreadable
            | Self::TooMany => 0,
        }
    }

    /// The `search_path` it leaves in force for the session, if it changes that. A `RESET` gives the server's, also to a
    /// client that gave another at login.
    pub(crate) fn path(&self) -> Option<PathInForce<'_>> {
        match self {
            Self::Set { name, value } if name == "search_path" => Some(PathInForce::Is(value)),
            Self::Reset { name } if name == "search_path" => Some(PathInForce::Default),
            Self::ResetAll => Some(PathInForce::Default),
            _ => None,
        }
    }

    /// The one it leaves in force up to the end of the transaction.
    pub(crate) fn local_path(&self) -> Option<PathInForce<'_>> {
        match self {
            Self::LocalPath(value) => Some(value.as_deref().into()),
            _ => None,
        }
    }

    /// Whether the `search_path`, or what it stands for, can be another after it.
    pub(super) fn moves_path(&self) -> bool {
        matches!(
            self,
            Self::Unreadable | Self::TooMany | Self::LocalUnknown | Self::LocalPath(_)
        ) || self.path().is_some()
    }

    /// Its record. There is one for all of a kind that has neither name nor value.
    pub(super) fn record(self) -> Arc<Self> {
        static PLAIN: LazyLock<[Arc<SetStmt>; 5]> = LazyLock::new(|| {
            [
                SetStmt::ResetAll,
                SetStmt::Local,
                SetStmt::LocalUnknown,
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
            Self::LocalPath(_) => f.write_str("LocalPath(..)"),
            Self::LocalUnknown => f.write_str("LocalUnknown"),
            Self::Unreadable => f.write_str("Unreadable"),
            Self::TooMany => f.write_str("TooMany"),
        }
    }
}

/// What running a statement does to what the messages after it find, if it succeeds.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) enum Act {
    #[default]
    Other,
    /// `DEALLOCATE ALL`: no prepared statement is left.
    ClearsStatements,
    /// `DISCARD ALL`: the same, and the settings are the server's.
    DiscardsAll,
    /// `ROLLBACK` and the like: a failed transaction block is failed no more.
    EndsFailedBlock,
    /// So it is after a `COMMIT`. What was set in a block that had not failed stays.
    Commits,
    /// So it is after a `ROLLBACK TO SAVEPOINT`, but the block goes on.
    RollsBackTo,
    /// `CALL` or `DO`, which may commit or roll back what came before it.
    Calls,
    /// The names behind it may stand for something else.
    Shifts(Shift),
    /// Nobody knows: it is run through a portal that is not remembered, or is the unnamed statement of an earlier
    /// transaction and may be another client's.
    Unforeseen,
}

impl Act {
    pub(crate) fn of(sql: &[u8]) -> Self {
        let begins = |words| statements::first_word_is(sql, words);
        if statements::clears_all(sql) {
            match begins(&["discard"]) {
                true => Self::DiscardsAll,
                false => Self::ClearsStatements,
            }
        } else if statements::rolls_back_to(sql) {
            Self::RollsBackTo
        } else if statements::is_transaction_exit(sql) == Some(true) {
            match begins(&["commit", "end"]) {
                true => Self::Commits,
                false => Self::EndsFailedBlock,
            }
        } else if let Some(shift) = statements::shifts_names(sql) {
            Self::Shifts(shift)
        } else if begins(&["call", "do"]) {
            Self::Calls
        } else {
            Self::Other
        }
    }

    /// Whether no prepared statement is left.
    pub(crate) fn clears(self) -> bool {
        matches!(self, Self::ClearsStatements | Self::DiscardsAll)
    }

    /// Whether what is prepared behind it is not what it would be without it: it clears the statements, or names may stand
    /// for something else.
    pub(super) fn unsettles(self) -> bool {
        self.clears() || matches!(self, Self::Calls | Self::Shifts(_) | Self::Unforeseen)
    }
}

/// What a statement does to the session: read once, and kept with the text of a stored one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Effect {
    /// If it is a `SET` or `RESET`.
    pub(super) set: Option<Arc<SetStmt>>,
    /// Preparing or binding it may run a function.
    pub(super) mixes: bool,
    pub(crate) act: Act,
}

impl Effect {
    pub(crate) fn of(sql: &[u8]) -> Self {
        let set = classify_bytes(sql);
        Self {
            mixes: !tracks(set.as_ref()) && !is_begin(sql),
            set: set.map(SetStmt::record),
            act: Act::of(sql),
        }
    }

    #[cfg(test)]
    pub(crate) fn set(&self) -> Option<&SetStmt> {
        self.set.as_deref()
    }

    /// Whether what a batch prepares behind it is not what it would be without it: it clears the statements, or moves the
    /// `search_path`.
    pub(crate) fn unsettles(&self) -> bool {
        self.act.unsettles() || self.set.as_ref().is_some_and(|s| s.moves_path())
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

pub(super) enum Value {
    Default,
    Text(String),
}

/// The one rule for what the proxy carries from connection to connection, for SQL and startup parameters: a change to
/// `name`, or `Local` for the characteristics of the current transaction, which end with it, or `None` (unreadable) for
/// what `RESET ALL` does not undo: the role, the session authorization, and `seed`. For the last and the characteristics
/// `RESET` is an error since PostgreSQL 16, so a connection that was given one could not be brought back. A login that
/// asks for any of them is refused.
pub(super) fn tracked(name: &str, value: Value) -> Option<SetStmt> {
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

    /// What comes behind `SET LOCAL`; `None` if names may stand for something else after it.
    fn local_change(mut self) -> Option<SetStmt> {
        let name = self.name()?;
        match name.as_str() {
            // `SCHEMA 'x'` is the path as well.
            "role" | "session" | "session_authorization" | "schema" => None,
            "search_path" => {
                if !(self.takes("to")? || self.takes_punct(b'=')?) {
                    return None;
                }
                if self.is_just("default") {
                    return Some(SetStmt::LocalPath(None));
                }
                match self.value()? {
                    Value::Text(value) => Some(SetStmt::LocalPath(Some(value))),
                    Value::Default => None,
                }
            }
            _ => Some(SetStmt::Local),
        }
    }

    /// `SET` statements.
    fn set(mut self) -> Option<SetStmt> {
        if self.takes("local")? {
            // What is not one statement is not read at all.
            self.clone().local()?;
            return Some(self.local_change().unwrap_or(SetStmt::LocalUnknown));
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

/// `BEGIN` or `START TRANSACTION`.
fn is_begin(sql: &[u8]) -> bool {
    let first = Lexer::new(sql, false).next();
    matches!(first, Some(Ok(t)) if t.is("begin") || t.is("start"))
}

/// A `SET` or `RESET` the proxy can read: preparing and binding it runs nothing.
pub(super) fn tracks(stmt: Option<&SetStmt>) -> bool {
    stmt.is_some_and(|s| *s != SetStmt::Unreadable)
}

#[cfg(test)]
mod tests {
    use super::super::ParamState;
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
    fn local_forms() {
        let path = |p: &str| SetStmt::LocalPath(Some(p.into()));
        for (sql, want) in [
            ("set local search_path = a", path("a")),
            (
                "SET LOCAL Search_Path TO \"$user\", 'b' ;",
                path("\"$user\", 'b'"),
            ),
            ("set local search_path to default", SetStmt::LocalPath(None)),
            ("set local app.tenant = $$x$$", SetStmt::Local),
            ("set local time zone 'UTC'", SetStmt::Local),
            ("set local transaction read only", SetStmt::Local),
            ("set local session.x = 1", SetStmt::Local),
            ("set local search_path = $$a$$", SetStmt::LocalUnknown),
            ("set local \"search_path\" = a", SetStmt::LocalUnknown),
            ("set local schema 'a'", SetStmt::LocalUnknown),
            ("set local role x", SetStmt::LocalUnknown),
            ("set local role = x", SetStmt::LocalUnknown),
            ("set local session authorization x", SetStmt::LocalUnknown),
            (
                "set local session_authorization to x",
                SetStmt::LocalUnknown,
            ),
            // As before: it may be more than one statement.
            ("set local search_path = a; select 1", SetStmt::Unreadable),
            ("set local search_path = a /* c */", SetStmt::Unreadable),
        ] {
            assert_eq!(classify(sql), Some(want), "{sql}");
        }
        let long = "x".repeat(MAX_PARAM_BYTES + 1);
        let long = classify(&format!("set local search_path = {long}"));
        assert_eq!(long, Some(SetStmt::LocalUnknown));
        let shown = format!("{:?}", path("secret"));
        assert!(!shown.contains("secret"));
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
            ("SET \"a'b\".c = 1", Some(SetStmt::Unreadable)),
            ("SET \"a$b\".c = 1", Some(SetStmt::Unreadable)),
            ("RESET \"App\".tenant", Some(SetStmt::Unreadable)),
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

    #[test]
    fn debug_shows_no_values() {
        let s = classify("set application_name = 'secret'").unwrap();
        assert!(!format!("{s:?}").contains("secret"));
        let mut st = ParamState::default();
        st.apply(&s);
        assert!(!format!("{st:?}").contains("secret"));
        assert!(!format!("{st:?}").contains("application_name"));
    }
}
