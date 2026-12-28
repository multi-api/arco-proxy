use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

#[cfg(doc)]
use super::RESET_SESSION;
use super::{Act, MAX_PARAM_BYTES, MAX_PARAMS, SetStmt};
use crate::server::IN_HOT_STANDBY;

/// Session parameters: lower-cased name -> SQL text of the value. `Debug` shows only the count.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ParamState(pub(super) BTreeMap<String, String>);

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
            SetStmt::Local
            | SetStmt::LocalPath(_)
            | SetStmt::LocalUnknown
            | SetStmt::Unreadable
            | SetStmt::TooMany => {}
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

    pub(super) fn within_limits(&self) -> bool {
        let bytes: usize = self.0.iter().map(|(k, v)| k.len() + v.len()).sum();
        self.0.len() <= MAX_PARAMS && bytes <= MAX_PARAM_BYTES
    }
}

/// Names of the tracked SETs and RESETs bound or sent since the client was last outside a transaction: at most
/// [`MAX_PARAMS`] names of [`MAX_PARAM_BYTES`] in all. And the values they give, within the same bounds of their own.
#[derive(Default)]
pub(super) struct Touched {
    pub(super) names: BTreeMap<String, Given>,
    pub(super) bytes: usize,
    /// There were more: none is kept.
    pub(super) over: bool,
    /// A `RESET ALL` or `DISCARD ALL` was among them.
    pub(super) all: bool,
    /// Of the names that are not in `names`.
    others: Order,
    pub(super) values: usize,
    pub(super) value_bytes: usize,
    /// There were more values: none is kept, but the names are.
    pub(super) values_over: bool,
}

/// What the statements of a transaction give one parameter.
#[derive(Default)]
pub(super) struct Given {
    /// The texts of the `SET`s.
    pub(super) values: BTreeSet<String>,
    pub(super) reset: bool,
    order: Order,
}

/// What ran last for a parameter: now, at the latest savepoint, and when the transaction began.
#[derive(Default, Clone, Copy)]
struct Order {
    last: Last,
    savepoint: Last,
    begun: Last,
}

/// The statement that came last for a parameter.
#[derive(Default, Clone, Copy, PartialEq)]
enum Last {
    #[default]
    Set,
    Reset,
    /// A `RESET`, and since then something that can set a value for the transaction only: PostgreSQL then calls the default a
    /// value of the session when the transaction is over.
    Masked,
}

impl Touched {
    /// Keeps the name `s` sets or resets, and the value. `RESET ALL` has no name: what it changes is in the client's
    /// record.
    pub(super) fn add(&mut self, s: &SetStmt) {
        if *s == SetStmt::ResetAll {
            self.all = true;
        }
        let (SetStmt::Set { name, .. } | SetStmt::Reset { name }) = s else {
            return;
        };
        self.add_name(name);
        let Some(given) = self.names.get_mut(name) else {
            return;
        };
        match s {
            SetStmt::Set { value, .. } => {
                if self.values_over || given.values.contains(value) {
                    return;
                }
                self.values += 1;
                self.value_bytes += value.len();
                if self.values > MAX_PARAMS || self.value_bytes > MAX_PARAM_BYTES {
                    self.values_over = true;
                    self.names.values_mut().for_each(|g| g.values.clear());
                    return;
                }
                given.values.insert(value.clone());
            }
            _ => given.reset = true,
        }
    }

    /// `s` has run. Those of a batch are added when they are bound, all of them before the first runs.
    pub(super) fn ran(&mut self, s: &SetStmt) {
        let (name, last) = match s {
            SetStmt::ResetAll => {
                self.all = true;
                self.order_mut().for_each(|o| o.last = Last::Reset);
                return;
            }
            SetStmt::Set { name, .. } => (name, Last::Set),
            SetStmt::Reset { name } => (name, Last::Reset),
            _ => return,
        };
        if let Some(given) = self.names.get_mut(name) {
            given.order.last = last;
        }
    }

    /// Something ran that can set a value for the transaction only: a `SET LOCAL`, a `SET` that was not read, which may be
    /// one, or a function.
    pub(super) fn mask(&mut self) {
        for order in self.order_mut().filter(|o| o.last == Last::Reset) {
            order.last = Last::Masked;
        }
    }

    pub(super) fn savepoint(&mut self) {
        self.order_mut().for_each(|o| o.savepoint = o.last);
    }

    /// What ran is committed: no `ROLLBACK` undoes it.
    pub(super) fn committed(&mut self) {
        self.order_mut()
            .for_each(|o| (o.savepoint, o.begun) = (o.last, o.last));
    }

    /// Of several savepoints it is taken to be the last one: which one it was is not known.
    pub(super) fn back_to_savepoint(&mut self) {
        self.order_mut().for_each(|o| o.last = o.savepoint);
    }

    /// The whole transaction is rolled back.
    pub(super) fn back_to_begin(&mut self) {
        self.order_mut()
            .for_each(|o| (o.last, o.savepoint) = (o.begun, o.begun));
    }

    fn order_mut(&mut self) -> impl Iterator<Item = &mut Order> {
        let named = self.names.values_mut().map(|g| &mut g.order);
        named.chain([&mut self.others])
    }

    /// Whether the statements may have changed `name`.
    pub(super) fn touches(&self, name: &str) -> bool {
        self.all || self.names.contains_key(name)
    }

    fn last(&self, name: &str) -> Last {
        self.names.get(name).map_or(self.others, |g| g.order).last
    }

    /// Whether the last of them that did was a `RESET`.
    pub(super) fn reset_last(&self, name: &str) -> bool {
        self.last(name) != Last::Set
    }

    /// Whether, after that, something ran that hides it: see [`Last::Masked`].
    pub(super) fn reset_masked(&self, name: &str) -> bool {
        self.last(name) == Last::Masked
    }

    /// One of the values they give `name`.
    pub(super) fn value_that(&self, name: &str, is: impl Fn(&str) -> bool) -> Option<&str> {
        let mut values = self.names.get(name)?.values.iter();
        values.find(|v| is(v)).map(String::as_str)
    }

    /// Whether a `RESET` of `name` was among the statements.
    pub(super) fn resets(&self, name: &str) -> bool {
        self.all || self.names.get(name).is_some_and(|g| g.reset)
    }

    fn add_name(&mut self, name: &str) {
        if self.over || self.names.contains_key(name) {
            return;
        }
        if self.names.len() >= MAX_PARAMS || self.bytes + name.len() > MAX_PARAM_BYTES {
            *self = Self {
                over: true,
                all: self.all,
                others: self.others,
                ..Self::default()
            };
            return;
        }
        self.bytes += name.len();
        // A `RESET ALL` before was of this one too.
        let given = Given {
            order: self.others,
            ..Given::default()
        };
        self.names.insert(name.to_string(), given);
    }
}

/// What the proxy knows of one server connection's session parameters.
#[derive(Debug, Default)]
pub struct ServerSession {
    pub(super) state: ParamState,
    /// Something the proxy could not track changed the parameters: [`RESET_SESSION`] before reuse.
    pub(super) dirty: bool,
    /// The parameters reported since the connection was last known to match its record, each with the value that goes
    /// with the record (`None`: it was not reported before): the one before, or the one a committed statement was seen
    /// to give.
    pub(super) due: BTreeMap<String, Option<String>>,
    /// A parameter was reported since then that is not readable as text.
    unreadable: bool,
    /// It may have a temporary table that shadows another one, for everybody it serves.
    pub(super) temp: bool,
    /// Its unnamed prepared statement, if that is certainly the one described.
    pub(super) unnamed: Option<Unnamed>,
}

/// What the unnamed statement of a connection does, and the client ([`SessionParams::id`](super::SessionParams)) whose it
/// is. Its `SET` is at most [`MAX_PARAM_BYTES`].
#[derive(Debug)]
pub(super) struct Unnamed {
    pub(super) of: u64,
    pub(super) set: Option<Arc<SetStmt>>,
    pub(super) act: Act,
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

    /// After [`RESET_SESSION`]: the connection has its defaults, and reports them. Temporary tables are still there.
    pub(crate) fn clear(&mut self) {
        *self = Self {
            temp: self.temp,
            ..Self::default()
        };
    }

    /// Whether a text may be about a temporary table here: what is prepared on it is nobody else's.
    pub(crate) fn has_temp(&self) -> bool {
        self.temp
    }

    /// A simple Query is sent: PostgreSQL drops the unnamed statement for it.
    pub(crate) fn forget_unnamed(&mut self) {
        self.unnamed = None;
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
    /// Returns the names, as reported, whose values are other ones.
    pub(crate) fn compare(&mut self, reported: &BTreeMap<String, String>) -> Vec<String> {
        let due = std::mem::take(&mut self.due);
        // The client may know of a parameter that only another server reports.
        let differs = |(name, value): (String, Option<String>)| {
            let now = reported.get(&name)?;
            (value.as_ref() != Some(now)).then_some(name)
        };
        let names: Vec<String> = due.into_iter().filter_map(differs).collect();
        self.dirty |= std::mem::take(&mut self.unreadable) || !names.is_empty();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::state;
    use super::*;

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
}
