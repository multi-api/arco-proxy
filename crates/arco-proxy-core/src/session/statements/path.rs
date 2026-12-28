use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use super::maps::StatementKey;
use crate::session::params::{Act, ServerSession, SetStmt};

/// The `search_path` a statement is prepared under. `Debug` does not show it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PathInForce<'a> {
    /// The server's own.
    Default,
    /// What the client set, as SQL text.
    Is(&'a str),
    /// The proxy cannot tell. No two of them are the same, see [`PathInForce::unknown`].
    Unknown(u64),
}

impl PathInForce<'_> {
    /// One that differs from all others of the process.
    pub fn unknown() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self::Unknown(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl<'a> From<Option<&'a str>> for PathInForce<'a> {
    fn from(set: Option<&'a str>) -> Self {
        set.map_or(Self::Default, Self::Is)
    }
}

impl fmt::Debug for PathInForce<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("Default"),
            Self::Is(_) => f.write_str("Is(..)"),
            Self::Unknown(n) => write!(f, "Unknown({n})"),
        }
    }
}

/// The `search_path` at one place of a batch, for the ids of the statements prepared there. A long one is kept as its digest,
/// so that it is read once and not for each statement.
pub(crate) struct BatchPath {
    /// The session's.
    known: Option<String>,
    /// Neither that one is known, nor what is in force.
    unknown: Option<u64>,
    /// The one of a `SET LOCAL`, which hides the session's up to the end of the transaction. `None` in it: the default.
    local: Option<Option<String>>,
    /// The transaction may have changed that of the session: going back can bring another one.
    changed: bool,
    /// It had one of its own: so can going back to a savepoint.
    locals: bool,
    moved: bool,
}

impl BatchPath {
    /// At the start of a batch, the path of the session. `changed`: by the transaction it goes on with.
    pub(crate) fn new(key: &StatementKey, path: PathInForce<'_>, changed: bool) -> Self {
        let mut at = Self {
            known: None,
            unknown: None,
            local: None,
            changed,
            locals: false,
            moved: false,
        };
        at.set(key, path);
        at
    }

    /// The transaction has a path of its own, `local`. `locals`: or had one.
    pub(crate) fn hidden_by(
        &mut self,
        key: &StatementKey,
        local: Option<PathInForce<'_>>,
        locals: bool,
    ) {
        self.locals = locals;
        self.local = match local {
            Some(PathInForce::Is(path)) => Some(Some(key.path(path).into_owned())),
            Some(PathInForce::Default) => Some(None),
            Some(PathInForce::Unknown(_)) | None => None,
        };
    }

    /// The batch runs on `server`, which was perhaps not known when its messages were decoded.
    pub(crate) fn runs_on(&mut self, server: &ServerSession) {
        if server.has_temp() {
            self.lose();
        }
    }

    /// From here on it is not known, and not what it was if it was not known before.
    fn lose(&mut self) {
        let PathInForce::Unknown(n) = PathInForce::unknown() else {
            unreachable!("it is one")
        };
        (self.known, self.unknown, self.local) = (None, Some(n), None);
        self.moved = true;
    }

    fn set(&mut self, key: &StatementKey, path: PathInForce<'_>) {
        (self.known, self.unknown) = match path {
            PathInForce::Default => (None, None),
            PathInForce::Is(path) => (Some(key.path(path).into_owned()), None),
            PathInForce::Unknown(n) => (None, Some(n)),
        };
    }

    pub(crate) fn now(&self) -> PathInForce<'_> {
        match (self.unknown, &self.local) {
            (Some(n), _) => PathInForce::Unknown(n),
            (None, Some(local)) => local.as_deref().into(),
            (None, None) => self.known.as_deref().into(),
        }
    }

    /// It may be another than at the start of the batch.
    pub(crate) fn moved(&self) -> bool {
        self.moved
    }

    /// An `Execute` was planned that does `set` and `act`. Should it fail, nothing behind it runs. `failed`: in a failed
    /// transaction block, where a `COMMIT` is a `ROLLBACK`.
    ///
    /// Once the path is not known, a `SET` that could be read does not make it known: what was lost can be the role, on which
    /// the schemas of a path depend. That ends with the transaction, which the next batch sees, or with a `DISCARD ALL`.
    ///
    /// The path of a `SET LOCAL` ends with the transaction, and that of the session is in force again.
    pub(crate) fn ran(
        &mut self,
        key: &StatementKey,
        set: Option<&SetStmt>,
        act: Act,
        failed: bool,
    ) {
        let ends = match (set, act) {
            (Some(SetStmt::Unreadable | SetStmt::TooMany | SetStmt::LocalUnknown), _)
            | (None, Act::Unforeseen | Act::Calls | Act::Shifts(_)) => return self.lose(),
            (Some(set), _) => {
                let (local, path) = (set.local_path(), set.path());
                if local.is_none() && path.is_none() {
                    return;
                }
                if self.unknown.is_some() {
                    // Another than before, which is not known either.
                    return self.lose();
                }
                if local.is_some() {
                    self.hidden_by(key, local, true);
                } else if let Some(path) = path {
                    self.local = None;
                    self.set(key, path);
                    self.changed = true;
                }
                self.moved = true;
                return;
            }
            (None, Act::DiscardsAll) => {
                (self.local, self.locals) = (None, false);
                self.set(key, PathInForce::Default);
                (self.changed, self.moved) = (true, true);
                return;
            }
            (None, Act::RollsBackTo) => {
                if self.changed || self.locals {
                    self.lose();
                }
                return;
            }
            (None, Act::Commits) if !failed => true,
            (None, Act::Commits | Act::EndsFailedBlock) => !self.changed,
            (None, Act::Other | Act::ClearsStatements) => return,
        };
        if !ends {
            return self.lose();
        }
        self.moved |= self.local.is_some();
        (self.local, self.locals) = (None, false);
    }
}

#[cfg(test)]
mod tests {
    use super::PathInForce::{Default, Is, Unknown};
    use super::*;
    use crate::session::params::Effect;
    use crate::session::statements::tests::key;

    /// From a batch that starts under `"start"`: `None` if the path is not known behind the statements.
    fn behind(statements: &[&str], changed: bool, failed: bool) -> Option<Option<String>> {
        let mut path = BatchPath::new(&key(), Is("start"), changed);
        for sql in statements {
            let effect = Effect::of(sql.as_bytes());
            path.ran(&key(), effect.set(), effect.act, failed);
        }
        match path.now() {
            Default => Some(None),
            Is(p) => Some(Some(p.to_string())),
            Unknown(_) => None,
        }
    }

    #[test]
    fn a_batch_is_followed() {
        let is = |p: &str| Some(Some(p.to_string()));
        let set = "set search_path = a, b";
        for (statements, want) in [
            (&[][..], is("start")),
            (&[set], is("a, b")),
            (&["begin", set, "select 1", "commit"], is("a, b")),
            (&["begin", set, "end"], is("a, b")),
            (&[set, "set app.x = 1", "deallocate all"], is("a, b")),
            (&[set, "reset search_path"], Some(None)),
            (&["reset all"], Some(None)),
            (&["discard all"], Some(None)),
            (&["set role x"], None),
            // The role decides which schemas of a path count, and stays.
            (&["set role x", set], None),
            (&["set role x", "reset all"], None),
            (&["set role x", "reset search_path"], None),
            (&["begin", "set role x", set, "commit"], None),
            (&["begin", set, "rollback to s", set], None),
            (&["set role x", "discard all"], Some(None)),
            (&["set role x", "discard all", set], is("a, b")),
            // Nothing to go back to.
            (&["begin", "select 1", "rollback"], is("start")),
            (&["savepoint s", "rollback to s"], is("start")),
            // They may change it themselves.
            (&["call p()"], None),
            (&["do 'x'"], None),
            (&["select set_config('search_path', 'a', true)"], None),
            (&["create temp table t (a int)"], None),
            (&["begin", set, "rollback"], None),
            (&["begin", set, "rollback to s"], None),
            (&[set, "call p()"], None),
            (&[set, "do 'x'"], None),
        ] {
            assert_eq!(behind(statements, false, false), want, "{statements:?}");
        }
        // That of a `SET LOCAL` is for the transaction.
        let local = "set local search_path = l";
        for (statements, want) in [
            (&[local][..], is("l")),
            (&["begin", local, "savepoint s", "release s"], is("l")),
            (&["begin", local, "set local app.x = 1"], is("l")),
            (
                &["begin", local, "set local search_path to default"],
                Some(None),
            ),
            (&["begin", local, "commit"], is("start")),
            (&["begin", local, "commit and chain"], is("start")),
            (&["begin", local, "rollback"], is("start")),
            (&["begin", local, "abort and chain"], is("start")),
            (&["begin", set, local], is("l")),
            (&["begin", set, local, "commit"], is("a, b")),
            (&["begin", set, local, "rollback"], None),
            (&["begin", local, set], is("a, b")),
            (&["begin", local, set, "commit"], is("a, b")),
            (&["begin", local, "reset search_path", "commit"], Some(None)),
            (&["begin", local, "reset all"], Some(None)),
            (&["begin", local, "rollback to s"], None),
            (&["begin", "savepoint s", local, "rollback to s"], None),
            (
                &["begin", local, "commit and chain", "rollback to s"],
                is("start"),
            ),
            (&["begin", "set local role x"], None),
            (&["begin", "set local role x", local], None),
            (&["begin", "set local search_path = $$a$$"], None),
            (&["begin", local, "do 'x'", "commit"], None),
        ] {
            assert_eq!(behind(statements, false, false), want, "{statements:?}");
        }
        assert_eq!(behind(&[local, "commit"], false, true), is("start"));
        // Changed by an earlier batch of the transaction.
        assert_eq!(behind(&["rollback"], true, false), None);
        assert_eq!(behind(&["commit"], true, false), is("start"));
        assert_eq!(behind(&["commit"], true, true), None, "a ROLLBACK");
    }

    /// What an earlier batch of the transaction set for it.
    #[test]
    fn a_local_path_goes_on_in_the_next_batch() {
        let at = |local: Option<PathInForce<'_>>, sql: &str| {
            let mut path = BatchPath::new(&key(), Is("start"), false);
            path.hidden_by(&key(), local, true);
            assert!(!path.moved());
            let effect = Effect::of(sql.as_bytes());
            path.ran(&key(), effect.set(), effect.act, false);
            format!("{:?}", path.now().eq(&Is("start")))
        };
        for (local, sql, back) in [
            (Some(Is("l")), "select 1", false),
            (Some(Is("l")), "commit", true),
            (Some(Default), "select 1", false),
            (Some(Default), "rollback", true),
            // Undone already, but a savepoint can bring it back.
            (None, "select 1", true),
            (None, "rollback to s", false),
        ] {
            assert_eq!(at(local, sql), back.to_string(), "{local:?} {sql}");
        }
    }

    #[test]
    fn debug_does_not_show_the_path() {
        assert_eq!(format!("{:?}", Is("tenant")), "Is(..)");
    }
}
