use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use super::maps::StatementKey;
use crate::session::params::{Act, SetStmt};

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
    known: Option<String>,
    unknown: Option<u64>,
    /// The transaction may have changed it: going back can bring another one.
    changed: bool,
    moved: bool,
}

impl BatchPath {
    /// At the start of a batch. `changed`: by the transaction it goes on with.
    pub(crate) fn new(key: &StatementKey, path: PathInForce<'_>, changed: bool) -> Self {
        let mut at = Self {
            known: None,
            unknown: None,
            changed,
            moved: false,
        };
        at.set(key, path);
        at
    }

    fn set(&mut self, key: &StatementKey, path: PathInForce<'_>) {
        (self.known, self.unknown) = match path {
            PathInForce::Default => (None, None),
            PathInForce::Is(path) => (Some(key.path(path).into_owned()), None),
            PathInForce::Unknown(n) => (None, Some(n)),
        };
    }

    pub(crate) fn now(&self) -> PathInForce<'_> {
        match self.unknown {
            Some(n) => PathInForce::Unknown(n),
            None => self.known.as_deref().into(),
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
    pub(crate) fn ran(
        &mut self,
        key: &StatementKey,
        set: Option<&SetStmt>,
        act: Act,
        failed: bool,
    ) {
        let next = match (set, act) {
            (Some(SetStmt::Unreadable | SetStmt::TooMany), _) | (None, Act::Unforeseen) => {
                Some(PathInForce::unknown())
            }
            (Some(set), _) => set.path(),
            (None, Act::DiscardsAll) => Some(PathInForce::Default),
            (None, Act::Commits) if !failed => None,
            (None, Act::Commits | Act::EndsFailedBlock | Act::RollsBackTo | Act::Calls) => {
                self.changed.then(PathInForce::unknown)
            }
            (None, Act::Other | Act::ClearsStatements) => None,
        };
        if let Some(path) = next {
            let known = self.unknown.is_none() || act == Act::DiscardsAll;
            // Another than before, which is not known either.
            let path = if known { path } else { PathInForce::unknown() };
            self.set(key, path);
            self.changed = true;
            self.moved = true;
        }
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
            (&["savepoint s", "rollback to s", "call p()"], is("start")),
            (&["begin", set, "rollback"], None),
            (&["begin", set, "rollback to s"], None),
            (&[set, "call p()"], None),
            (&[set, "do 'x'"], None),
        ] {
            assert_eq!(behind(statements, false, false), want, "{statements:?}");
        }
        // Changed by an earlier batch of the transaction.
        assert_eq!(behind(&["rollback"], true, false), None);
        assert_eq!(behind(&["commit"], true, false), is("start"));
        assert_eq!(behind(&["commit"], true, true), None, "a ROLLBACK");
    }

    #[test]
    fn debug_does_not_show_the_path() {
        assert_eq!(format!("{:?}", Is("tenant")), "Is(..)");
    }
}
