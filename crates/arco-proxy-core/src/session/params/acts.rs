use std::collections::HashMap;

use super::classify::Act;
use super::{MAX_PORTAL_NAME, MAX_PORTALS};

/// What the unnamed statement and the open portals of a transaction do when they are run ([`Act`]). Only those that do
/// something are kept, and as long as [`Self::doubtful`] is not set the others do nothing.
#[derive(Default)]
pub(super) struct Acts {
    /// `None`: not parsed in this transaction, so it may be anybody's.
    unnamed: Option<Act>,
    /// By the name as PostgreSQL cuts it.
    portals: HashMap<Vec<u8>, Bound>,
    /// There may be portals that do something and are not kept.
    doubtful: bool,
    /// Something was bound or parsed in this transaction that is not [`Act::Other`].
    seen: bool,
    batch: u64,
}

struct Bound {
    act: Act,
    /// The batch that bound it, and how many `Execute`s of that batch came before.
    at: (u64, usize),
}

fn cut(portal: &[u8]) -> &[u8] {
    &portal[..portal.len().min(MAX_PORTAL_NAME)]
}

impl Acts {
    pub(super) fn start_batch(&mut self) {
        self.batch += 1;
    }

    pub(super) fn parse_unnamed(&mut self, act: Act) {
        self.seen |= act != Act::Other;
        self.unnamed = Some(act);
    }

    pub(super) fn unnamed(&self) -> Act {
        self.unnamed.unwrap_or(Act::Unknown)
    }

    /// `portal` is bound to a statement that does `act`, after `executes` of the batch.
    pub(super) fn bind(&mut self, portal: &[u8], act: Act, executes: usize) {
        self.close(portal);
        self.seen |= act != Act::Other;
        if act == Act::Other && !self.doubtful {
            return;
        }
        if self.portals.len() < MAX_PORTALS {
            let at = (self.batch, executes);
            self.portals.insert(cut(portal).to_vec(), Bound { act, at });
        } else {
            self.doubtful = true;
        }
    }

    pub(super) fn close(&mut self, portal: &[u8]) {
        self.portals.remove(cut(portal));
    }

    /// What running `portal` does, after `executes` of the batch. SQL can close a portal and declare a cursor of the same
    /// name, so one that clears the statements is trusted only if nothing was run since it was bound. (One that ends a
    /// failed block needs no such care: nothing else runs in one.)
    pub(super) fn execute(&self, portal: &[u8], executes: usize) -> Act {
        match self.portals.get(cut(portal)) {
            Some(b) if b.act == Act::ClearsStatements && b.at != (self.batch, executes) => {
                Act::Unknown
            }
            Some(b) => b.act,
            None if self.doubtful => Act::Unknown,
            None => Act::Other,
        }
    }

    /// An error within a transaction block: the server skipped messages, so what they closed is still there, and what they
    /// parsed or bound is not.
    pub(super) fn doubt(&mut self) {
        if self.seen {
            self.unnamed = None;
            self.portals.clear();
            self.doubtful = true;
        }
    }

    /// The transaction ended, and its portals with it.
    pub(super) fn forget(&mut self) {
        *self = Self {
            batch: self.batch,
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::Act::*;
    use super::*;

    #[test]
    fn a_clear_is_trusted_right_after_its_bind() {
        let mut a = Acts::default();
        a.start_batch();
        a.bind(b"p", ClearsStatements, 1);
        a.bind(b"e", EndsFailedBlock, 1);
        a.bind(b"o", Other, 1);
        assert_eq!(a.execute(b"p", 1), ClearsStatements);
        assert_eq!(a.execute(b"p", 2), Unknown, "something ran in between");
        a.start_batch();
        assert_eq!(a.execute(b"p", 1), Unknown, "a batch before");
        assert_eq!(a.execute(b"e", 5), EndsFailedBlock);
        assert_eq!(a.execute(b"o", 5), Other);
        a.close(b"p");
        assert_eq!(a.execute(b"p", 1), Other);
    }

    #[test]
    fn an_error_puts_all_in_doubt_if_there_is_anything_to_doubt() {
        let mut a = Acts::default();
        a.parse_unnamed(Other);
        a.bind(b"o", Other, 0);
        a.doubt();
        assert_eq!((a.execute(b"o", 0), a.unnamed()), (Other, Other));

        a.bind(b"p", ClearsStatements, 0);
        a.close(b"p");
        a.doubt();
        assert_eq!((a.execute(b"p", 0), a.unnamed()), (Unknown, Unknown));
        // What is bound from now on is known again.
        a.parse_unnamed(ClearsStatements);
        a.bind(b"p", a.unnamed(), 0);
        a.bind(b"o", Other, 0);
        assert_eq!(a.execute(b"p", 0), ClearsStatements);
        assert_eq!(a.execute(b"o", 0), Other);
        assert_eq!(a.execute(b"q", 0), Unknown);
        a.forget();
        assert_eq!((a.execute(b"q", 0), a.unnamed()), (Other, Unknown));
    }

    #[test]
    fn long_names_and_too_many_portals() {
        let mut a = Acts::default();
        a.bind(&[b'p'; 64], ClearsStatements, 0);
        assert_eq!(a.execute(&[b'p'; 63], 0), ClearsStatements, "cut");
        for i in 0..MAX_PORTALS {
            a.bind(format!("{i}").as_bytes(), EndsFailedBlock, 0);
        }
        assert_eq!(a.portals.len(), MAX_PORTALS);
        assert_eq!(a.execute(b"0", 0), EndsFailedBlock);
        let last = format!("{}", MAX_PORTALS - 1);
        assert_eq!(a.execute(last.as_bytes(), 0), Unknown, "no room");
    }
}
