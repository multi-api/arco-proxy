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
    portals: HashMap<Vec<u8>, Act>,
    /// There may be portals that do something and are not kept.
    doubtful: bool,
    /// Something was bound or parsed in this transaction that is not [`Act::Other`].
    seen: bool,
}

fn cut(portal: &[u8]) -> &[u8] {
    &portal[..portal.len().min(MAX_PORTAL_NAME)]
}

impl Acts {
    pub(super) fn parse_unnamed(&mut self, act: Act) {
        self.seen |= act != Act::Other;
        self.unnamed = Some(act);
    }

    pub(super) fn unnamed(&self) -> Act {
        self.unnamed.unwrap_or(Act::Unknown)
    }

    /// `portal` is bound to a statement that does `act`.
    pub(super) fn bind(&mut self, portal: &[u8], act: Act) {
        self.close(portal);
        self.seen |= act != Act::Other;
        if act == Act::Other && !self.doubtful {
            return;
        }
        if self.portals.len() < MAX_PORTALS {
            self.portals.insert(cut(portal).to_vec(), act);
        } else {
            self.doubtful = true;
        }
    }

    pub(super) fn close(&mut self, portal: &[u8]) {
        self.portals.remove(cut(portal));
    }

    /// What running `portal` does.
    pub(super) fn execute(&self, portal: &[u8]) -> Act {
        match self.portals.get(cut(portal)) {
            Some(act) => *act,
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
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::Act::*;
    use super::*;

    #[test]
    fn an_error_puts_all_in_doubt_if_there_is_anything_to_doubt() {
        let mut a = Acts::default();
        a.parse_unnamed(Other);
        a.bind(b"o", Other);
        a.doubt();
        assert_eq!((a.execute(b"o"), a.unnamed()), (Other, Other));

        a.bind(b"p", ClearsStatements);
        a.close(b"p");
        a.doubt();
        assert_eq!((a.execute(b"p"), a.unnamed()), (Unknown, Unknown));
        // What is bound from now on is known again.
        a.parse_unnamed(ClearsStatements);
        a.bind(b"p", a.unnamed());
        a.bind(b"o", Other);
        assert_eq!(a.execute(b"p"), ClearsStatements);
        assert_eq!(a.execute(b"o"), Other);
        assert_eq!(a.execute(b"q"), Unknown);
        a.forget();
        assert_eq!((a.execute(b"q"), a.unnamed()), (Other, Unknown));
    }

    #[test]
    fn long_names_and_too_many_portals() {
        let mut a = Acts::default();
        a.bind(&[b'p'; 64], ClearsStatements);
        assert_eq!(a.execute(&[b'p'; 63]), ClearsStatements, "cut");
        for i in 0..MAX_PORTALS {
            a.bind(format!("{i}").as_bytes(), EndsFailedBlock);
        }
        assert_eq!(a.portals.len(), MAX_PORTALS);
        assert_eq!(a.execute(b"0"), EndsFailedBlock);
        let last = format!("{}", MAX_PORTALS - 1);
        assert_eq!(a.execute(last.as_bytes()), Unknown, "no room");
    }
}
