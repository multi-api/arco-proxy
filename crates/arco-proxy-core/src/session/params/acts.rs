use std::collections::HashMap;

use super::classify::Act;
use super::{MAX_ACT_PORTALS, MAX_PORTAL_NAME};

/// What the unnamed statement and the open portals of a transaction do when they are run ([`Act`]), as far as the messages
/// tell. It can be wrong: an error skips messages, and SQL can close a portal and open another of the same name. So the
/// reply is compared with it ([`Replies::check_clear`](super::super::extended::Replies::check_clear)).
#[derive(Default)]
pub(super) struct Acts {
    pub(super) unnamed: Act,
    /// Those that do something, by the name as PostgreSQL cuts it. There is no room for more than [`MAX_ACT_PORTALS`].
    portals: HashMap<Vec<u8>, Act>,
    /// There was no room for one: what a portal does that is not among them is not known.
    refused: bool,
}

fn cut(portal: &[u8]) -> &[u8] {
    &portal[..portal.len().min(MAX_PORTAL_NAME)]
}

impl Acts {
    pub(super) fn bind(&mut self, portal: &[u8], act: Act) {
        self.close(portal);
        if act == Act::Other {
            return;
        }
        if self.portals.len() < MAX_ACT_PORTALS {
            self.portals.insert(cut(portal).to_vec(), act);
        } else {
            self.refused = true;
        }
    }

    pub(super) fn close(&mut self, portal: &[u8]) {
        self.portals.remove(cut(portal));
    }

    pub(super) fn of(&self, portal: &[u8]) -> Act {
        let unlisted = match self.refused {
            true => Act::Unforeseen,
            false => Act::Other,
        };
        self.portals.get(cut(portal)).copied().unwrap_or(unlisted)
    }

    /// Whether any of them [unsettles](Act::unsettles) what comes behind it, or may.
    pub(super) fn may_unsettle(&self) -> bool {
        let mut all = self.portals.values().chain([&self.unnamed]);
        self.refused || all.any(|a| a.unsettles())
    }
}

#[cfg(test)]
mod tests {
    use super::Act::*;
    use super::*;

    #[test]
    fn long_names_and_too_many_portals() {
        let mut a = Acts::default();
        a.bind(&[b'p'; 64], ClearsStatements);
        assert_eq!(a.of(&[b'p'; 63]), ClearsStatements, "cut");
        assert!(a.may_unsettle());
        for i in 0..MAX_ACT_PORTALS {
            a.bind(format!("{i}").as_bytes(), EndsFailedBlock);
        }
        assert_eq!(a.portals.len(), MAX_ACT_PORTALS);
        assert_eq!(a.of(b"0"), EndsFailedBlock);
        let last = format!("{}", MAX_ACT_PORTALS - 1);
        assert_eq!(a.of(last.as_bytes()), Unforeseen, "no room");
        a.close(&[b'p'; 65]);
        a.bind(b"0", Other);
        assert_eq!(a.of(b"1"), EndsFailedBlock, "known all the same");
        assert_eq!(a.of(b"0"), Unforeseen, "or the one there was no room for");
        assert!(a.may_unsettle(), "the one there was no room for may");
    }

    #[test]
    fn portals_that_do_nothing_need_no_room() {
        let mut a = Acts::default();
        for i in 0..2 * MAX_ACT_PORTALS {
            a.bind(format!("{i}").as_bytes(), Other);
        }
        for i in 0..MAX_ACT_PORTALS {
            a.bind(format!("{i}").as_bytes(), EndsFailedBlock);
        }
        assert_eq!(a.of(b"none"), Other);
        assert!(!a.may_unsettle());
        // One of them bound again.
        a.bind(b"0", RollsBackTo);
        assert_eq!((a.of(b"0"), a.of(b"none")), (RollsBackTo, Other));
    }
}
