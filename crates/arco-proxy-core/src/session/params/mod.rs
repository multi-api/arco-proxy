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
//! [`classify()`] reads a statement with the proxy's tokenizer and tracks it only when that proves it is one `SET` or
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
//! survived: the held changes are dropped, and the transaction is in doubt.
//!
//! # In doubt
//!
//! Where the proxy cannot be certain what a transaction made of the client's settings, it asks the server when the
//! transaction has ended, before the client gets its ReadyForQuery (`Session::settle_params`). It asks for the values of
//! the names in question ([`question`]): those that the tracked statements of the transaction name, whether they ran or
//! not, and those in the client's record that this connection reports, or all of these after a `RESET ALL` or `DISCARD ALL`.
//!
//! What the answer is worth depends on whether the connection that gives it reports the parameter (`ask::answer`); what
//! the client has been told of may be of another server. A connection on which a reported one does not have the value of
//! its record is never handed out, so what the session has is the client's, and becomes its record. Only what a `RESET`
//! gave is the login value: the server names another source than the session, or it is the default, a `RESET` was the
//! client's last statement of it that the proxy could read, and a `SET LOCAL` or a function that ran since hides it. A
//! `ROLLBACK` goes back to what was last when the transaction began, a `ROLLBACK TO` to what was at the latest savepoint.
//! Any other may have a value that a function left there for another client, without a word. Of these the answer is
//! evidence, not authority:
//! - a name that the transaction did not touch keeps the value it had before;
//! - for one that it did, the answer tells which of the client's own values is in force: the one before, that of one of
//!   its `SET`s, or, after a `RESET`, the login value. The record gets the text the client wrote. `own::Said::is` tells
//!   which text the server's spelling stands for;
//! - if it is none of them, what the proxy made of the statements by itself stands. The value may be another client's.
//!
//! So a value that a function, or a `SET` that is `Unreadable`, gave the client in such a transaction is lost if
//! PostgreSQL does not report the parameter. The
//! connection is marked dirty in any case, and reset on its way back to its pool. Without an answer (an error, a time-out,
//! too many names, or a connection whose replies were not as planned) the record goes back to what it was before the
//! transaction, and the client is told what differs; it gets no error, since its own transaction was answered.
//!
//! Nothing is asked for a client that has gone, for a `SET` alone that is `Unreadable`, whose name is not known, nor of a
//! transaction that bound an unnamed statement of an earlier one that may be another client's by now, and so may be the
//! value it set. It is the client's own as long as the connection says so ([`ServerSession`] notes who sent the last `Parse`
//! of it, and what it does): up to the next one, whoever sends it, or the next simple Query, also one of the proxy's.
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
//! PostgreSQL reports, a connection that is not marked has the value that belongs to its record. If the parameter is one
//! of the names in question the transaction is in doubt, so the client keeps what the function gave it; one that the
//! client has never set is only reset. A transaction without a report or a tracked statement costs nothing but noting
//! that something ran.
//!
//! `DateStyle` is the one reported parameter whose new value can depend on the one before: a `SET` may name one half of
//! it. What a client's `SET` left is recorded whole, as reported; what it gave at login is set after a `RESET`, so that
//! the other half is the server's default, as in a session of its own.
//!
//! Not noticed: a parameter PostgreSQL does not report (`statement_timeout`, `role`, `search_path` before 18, ...). A value
//! that a function gives it stays on the connection for the next clients of the pool, unless the transaction is in doubt for
//! another reason. A `set_config` in the text of a statement is noticed, and treated as a `SET` that is `Unreadable` unless it
//! says that it is for the transaction. So is an `UPDATE` of `pg_settings`, and a `DO` with a word in it that changes settings.
//! What they do to the statements prepared after them is told in `statements`. A statement whose text is not known (it was
//! unnamed, of an earlier transaction and maybe another client's, or behind too many portals) marks the connection as well,
//! also if it fails. And no reset undoes `seed`: the
//! generator of `random()` stays as a `SET seed` or `setseed()` left it.
//!
//! A procedure or `DO` block outside a transaction block can commit, or roll back, the statements before it in its batch
//! (up to PostgreSQL 17, in a pipeline). If changes are held then, or the batch fails with anything but tracked statements in
//! it, whether they count is not known, and the transaction is in doubt.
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
//! - after a `SET` that is `Unreadable`, or a change by a function to what the client has never set: the connection was reset when that transaction ended,
//!   and the client learns with the reply to its next statement that the value is gone. If it was `client_encoding`, that
//!   statement was encoded for the lost one, and the server reads its text in the other; if it was
//!   `standard_conforming_strings`, the same goes for its literals;
//! - after the pool was pointed at another server, whose own values differ. A parameter that only the old server reported
//!   is not retracted. A client that logs in later is told values of the new server from the start.
//!
//! Nothing here logs or formats statement text or values: `Debug` shows names at most.

mod acts;
mod ask;
mod classify;
mod client;
mod own;
mod startup;
mod state;

pub(crate) use ask::{MAX_ANSWER_BYTES, answer_of_the_server, question};
pub(crate) use classify::{Act, Effect, classify_bytes};
pub use classify::{SetStmt, classify};
pub(crate) use client::{SessionParams, Tags};
pub(crate) use startup::startup_state;
pub use state::{ParamState, ServerSession};

use crate::server::IN_HOT_STANDBY;

/// Parameters one client session may hold. A `SET` beyond it leaves the transaction in doubt.
pub const MAX_PARAMS: usize = 256;
/// Bytes of names and values one client session may hold. A `SET` beyond it leaves the transaction in doubt.
pub const MAX_PARAM_BYTES: usize = 64 * 1024;
/// Changes held in one transaction, and at most [`MAX_PARAM_BYTES`] of names and values, those they were seen to give
/// included; as many are kept of one batch. Beyond either, what the transaction changes is not known.
const MAX_HELD: usize = 1024;
/// Portals of `SET`s remembered per session until the transaction ends, with at most [`MAX_PARAM_BYTES`] of their names and
/// statements. After a `SET` run through another one the transaction is in doubt.
const MAX_PORTALS: usize = 1024;
/// Portals of statements with an [`Act`] remembered besides. After one more, what any other does is found out from its reply.
const MAX_ACT_PORTALS: usize = 64;
/// PostgreSQL cuts the name of a portal to this length. A longer one is not remembered.
const MAX_PORTAL_NAME: usize = 63;
/// Reported parameters that `RESET ALL` leaves alone.
const NOT_RESET: [&str; 3] = [IN_HOT_STANDBY, "is_superuser", "session_authorization"];

/// Run on a dirty connection before it goes back to its pool. `RESET ALL` leaves the session authorization and the
/// role alone, so they are reset too; the session authorization first, so that `RESET ALL` runs as the pool's own
/// user. Prepared statements are not touched.
pub(crate) const RESET_SESSION: &str = "RESET SESSION AUTHORIZATION; RESET ALL; RESET ROLE";
pub(crate) const PARAMS_REJECTED: &str = "could not apply session parameters";

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn state(pairs: &[(&str, &str)]) -> ParamState {
        let mut s = ParamState::default();
        for (n, v) in pairs {
            s.apply(&SetStmt::Set {
                name: n.to_string(),
                value: v.to_string(),
            });
        }
        s
    }

    pub(super) fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }
}
