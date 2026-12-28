//! The same scripts through the proxy and through PgBouncer in transaction mode, in front of the same PostgreSQL: what the
//! clients see must be the same, step by step, except for the differences in [`KNOWN`].
//!
//! Needs `scripts/test-pg.sh up` and `scripts/test-pgbouncer.sh up`; skips without them. Under `ARCO_TEST_UPSTREAM_TLS=1`
//! it skips as well: PgBouncer is in front of the server without TLS, and both must have the same one.
//! The differences are those of the server's version: from PostgreSQL 18 on the server reports `search_path` too, which
//! PgBouncer then follows, and the entries about that no longer apply.
//!
//! # What is compared
//!
//! For each step, every message the client receives, in order: its type; rows, column descriptions and COPY data byte
//! for byte; command tags; severity and SQLSTATE of errors and notices, and whether PostgreSQL or the pooler made them;
//! the text of those PostgreSQL made; the transaction status of each ReadyForQuery; ParameterStatus of the parameters
//! in [`REPORTED`]; and the end of the connection. Once one of the two has closed a client and the other has not, the
//! later steps of that client are not compared, so such a step is the last of its client. Left out: the object id of a table in a column description and the
//! process id in a notification, which are new in every run, and ParameterStatus of other parameters.
//!
//! # How both are configured
//!
//! The same databases with the same pool sizes (1 or 2) and `query_wait_timeout` (2 s), 200 prepared statements, SCRAM
//! toward clients and server, no TLS. What cannot be made equal:
//! - PgBouncer finds the passwords of roles in PostgreSQL (`auth_query`), the proxy has them in its configuration.
//! - PgBouncer keeps idle server connections for 10 minutes and the proxy for 1 minute, and none once the last client of
//!   the pool has left. Every script starts without any.
//! - The proxy has limits PgBouncer has not, or not by default (`idle_in_transaction_timeout`, `client_write_timeout`,
//!   64 MiB for a message). No script reaches one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use arco_proxy_core::protocol::Message;
use test_support::raw::{
    Frame, RawClient, bind, close, describe, execute, flush, parse, query, sync,
};
use test_support::{
    TestPg, admin_client, create_tenant, plain_pg, skipped, spawn_proxy, upstream_tls_wanted,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
/// Databases, and roles, of `scripts/test-pgbouncer.sh`, by the size of their pool.
const ONE: &str = "t14_diff_one";
const TWO: &str = "t14_diff_two";
/// Of size 1, for a script after which PgBouncer lets nobody into the pool until a login of its own has worked.
const APART: &str = "t14_diff_apart";
/// The end of a connection.
const CLOSED: &str = "(closed)";
/// Longest wait for a reply.
const LIMIT: Duration = Duration::from_secs(20);
/// This long without a message means that none is on its way.
const QUIET: Duration = Duration::from_millis(400);
/// The parameters scripts set, among those PostgreSQL reports.
const REPORTED: [&str; 5] = [
    "application_name",
    "client_encoding",
    "DateStyle",
    "TimeZone",
    "standard_conforming_strings",
];

const REPORTED_NOW: &str = "select current_setting('application_name'), current_setting('timezone'), \
    current_setting('datestyle'), current_setting('client_encoding'), current_setting('standard_conforming_strings')";

/// When a step has seen enough.
#[derive(Clone, Copy)]
enum Until {
    /// So many ReadyForQuery.
    Ready(usize),
    /// A message of this type.
    Tag(u8),
    /// Nothing more comes.
    Quiet,
}

enum Act {
    /// Startup parameters besides user and database.
    Login(Vec<(&'static str, &'static str)>),
    /// A login with another user, database or password.
    LoginAs(&'static str, &'static str, Option<&'static str>),
    Send(Vec<Frame>, Until),
    /// Closes the connection without a word.
    Drop,
    /// A cancel request with the key of the client, or with a wrong one.
    Cancel(bool),
    Sleep(u64),
}

/// One thing one client does.
struct Step {
    who: char,
    name: &'static str,
    act: Act,
}

struct Script {
    name: &'static str,
    database: &'static str,
    steps: Vec<Step>,
}

/// The client `who` sends one simple query.
fn q(who: char, name: &'static str, sql: &str) -> Step {
    x(who, name, vec![query(sql)])
}

/// The client `who` sends `frames` in one write and reads as many ReadyForQuery as these have asked for.
fn x(who: char, name: &'static str, frames: Vec<Frame>) -> Step {
    let ready = frames
        .iter()
        .filter(|(tag, _)| b"QSF".contains(tag))
        .count();
    send(who, name, frames, Until::Ready(ready))
}

fn send(who: char, name: &'static str, frames: Vec<Frame>, until: Until) -> Step {
    let act = Act::Send(frames, until);
    Step { who, name, act }
}

fn act(who: char, name: &'static str, act: Act) -> Step {
    Step { who, name, act }
}

fn login(who: char) -> Step {
    act(who, "login", Act::Login(Vec::new()))
}

/// The usual batch: a statement run once with text parameters.
fn run(stmt: &str, params: &[&str]) -> Vec<Frame> {
    vec![
        bind("", stmt, params),
        describe(b'P', ""),
        execute("", 0),
        sync(),
    ]
}

trait With {
    /// `first` before the others.
    fn with(self, first: Frame) -> Self;
}

impl With for Vec<Frame> {
    fn with(mut self, first: Frame) -> Self {
        self.insert(0, first);
        self
    }
}

fn data(bytes: &[u8]) -> Frame {
    (b'd', bytes.to_vec())
}

const DONE: Frame = (b'c', Vec::new());

fn fail(why: &str) -> Frame {
    (b'f', [why.as_bytes(), b"\0"].concat())
}

/// FunctionCall of `abs(int4)`, which has the object id 1397, with a text argument and a text result.
fn function_call() -> Frame {
    let mut p = 1397u32.to_be_bytes().to_vec();
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2]);
    p.extend_from_slice(b"-7\0\0");
    (b'F', p)
}

/// A pooler that closes the connection ends what a script can see of that client: such a step is the last of its client.
#[rustfmt::skip]
fn scripts() -> Vec<Script> {
    let script = |name, database, steps| Script { name, database, steps };
    let big = "x".repeat(20_000_000);
    let by_n = "select n, who from t where n = $1";
    vec![
        script("simple", ONE, vec![
            login('a'),
            q('a', "rows", "select n, who, null, '' from t where n <= 3 order by n"),
            q('a', "no rows", "select n from t where n < 0"),
            q('a', "insert", "insert into w values (1, 'a'), (2, 'b')"),
            q('a', "update", "update w set v = 'c'"),
            q('a', "delete", "delete from w where k = 1"),
            q('a', "several", "select 1; update w set v = 'd'; select v from w"),
            q('a', "several with an error", "insert into w values (3); select 1/0; select 1"),
            q('a', "several in a block", "begin; insert into w values (4); commit; select count(*) from w"),
            q('a', "several, block left open", "select 1; begin; select 2"),
            q('a', "several, block closed", "select 3; commit; select 4"),
            q('a', "empty", ""),
            q('a', "only semicolons", " ; ;"),
            q('a', "only a comment", "-- nothing"),
            q('a', "syntax error", "selec 1"),
            q('a', "no such table", "select * from nowhere"),
            q('a', "notice", "do $$ begin raise notice 'hello'; end $$"),
            q('a', "raise", "do $$ begin raise exception using errcode = 'P0123', message = 'own'; end $$"),
            x('a', "pipelined", vec![query("select 1"), query("select 1/0"), query("select 3")]),
            x('a', "function call", vec![function_call()]),
            x('a', "a lone sync", vec![sync()]),
        ]),
        script("extended", ONE, vec![
            login('a'),
            x('a', "parse and describe", vec![parse("s1", by_n, &[]), describe(b'S', "s1"), sync()]),
            x('a', "run", run("s1", &["7"])),
            x('a', "run again", run("s1", &["8"])),
            x('a', "same text, other name", vec![parse("s2", by_n, &[]), sync()]),
            x('a', "run the other", run("s2", &["10"])),
            x('a', "close one", vec![close(b'S', "s1"), sync()]),
            x('a', "run the one left", run("s2", &["11"])),
            x('a', "close the unknown", vec![close(b'S', "never"), close(b'P', "never"), sync()]),
            x('a', "same name, new text", vec![parse("s1", "select 'new'", &[]), sync()]),
            x('a', "run the new text", run("s1", &[])),
            x('a', "all in one batch", vec![parse("s3", "select $1::int + 1", &[23]), bind("", "s3", &["1"]),
                execute("", 0), close(b'S', "s3"), sync()]),
            x('a', "without rows", vec![parse("s4", "insert into w values ($1, $2)", &[]), describe(b'S', "s4"), sync()]),
            x('a', "run it", run("s4", &["1", "one"])),
            x('a', "unique violation", run("s4", &["1", "one"])),
            x('a', "error at parse", vec![parse("bad", "selec", &[]), bind("", "bad", &[]), execute("", 0), sync()]),
            x('a', "too few parameters", run("", &[]).with(parse("", by_n, &[]))),
            x('a', "a parameter that is no number", run("s2", &["seven"])),
            x('a', "error at execute", run("", &["0"]).with(parse("", "select 1/$1::int", &[]))),
            x('a', "an empty statement", run("", &[]).with(parse("", "", &[]))),
            x('a', "two commands in a statement", vec![parse("", "select 1; select 2", &[]), sync()]),
            x('a', "several syncs", [run("s2", &["1"]), run("s2", &["x"]), run("s2", &["3"])].concat()),
            send('a', "flush", vec![bind("", "s2", &["12"]), execute("", 0), flush()], Until::Tag(b'C')),
            x('a', "sync after flush", vec![sync()]),
            x('a', "a query after a batch", [run("s2", &["13"]), vec![query("select 14")]].concat()),
        ]),
        script("statement names", ONE, vec![
            login('a'), login('b'), login('c'), login('d'), login('e'), login('f'), login('g'),
            x('a', "parse", vec![parse("s", "select 1", &[]), sync()]),
            x('a', "a name that exists", vec![parse("s", "select 2", &[]), sync()]),
            x('b', "close", vec![parse("s", "select 1", &[]), close(b'S', "s"), sync()]),
            x('b', "run the closed", run("s", &[])),
            x('c', "describe the unknown", vec![describe(b'S', "never"), sync()]),
            x('d', "fail to parse", vec![parse("bad", "selec", &[]), sync()]),
            x('d', "the failed name is free", vec![parse("bad", "select 5", &[]), sync()]),
            x('e', "skipped after an error", vec![parse("", "selec", &[]), parse("late", "select 6", &[]), sync()]),
            x('e', "the skipped name is free", vec![parse("late", "select 7", &[]), sync()]),
            x('f', "the unknown after a good one", [run("", &[]).with(parse("", "insert into w values (1)", &[])),
                run("never", &[])].concat()),
            q('g', "what that left", "select count(*) from w"),
        ]),
        script("unknown statement in a transaction", ONE, vec![
            login('a'), login('b'),
            q('a', "begin", "begin; insert into w values (1)"),
            x('a', "run the unknown", run("never", &[])),
            q('a', "rollback", "rollback"),
            q('b', "nothing of it", "select count(*) from w"),
        ]),
        script("deallocate", ONE, vec![
            login('a'), login('b'), login('c'),
            x('a', "parse", vec![parse("s1", "select 1", &[]), parse("s2", "select 2", &[]), sync()]),
            q('a', "one", "deallocate s1"),
            x('a', "run another", run("s2", &[])),
            q('a', "the unknown", "deallocate never"),
            q('a', "with prepare", "DEALLOCATE PREPARE \"s2\""),
            q('a', "all", "deallocate all"),
            x('a', "the name is free", run("s1", &[]).with(parse("s1", "select 33", &[]))),
            q('a', "discard all", "discard all"),
            x('a', "the name is free again", run("s1", &[]).with(parse("s1", "select 34", &[]))),
            x('b', "parse for b", vec![parse("s", "select 1", &[]), sync()]),
            q('b', "all of b", "deallocate all"),
            x('b', "run after all", run("s", &[])),
            x('c', "parse for c", vec![parse("s", "select 1", &[]), sync()]),
            x('c', "by the extended protocol", run("", &[]).with(parse("", "deallocate s", &[]))),
            x('c', "run after that", run("s", &[])),
        ]),
        script("prepare in SQL", ONE, vec![
            login('a'),
            q('a', "begin", "begin"),
            q('a', "prepare", "prepare p as select 41"),
            q('a', "execute", "execute p"),
            q('a', "deallocate", "deallocate p"),
            q('a', "prepare again", "prepare p as select 42"),
            q('a', "deallocate all", "deallocate all"),
            q('a', "prepare a third time", "prepare p as select 43"),
            q('a', "commit", "commit"),
            q('a', "deallocate outside", "deallocate p"),
            q('a', "prepare outside", "prepare p as select 44"),
        ]),
        script("shared statements", ONE, vec![
            login('a'), login('b'),
            x('a', "a prepares", vec![parse("s", "select 'of a'", &[]), sync()]),
            x('b', "b prepares the same name", vec![parse("s", "select 'of b'", &[]), sync()]),
            x('a', "a runs", run("s", &[])),
            x('b', "b runs", run("s", &[])),
            x('b', "b closes", vec![close(b'S', "s"), sync()]),
            x('a', "a runs again", run("s", &[])),
            q('b', "b deallocates all", "deallocate all"),
            x('a', "a still has it", run("s", &[])),
            q('b', "b discards all", "discard all"),
            x('a', "a has it after that", run("s", &[])),
        ]),
        script("unnamed statement", ONE, vec![
            login('a'), login('b'),
            x('b', "b has none", run("", &[])),
            x('a', "alone", vec![parse("", "select 'of a'", &[]), sync()]),
            x('a', "bound in the next batch", run("", &[])),
            x('b', "b makes one", vec![parse("", "select 'of b'", &[]), sync()]),
            x('a', "a binds after b", run("", &[])),
            q('a', "begin", "begin"),
            x('a', "in a transaction", vec![parse("", "select 'again'", &[]), sync()]),
            x('a', "bound in that transaction", run("", &[])),
            q('a', "commit", "commit"),
        ]),
        script("statement on another connection", TWO, vec![
            login('a'), login('b'),
            x('a', "a prepares", vec![parse("s", by_n, &[]), sync()]),
            q('b', "b takes that connection", "begin"),
            x('a', "a runs on another", run("s", &["1"])),
            x('a', "a describes on another", vec![describe(b'S', "s"), sync()]),
            q('b', "b commits", "commit"),
        ]),
        script("portals", ONE, vec![
            login('a'),
            x('a', "parse", vec![parse("s", "select n from t where n <= 5 order by n", &[]), sync()]),
            x('a', "in parts, one batch", vec![bind("p", "s", &[]), describe(b'P', "p"), execute("p", 2),
                execute("p", 2), execute("p", 2), sync()]),
            x('a', "gone after sync", vec![execute("p", 2), sync()]),
            q('a', "begin", "begin"),
            x('a', "first part", vec![bind("p", "s", &[]), execute("p", 2), sync()]),
            x('a', "second part", vec![execute("p", 2), sync()]),
            x('a', "last part", vec![execute("p", 0), sync()]),
            x('a', "a portal that exists", vec![bind("p2", "s", &[]), bind("p2", "s", &[]), sync()]),
            q('a', "rollback", "rollback"),
            q('a', "begin again", "begin"),
            x('a', "open", vec![bind("p", "s", &[]), execute("p", 1), sync()]),
            x('a', "close it", vec![close(b'P', "p"), sync()]),
            x('a', "describe the closed", vec![describe(b'P', "p"), sync()]),
            q('a', "rollback again", "rollback"),
            q('a', "cursor", "begin; declare c cursor for select n from t order by n"),
            q('a', "fetch", "fetch 2 from c"),
            x('a', "fetch by portal", vec![execute("c", 2), sync()]),
            q('a', "end", "commit"),
            q('a', "cursor outside", "declare c cursor for select 1"),
        ]),
        script("transactions", ONE, vec![
            login('a'), login('b'),
            q('a', "begin", "begin"),
            q('a', "insert", "insert into w values (1, 'kept')"),
            q('a', "savepoint", "savepoint s1"),
            q('a', "insert more", "insert into w values (2, 'undone')"),
            q('a', "error", "select 1/0"),
            q('a', "in a failed one", "select 1"),
            x('a', "extended in a failed one", run("", &[]).with(parse("", "select 1", &[]))),
            q('a', "rollback to", "rollback to s1"),
            q('a', "release", "release s1"),
            q('a', "commit", "commit"),
            q('b', "what is left", "select k, v from w order by k"),
            q('a', "begin 2", "begin"),
            q('a', "error 2", "select * from nowhere"),
            q('a', "commit of a failed one", "commit"),
            q('a', "begin 3", "begin"),
            q('a', "error 3", "selec"),
            q('a', "rollback 3", "rollback"),
            q('a', "after rollback", "select 1"),
            q('a', "commit outside", "commit"),
            q('a', "rollback outside", "rollback"),
            q('a', "begin 4", "begin"),
            q('a', "begin inside", "begin"),
            q('a', "commit and chain", "commit and chain"),
            q('a', "end of the chain", "commit"),
            x('a', "extended begin", run("", &[]).with(parse("", "begin", &[]))),
            x('a', "extended commit", run("", &[]).with(parse("", "commit", &[]))),
            q('a', "savepoint outside", "savepoint s"),
            q('a', "read only", "begin read only; insert into w values (9)"),
            q('a', "rollback 5", "rollback"),
        ]),
        script("copy", ONE, vec![
            login('a'),
            q('a', "out", "copy (select n, who from t where n <= 3 order by n) to stdout"),
            q('a', "out binary", "copy (select n from t where n <= 3 order by n) to stdout binary"),
            send('a', "in", vec![query("copy w from stdin")], Until::Tag(b'G')),
            send('a', "data", vec![data(b"1\ton"), data(b"e\n2\ttwo\n"), DONE], Until::Ready(1)),
            q('a', "arrived", "select k, v from w order by k"),
            x('a', "in, all at once", vec![query("copy w from stdin"), data(b"3\tthree\n"), DONE]),
            x('a', "in, and a query, all at once", vec![query("copy w from stdin"), data(b"30\tthirty\n"), DONE, query("select 2")]),
            send('a', "in, then failed", vec![query("copy w from stdin")], Until::Tag(b'G')),
            send('a', "fail", vec![data(b"4\tfour\n"), fail("changed my mind")], Until::Ready(1)),
            q('a', "goes on", "select count(*) from w"),
            send('a', "in, then bad data", vec![query("copy w from stdin")], Until::Tag(b'G')),
            send('a', "bad data", vec![data(b"five\tfive\n"), DONE], Until::Ready(1)),
            q('a', "goes on after bad data", "select count(*) from w"),
            q('a', "begin", "begin"),
            x('a', "fail in a transaction", vec![query("copy w from stdin"), data(b"6\tsix\n"), fail("no")]),
            q('a', "in the failed one", "select 1"),
            q('a', "rollback", "rollback"),
            send('a', "extended in", vec![parse("", "copy w from stdin", &[]), bind("", "", &[]), describe(b'P', ""),
                execute("", 0), flush()], Until::Tag(b'G')),
            x('a', "extended data", vec![data(b"7\tseven\n"), DONE, sync()]),
            x('a', "extended out", run("", &[]).with(parse("", "copy w to stdout", &[]))),
            send('a', "extended in, then failed", vec![parse("", "copy w from stdin", &[]), bind("", "", &[]),
                execute("", 0), flush()], Until::Tag(b'G')),
            x('a', "extended fail", vec![data(b"8\teight\n"), fail("no"), sync()]),
            q('a', "copy and a query", "copy w to stdout; select 1"),
            x('a', "copy data nobody asked for", vec![data(b"1"), DONE, query("select 2")]),
            q('a', "at the end", "select k, v from w order by k"),
        ]),
        script("pool at its limit", ONE, vec![
            login('a'), login('b'),
            q('a', "a holds", "begin"),
            send('b', "b queues", vec![query("select 'served'")], Until::Quiet),
            q('a', "a lets go", "commit"),
            send('b', "b is served", vec![], Until::Ready(1)),
            q('a', "a holds again", "begin"),
            q('b', "b waits too long", "select 'late'"),
            q('a', "a lets go again", "commit"),
        ]),
        script("settings", TWO, vec![
            login('a'), login('b'),
            q('a', "set name", "set application_name = 'mine'"),
            q('a', "set zone", "set time zone 'Asia/Tokyo'"),
            q('a', "set datestyle", "set datestyle = 'German, DMY'"),
            q('a', "set encoding", "set client_encoding = 'LATIN1'"),
            q('a', "set strings", "set standard_conforming_strings = off"),
            q('a', "set another", "set statement_timeout = '7s'"),
            q('a', "set path", "set search_path = pg_catalog"),
            q('b', "b takes that connection", "begin"),
            q('b', "b sees its own", REPORTED_NOW),
            q('b', "b sees no timeout of a", "show statement_timeout"),
            q('b', "b sees no path of a", "show search_path"),
            q('a', "a has its own elsewhere", REPORTED_NOW),
            q('a', "a has its timeout elsewhere", "show statement_timeout"),
            q('a', "a has its path elsewhere", "show search_path"),
            q('b', "b commits", "commit"),
        ]),
        script("settings that are hard to read", TWO, vec![
            login('a'), login('b'),
            q('a', "two at once", "set application_name = 'mine'; set time zone 'Asia/Tokyo'"),
            q('a', "by a function", "select set_config('datestyle', 'German, DMY', false)"),
            q('b', "b takes that connection", "begin"),
            q('b', "b sees its own", REPORTED_NOW),
            q('a', "a elsewhere", REPORTED_NOW),
            q('b', "b commits", "commit"),
        ]),
        script("settings undone", ONE, vec![
            login('a'), login('b'),
            q('a', "set local outside", "set local statement_timeout = '7s'"),
            q('a', "begin", "begin"),
            q('a', "set local", "set local application_name = 'local'"),
            q('a', "seen", "show application_name"),
            q('a', "commit", "commit"),
            q('a', "over", "show application_name"),
            q('a', "begin 2", "begin"),
            q('a', "set in it", "set application_name = 'undone'"),
            q('a', "rollback", "rollback"),
            q('a', "undone", "show application_name"),
            q('a', "set", "set application_name = 'kept'"),
            q('a', "reset one", "reset application_name"),
            q('a', "set a timeout", "set statement_timeout = '7s'"),
            q('a', "reset all", "reset all"),
            q('a', "timeout after that", "show statement_timeout"),
            q('a', "set again", "set statement_timeout = '7s'"),
            q('a', "discard all", "discard all"),
            q('a', "timeout after discard", "show statement_timeout"),
            q('a', "discard all in a block", "begin; discard all"),
            q('a', "rollback 2", "rollback"),
            q('a', "bad value", "set timezone = 'Nowhere/Land'"),
            q('a', "unknown name", "set no_such_setting = 1"),
            q('b', "role of b", "select current_user = session_user"),
            q('a', "a lock", "select pg_advisory_lock(7)"),
            q('b', "b gets it as well", "select pg_try_advisory_lock(7)"),
        ]),
        script("startup parameters", ONE, vec![
            act('a', "settings", Act::Login(vec![("application_name", "app"), ("client_encoding", "UTF8"),
                ("DateStyle", "SQL"), ("TimeZone", "Asia/Tokyo")])),
            q('a', "in force", REPORTED_NOW),
            act('b', "a float setting", Act::Login(vec![("extra_float_digits", "2")])),
            act('c', "options", Act::Login(vec![("options", "-c statement_timeout=7000")])),
            act('d', "an unknown parameter", Act::Login(vec![("no_such_setting", "1")])),
            act('e', "a bad value", Act::Login(vec![("TimeZone", "Nowhere/Land")])),
        ]),
        script("refused logins", ONE, vec![
            act('a', "wrong password", Act::LoginAs(ONE, ONE, Some("wrong"))),
            act('b', "unknown user", Act::LoginAs("nobody", ONE, Some("x"))),
            act('c', "unknown database", Act::LoginAs(ONE, "nowhere", None)),
        ]),
        script("cancel", ONE, vec![
            login('a'), login('b'),
            send('a', "sleep", vec![query("select pg_sleep(10)")], Until::Quiet),
            act('a', "with a wrong key", Act::Cancel(false)),
            send('a', "goes on", vec![], Until::Quiet),
            act('a', "with the right key", Act::Cancel(true)),
            send('a', "cancelled", vec![], Until::Ready(1)),
            q('a', "goes on after it", "select 1"),
            act('a', "while idle", Act::Cancel(true)),
            q('b', "nobody else is hit", "select pg_sleep(0.3)"),
            q('a', "begin", "begin"),
            send('a', "sleep in a transaction", vec![query("select pg_sleep(10)")], Until::Quiet),
            act('a', "again", Act::Cancel(true)),
            send('a', "cancelled in it", vec![], Until::Ready(1)),
            q('a', "rollback", "rollback"),
        ]),
        script("cancel while waiting", ONE, vec![
            login('a'), login('b'),
            q('a', "a holds", "begin"),
            send('b', "b queues", vec![query("select 'served'")], Until::Quiet),
            act('b', "cancel", Act::Cancel(true)),
            send('b', "b after it", vec![], Until::Quiet),
            q('a', "a lets go", "commit"),
            send('b', "b at the end", vec![], Until::Quiet),
        ]),
        script("listen and notify", ONE, vec![
            login('a'), login('b'),
            q('a', "listen", "listen news"),
            q('a', "notify oneself", "notify news, 'one'"),
            q('b', "another notifies", "notify news, 'two'"),
            q('a', "what a hears", "select 1"),
            q('a', "unlisten", "unlisten *"),
        ]),
        script("client gone", ONE, vec![
            login('a'), login('b'),
            q('a', "begin", "begin"),
            q('a', "temp table", "create temp table mine (n int)"),
            q('a', "insert", "insert into w values (1, 'lost')"),
            act('a', "in a transaction", Act::Drop),
            act('b', "a moment", Act::Sleep(300)),
            q('b', "no transaction is open", "select pg_current_xact_id_if_assigned() is null"),
            q('b', "no temp table", "select * from mine"),
            q('b', "nothing written", "select count(*) from w"),
            login('c'),
            q('c', "begin of c", "begin; insert into w values (2)"),
            send('c', "a statement runs", vec![query("select pg_sleep(1)")], Until::Quiet),
            act('c', "while it runs", Act::Drop),
            act('b', "longer than the statement", Act::Sleep(1500)),
            q('b', "nothing of it", "select count(*) from w"),
            login('d'),
            send('d', "copy", vec![query("copy w from stdin"), data(b"3\tthree\n")], Until::Tag(b'G')),
            act('d', "in the copy", Act::Drop),
            act('b', "another moment", Act::Sleep(300)),
            q('b', "nothing of the copy", "select count(*) from w"),
            login('e'),
            send('e', "half a batch", vec![parse("", "insert into w values (4, 'four')", &[]), bind("", "", &[]),
                execute("", 0), flush()], Until::Tag(b'C')),
            act('e', "before sync", Act::Drop),
            act('b', "a last moment", Act::Sleep(300)),
            q('b', "nothing of the batch", "select count(*) from w"),
        ]),
        script("large values", ONE, vec![
            login('a'),
            q('a', "row", "select repeat('x', 20000000)"),
            q('a', "query", &format!("select length('{big}')")),
            x('a', "parameter", run("s", &[&big]).with(parse("s", "select $1::text", &[]))),
            x('a', "after it", run("s", &["small"])),
            x('a', "copied in", vec![query("copy w from stdin"), data(format!("1\t{big}\n").as_bytes()), DONE]),
            q('a', "copied out", "copy w to stdout"),
        ]),
        script("broken protocol", ONE, vec![
            login('a'), login('b'), login('c'), login('d'), login('e'),
            send('a', "unknown message", vec![(b'~', b"what".to_vec())], Until::Quiet),
            send('b', "a query without its end", vec![(b'Q', b"select 1".to_vec())], Until::Quiet),
            send('c', "a bind cut short", vec![(b'B', b"\0".to_vec()), sync()], Until::Quiet),
            send('d', "a password nobody asked for", vec![(b'p', b"x\0".to_vec())], Until::Quiet),
            q('e', "others go on", "select 1"),
        ]),
        script("locks", TWO, vec![
            login('a'), login('b'),
            q('a', "lock of a transaction", "begin; select pg_advisory_xact_lock(7)"),
            q('b', "taken", "select pg_try_advisory_xact_lock(7)"),
            q('a', "let go", "commit"),
            q('b', "free", "select pg_try_advisory_xact_lock(7)"),
            q('a', "lock the table", "begin; lock table w"),
            q('b', "waits in vain", "begin; set local lock_timeout = '200ms'; select * from w"),
            q('b', "rollback", "rollback"),
            q('a', "rollback too", "rollback"),
        ]),
        script("role", ONE, vec![
            login('a'), login('b'),
            q('a', "set role", "set role pg_monitor"),
            q('b', "b has its own", "select current_user"),
        ]),
        script("replication", APART, vec![
            act('a', "login", Act::Login(vec![("replication", "database")])),
        ]),
    ]
}

/// Where a script runs.
struct Target<'a> {
    host: &'a str,
    port: u16,
    password: &'a str,
}

/// Bytes as text; long ones by their start, their length and a hash of all of them.
fn shown(bytes: &[u8]) -> String {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let text = bytes[..bytes.len().min(300)].escape_ascii().to_string();
    if bytes.len() <= 300 {
        return text;
    }
    let mut hash = DefaultHasher::new();
    bytes.hash(&mut hash);
    let start = &text[..20];
    format!("{start}... {} bytes, {:016x}", bytes.len(), hash.finish())
}

/// A message as it is compared; `None` if it is not.
fn seen(m: &Message) -> Option<String> {
    let p = &m.payload[..];
    let tag = m.tag as char;
    Some(match m.tag {
        b'E' | b'N' => {
            let field = |code: u8| {
                let f = p.split(|b| *b == 0).find(|f| f.first() == Some(&code));
                f.map(|f| String::from_utf8_lossy(&f[1..]).into_owned())
            };
            let (severity, code) = (field(b'S'), field(b'C'));
            // Only PostgreSQL says where in its source an error was made.
            let origin = match field(b'F') {
                Some(_) => field(b'M').unwrap_or_default(),
                None => "(of the pooler)".into(),
            };
            format!(
                "{tag} {} {} {origin}",
                severity.unwrap_or_default(),
                code.unwrap_or_default()
            )
        }
        b'S' => {
            let mut parts = p.split(|b| *b == 0).map(String::from_utf8_lossy);
            let (name, value) = (parts.next()?, parts.next()?);
            if !REPORTED.contains(&&*name) {
                return None;
            }
            format!("S {name}={value}")
        }
        b'T' => {
            let mut out = "T".to_string();
            let mut rest = &p[2..];
            while let Some(end) = rest.iter().position(|b| *b == 0) {
                // After the name: the table, which is new in every run, then column, type, size, modifier, format.
                let _ = write!(
                    out,
                    " {}:{}",
                    shown(&rest[..end]),
                    shown(&rest[end + 5..end + 19])
                );
                rest = &rest[end + 19..];
            }
            out
        }
        b'A' => format!("A {}", shown(&p[4..])),
        _ => format!("{tag} {}", shown(p)).trim_end().to_string(),
    })
}

async fn read(c: &mut RawClient, until: Until, out: &mut Vec<String>) {
    let mut ready = 0;
    loop {
        match until {
            Until::Ready(n) if ready == n => return,
            _ => {}
        }
        let limit = if matches!(until, Until::Quiet) {
            QUIET
        } else {
            LIMIT
        };
        match tokio::time::timeout(limit, c.try_recv()).await {
            Err(_) => {
                out.push("(nothing more)".into());
                return;
            }
            Ok(None) => {
                out.push(CLOSED.into());
                return;
            }
            Ok(Some(m)) => {
                out.extend(seen(&m));
                ready += usize::from(m.tag == b'Z');
                if matches!(until, Until::Tag(t) if t == m.tag) {
                    return;
                }
            }
        }
    }
}

async fn try_login(
    at: &Target<'_>,
    user: &str,
    database: &str,
    password: &str,
    more: &[(&str, &str)],
) -> (Option<RawClient>, Vec<String>) {
    let mut params = vec![("user", user), ("database", database)];
    params.extend_from_slice(more);
    match RawClient::connect_at(at.host, at.port, 196_608, &params, password).await {
        Err((code, _)) => (None, vec![format!("refused {code}")]),
        Ok(c) => {
            let mut told: Vec<_> = c
                .params
                .iter()
                .filter(|(k, _)| REPORTED.contains(&k.as_str()))
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            told.sort();
            told.dedup();
            told.insert(0, "logged in".into());
            (Some(c), told)
        }
    }
}

/// Runs `script` and returns what each step saw. The last steps are ours: every client still there asks for one row, so
/// that nothing a step left unread is missed.
async fn play(script: &Script, at: &Target<'_>) -> Vec<(String, Vec<String>)> {
    let mut clients: BTreeMap<char, RawClient> = BTreeMap::new();
    let mut record = Vec::new();
    for step in &script.steps {
        let mut out = Vec::new();
        match &step.act {
            Act::Login(more) => {
                let (c, told) =
                    try_login(at, script.database, script.database, at.password, more).await;
                out = told;
                clients.extend(c.map(|c| (step.who, c)));
            }
            Act::LoginAs(user, database, password) => {
                let password = password.unwrap_or(at.password);
                out = try_login(at, user, database, password, &[]).await.1;
            }
            Act::Send(frames, until) => match clients.get_mut(&step.who) {
                None => out.push("(not there)".into()),
                Some(c) => {
                    // As above.
                    let _ = c.try_send_all(frames).await;
                    read(c, *until, &mut out).await;
                }
            },
            Act::Drop => drop(clients.remove(&step.who)),
            Act::Cancel(right) => {
                let (pid, mut key) = clients[&step.who].backend_key.clone();
                if !right {
                    key[0] ^= 1;
                }
                let mut packet = ((12 + key.len()) as u32).to_be_bytes().to_vec();
                packet.extend_from_slice(&80_877_102u32.to_be_bytes());
                packet.extend_from_slice(&pid.to_be_bytes());
                packet.extend_from_slice(&key);
                let mut s = TcpStream::connect((at.host, at.port)).await.unwrap();
                s.write_all(&packet).await.unwrap();
                let mut answer = Vec::new();
                let end = tokio::time::timeout(LIMIT, s.read_to_end(&mut answer)).await;
                assert!(end.is_ok(), "a cancel connection stays open");
                out.push(format!("closed after {} bytes", answer.len()));
                // It is on its way to the server when the connection closes, not there.
                tokio::time::sleep(QUIET).await;
            }
            Act::Sleep(ms) => tokio::time::sleep(Duration::from_millis(*ms)).await,
        }
        record.push((format!("{}: {}", step.who, step.name), out));
    }
    let all = script
        .steps
        .iter()
        .filter(|s| matches!(s.act, Act::Login(_)));
    for who in all.map(|s| s.who).collect::<BTreeSet<_>>() {
        let mut out = Vec::new();
        let Some(c) = clients.get_mut(&who) else {
            record.push((format!("{who}: (end)"), vec!["(not there)".into()]));
            continue;
        };
        // If the connection is closed, reading says so.
        let _ = c.try_send_all(&[query("select 'end'")]).await;
        read(c, Until::Ready(1), &mut out).await;
        record.push((format!("{who}: (end)"), out));
    }
    record
}

/// A step that the two answer differently, and why. What each does is given in full: if either changes, the test fails
/// until this is looked at again.
struct Known {
    script: &'static str,
    step: &'static str,
    arco: &'static [&'static str],
    pgbouncer: &'static [&'static str],
    why: &'static str,
    /// The first major version of PostgreSQL with which the two no longer differ.
    until: u32,
}

const fn known(
    script: &'static str,
    step: &'static str,
    why: &'static str,
    arco: &'static [&'static str],
    pgbouncer: &'static [&'static str],
) -> Known {
    Known {
        script,
        step,
        arco,
        pgbouncer,
        why,
        until: u32::MAX,
    }
}

impl Known {
    const fn until(self, version: u32) -> Self {
        Self {
            until: version,
            ..self
        }
    }
}

const FUNCTION: &str = "The proxy refuses the function call protocol, which no driver of its users needs. PgBouncer forwards it.";
const NAMES: &str = "PgBouncer ends the connection over a statement name that exists or does not. The proxy answers with the error \
    PostgreSQL has for it, and the client goes on.";
const FAILED: &str = "PgBouncer keeps a name whose Parse failed or was skipped, and then ends the connection when it is used again. \
    As in PostgreSQL, with the proxy the name is free.";
const GOOD: &str = "PgBouncer ends the connection over the unknown name before the client has the result of the good batch before \
    it, which is carried out all the same. The proxy answers both, as PostgreSQL does.";
const DEALLOCATE: &str = "PgBouncer sends DEALLOCATE of one name to the server, which does not know the name the client gave: the \
    statement is not freed. The proxy knows it. PHP 8.3 frees its statements that way.";
const UNKNOWN: &str =
    "The proxy answers itself, without a server connection. SQLSTATE is the same.";
const SQL_PREPARE: &str = "What SQL PREPARE made belongs to a server connection, and outside a transaction the client holds none. \
    PgBouncer asks whichever connection comes, here by chance the right one. The proxy does not (the \
    specification, 6.4).";
const WAIT: &str = "After query_wait_timeout the proxy refuses the statement and keeps the client. PgBouncer ends the connection.";
const LEAK: &str = "PgBouncer follows only parameters that PostgreSQL reports. Any other stays on the server connection for \
    whoever comes next, and its own client is without it elsewhere. The proxy carries every SET it can read with \
    the client.";
const UNREAD: &str = "PgBouncer takes the values of reported parameters from the server's reports, so it keeps them whatever set \
    them. The proxy reads the statement; what it cannot read lasts until the end of the transaction, and the \
    client is told so.";
const DATESTYLE: &str = "PgBouncer repeats at login what the client asked for. The proxy tells what PostgreSQL made of it.";
const STARTUP: &str =
    "PgBouncer refuses startup parameters it does not follow. The proxy sets them on the server.";
const STARTUP_BAD: &str = "PostgreSQL judges the parameters of a login through the proxy, and its SQLSTATE is passed on. PgBouncer \
    refuses an unknown name itself, and finds a bad value out at the first query.";
const LOGIN: &str = "The proxy has the SQLSTATE of PostgreSQL for a wrong password, and the same answer whatever was wrong, so that \
    nobody can find out names. PgBouncer has 08P01 for all.";
const REPLICATION: &str = "The proxy refuses replication connections itself. PgBouncer makes one, for which this role has no \
    right.";

/// The first major version of PostgreSQL that reports `search_path` to clients.
const SEARCH_PATH_REPORTED: u32 = 18;

/// Every step whose results differ, and why. An entry fails the test when it no longer matches.
#[rustfmt::skip]
const KNOWN: &[Known] = &[
    known("simple", "a: function call", FUNCTION,
        &["E ERROR 0A000 (of the pooler)", "Z I"],
        &["V \\x00\\x00\\x00\\x017", "Z I"]),
    known("statement names", "a: a name that exists", NAMES,
        &["E ERROR 42P05 (of the pooler)", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("statement names", "b: run the closed", NAMES,
        &["E ERROR 26000 (of the pooler)", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("statement names", "c: describe the unknown", NAMES,
        &["E ERROR 26000 (of the pooler)", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("statement names", "d: the failed name is free", FAILED,
        &["1", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("statement names", "e: the skipped name is free", FAILED,
        &["1", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("statement names", "f: the unknown after a good one", GOOD,
        &["1", "2", "n", "C INSERT 0 1\\x00", "Z I", "E ERROR 26000 (of the pooler)", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("unknown statement in a transaction", "a: run the unknown", NAMES,
        &["E ERROR 26000 (of the pooler)", "Z E"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("deallocate", "a: one", DEALLOCATE,
        &["C DEALLOCATE\\x00", "Z I"],
        &["E ERROR 26000 prepared statement \"s1\" does not exist", "Z I"]),
    known("deallocate", "a: the unknown", UNKNOWN,
        &["E ERROR 26000 (of the pooler)", "Z I"],
        &["E ERROR 26000 prepared statement \"never\" does not exist", "Z I"]),
    known("deallocate", "a: with prepare", DEALLOCATE,
        &["C DEALLOCATE\\x00", "Z I"],
        &["E ERROR 26000 prepared statement \"s2\" does not exist", "Z I"]),
    known("deallocate", "b: run after all", NAMES,
        &["E ERROR 26000 (of the pooler)", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("prepare in SQL", "a: deallocate outside", SQL_PREPARE,
        &["E ERROR 26000 (of the pooler)", "Z I"],
        &["C DEALLOCATE\\x00", "Z I"]),
    known("prepare in SQL", "a: prepare outside", SQL_PREPARE,
        &["E ERROR 42P05 prepared statement \"p\" already exists", "Z I"],
        &["C PREPARE\\x00", "Z I"]),
    known("pool at its limit", "b: b waits too long", WAIT,
        &["E ERROR 53300 (of the pooler)", "Z I"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("settings", "b: b sees no timeout of a", LEAK,
        &["T statement_timeout:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x010", "C SHOW\\x00", "Z T"],
        &["T statement_timeout:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x027s", "C SHOW\\x00", "Z T"]),
    known("settings", "b: b sees no path of a", LEAK,
        &["T search_path:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x0f\\\"$user\\\", public", "C SHOW\\x00", "Z T"],
        &["T search_path:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\npg_catalog", "C SHOW\\x00", "Z T"])
        .until(SEARCH_PATH_REPORTED),
    known("settings", "a: a has its timeout elsewhere", LEAK,
        &["T statement_timeout:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x027s", "C SHOW\\x00", "Z I"],
        &["T statement_timeout:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x010", "C SHOW\\x00", "Z I"]),
    known("settings", "a: a has its path elsewhere", LEAK,
        &["T search_path:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\npg_catalog", "C SHOW\\x00", "Z I"],
        &["T search_path:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x0f\\\"$user\\\", public", "C SHOW\\x00", "Z I"])
        .until(SEARCH_PATH_REPORTED),
    known("settings that are hard to read", "a: by a function", UNREAD,
        &["S TimeZone=UTC", "S application_name=", "T set_config:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x0bGerman, DMY", "C SELECT 1\\x00", "S DateStyle=German, DMY", "Z I"],
        &["T set_config:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x0bGerman, DMY", "C SELECT 1\\x00", "S DateStyle=German, DMY", "Z I"]),
    known("settings that are hard to read", "a: a elsewhere", UNREAD,
        &["S DateStyle=ISO, MDY", "T current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x05\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x03UTC\\x00\\x00\\x00\\x08ISO, MDY\\x00\\x00\\x00\\x04UTF8\\x00\\x00\\x00\\x02on", "C SELECT 1\\x00", "Z I"],
        &["T current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00 current_setting:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x05\\x00\\x00\\x00\\x04mine\\x00\\x00\\x00\\nAsia/Tokyo\\x00\\x00\\x00\\x0bGerman, DMY\\x00\\x00\\x00\\x04UTF8\\x00\\x00\\x00\\x02on", "C SELECT 1\\x00", "Z I"]),
    known("startup parameters", "a: settings", DATESTYLE,
        &["logged in", "DateStyle=SQL, MDY", "TimeZone=Asia/Tokyo", "application_name=app", "client_encoding=UTF8", "standard_conforming_strings=on"],
        &["logged in", "DateStyle=SQL", "TimeZone=Asia/Tokyo", "application_name=app", "client_encoding=UTF8", "standard_conforming_strings=on"]),
    known("startup parameters", "b: a float setting", STARTUP,
        &["logged in", "DateStyle=ISO, MDY", "TimeZone=UTC", "application_name=", "client_encoding=UTF8", "standard_conforming_strings=on"],
        &["refused 08P01"]),
    known("startup parameters", "c: options", STARTUP,
        &["logged in", "DateStyle=ISO, MDY", "TimeZone=UTC", "application_name=", "client_encoding=UTF8", "standard_conforming_strings=on"],
        &["refused 08P01"]),
    known("startup parameters", "d: an unknown parameter", STARTUP_BAD,
        &["refused 42704"],
        &["refused 08P01"]),
    known("startup parameters", "e: a bad value", STARTUP_BAD,
        &["refused 22023"],
        &["logged in", "DateStyle=ISO, MDY", "TimeZone=Nowhere/Land", "application_name=", "client_encoding=UTF8", "standard_conforming_strings=on"]),
    known("startup parameters", "b: (end)", STARTUP,
        &["T ?column?:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x03end", "C SELECT 1\\x00", "Z I"],
        &["(not there)"]),
    known("startup parameters", "c: (end)", STARTUP,
        &["T ?column?:\\x00\\x00\\x00\\x00\\x00\\x19\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\x00", "D \\x00\\x01\\x00\\x00\\x00\\x03end", "C SELECT 1\\x00", "Z I"],
        &["(not there)"]),
    known("startup parameters", "e: (end)", STARTUP_BAD,
        &["(not there)"],
        &["E FATAL 08P01 (of the pooler)", "(closed)"]),
    known("refused logins", "a: wrong password", LOGIN,
        &["refused 28P01"],
        &["refused 08P01"]),
    known("refused logins", "b: unknown user", LOGIN,
        &["refused 28P01"],
        &["refused 08P01"]),
    known("refused logins", "c: unknown database", LOGIN,
        &["refused 28P01"],
        &["refused 08P01"]),
    known("replication", "a: login", REPLICATION,
        &["refused 0A000"],
        &["refused 08P01"]),
];

/// The reasons in [`KNOWN`] and the entries of `docs/limitations.md` are the same.
///
/// The anchor of an entry, `<a id="...">`, is the name of the constant in lower case: `LEAK` is at `#leak`. The names are
/// read from the source of the table, as an entry has only the text of its reason.
#[test]
fn the_limitations_page_names_every_known_difference() {
    let (_, table) = include_str!("differential.rs")
        .split_once("\nconst KNOWN: &[Known] = &[\n")
        .expect("the table");
    let (table, _) = table.split_once("\n];").expect("its end");
    let entries: Vec<&str> = table
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("known(\""))
        .map(|l| {
            let why = l.trim_end_matches(',').rsplit(", ").next();
            why.expect("a reason")
        })
        .collect();
    assert_eq!(entries.len(), KNOWN.len(), "{entries:?}");
    let reasons: BTreeSet<String> = entries.iter().map(|why| why.to_lowercase()).collect();

    let (_, section) = include_str!("../../../docs/limitations.md")
        .split_once("\n## Differences from PgBouncer\n")
        .expect("the section");
    let section = section.split("\n## ").next().unwrap_or_default();
    let anchors: Vec<String> = section
        .split("<a id=\"")
        .skip(1)
        .filter_map(|rest| Some(rest.split_once('"')?.0.to_string()))
        .collect();
    let named: BTreeSet<String> = anchors.iter().cloned().collect();
    assert_eq!(anchors.len(), named.len(), "an anchor is there twice");
    assert_eq!(named, reasons, "left: the page; right: `KNOWN`");
}

/// No connection of the tenant is left at the server, and the table `w` is empty.
async fn clean(pg: &TestPg, name: &str) {
    let admin = admin_client(pg, name).await;
    let sql = "select count(pg_terminate_backend(pid)) from pg_stat_activity where usename = $1";
    loop {
        let left: i64 = admin.query_one(sql, &[&name]).await.unwrap().get(0);
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let table = format!(
        "drop table if exists w; create table w (k int primary key, v text); alter table w owner to {name}"
    );
    admin.batch_execute(&table).await.unwrap();
    // The poolers have to notice.
    tokio::time::sleep(Duration::from_millis(100)).await;
}

fn pool(name: &str, size: usize, password: &str) -> String {
    format!(
        "\n[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{password}\" }}\npool_size = {size}\n"
    )
}

/// Skips the test, or fails it where `ARCO_DIFFERENTIAL_REQUIRED` says that it has to run.
fn skip(why: &str) {
    let required = std::env::var_os("ARCO_DIFFERENTIAL_REQUIRED").is_some();
    assert!(!required, "the comparison did not run: {why}");
    skipped(why);
}

#[tokio::test]
async fn the_proxy_behaves_as_pgbouncer() {
    let Some(pg) = plain_pg() else {
        return skip("ARCO_TEST_PG is not set");
    };
    let Ok(bouncer) = std::env::var("ARCO_TEST_PGBOUNCER") else {
        return skip("ARCO_TEST_PGBOUNCER is not set (scripts/test-pgbouncer.sh up)");
    };
    if upstream_tls_wanted() {
        return skip("ARCO_TEST_UPSTREAM_TLS is 1");
    }
    let (bouncer_host, bouncer_port) = bouncer.rsplit_once(':').expect("host:port");
    let mut passwords = BTreeMap::new();
    let mut toml = format!(
        "[node]\nquery_wait_timeout = \"2s\"\n{}",
        pg.upstream("main", 4)
    );
    for (name, size) in [(ONE, 1), (TWO, 2), (APART, 1)] {
        let password = create_tenant(&pg, name).await;
        toml += &pool(name, size, &password);
        passwords.insert(name, password);
    }
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    let sql = "select current_setting('server_version_num')::int / 10000";
    let admin = admin_client(&pg, "postgres").await;
    let version = admin
        .query_one(sql, &[])
        .await
        .expect("the server's version");
    let version = version.get::<_, i32>(0).unsigned_abs();

    // The name of one script: runs only that, and prints all of it.
    let only = std::env::var("ARCO_DIFFERENTIAL").ok();
    let mut wrong = String::new();
    let mut met = BTreeSet::new();
    let (mut steps, mut left_out) = (0, 0);
    for script in scripts() {
        if only.as_ref().is_some_and(|only| only != script.name) {
            continue;
        }
        let password = passwords[script.database].as_str();
        let at = |host, port| Target {
            host,
            port,
            password,
        };
        clean(&pg, script.database).await;
        let arco = play(&script, &at("127.0.0.1", proxy.port)).await;
        clean(&pg, script.database).await;
        let other = play(&script, &at(bouncer_host, bouncer_port.parse().unwrap())).await;
        assert_eq!(arco.len(), other.len());
        let names: BTreeSet<_> = arco.iter().map(|(step, _)| step).collect();
        assert_eq!(
            names.len(),
            arco.len(),
            "two steps of {} have one name",
            script.name
        );
        if only.is_some() {
            println!("arco-proxy: {arco:#?}\npgbouncer: {other:#?}");
        }
        let mut gone = BTreeMap::new();
        for ((step, arco), (_, other)) in arco.iter().zip(&other) {
            // Of a client that one of them has closed there is nothing left to compare.
            let who = step.split(':').next().expect("a client").to_string();
            if let Some(by_pgbouncer) = gone.get(&who) {
                left_out += 1;
                // One that PgBouncer closed goes on with the proxy.
                if *by_pgbouncer && step.ends_with(": (end)") {
                    let row = arco
                        .iter()
                        .any(|m| m.starts_with("D ") && m.ends_with("end"));
                    assert!(row, "{} / {step}: {arco:#?}", script.name);
                }
                continue;
            }
            steps += 1;
            if arco != other
                && [arco, other]
                    .iter()
                    .any(|o| o.last().is_some_and(|m| m == CLOSED))
            {
                gone.insert(who, arco.last().is_none_or(|m| m != CLOSED));
            }
            let known = KNOWN
                .iter()
                .position(|k| k.script == script.name && k.step == step && version < k.until);
            let (arco_wanted, other_wanted) = match known {
                Some(i) => (KNOWN[i].arco, KNOWN[i].pgbouncer),
                None if arco == other => continue,
                None => (&[][..], &[][..]),
            };
            met.extend(known);
            if arco != arco_wanted || other != other_wanted {
                let _ = writeln!(
                    wrong,
                    "\n{} / {step}{}\n  arco-proxy: {arco:#?}\n  pgbouncer:  {other:#?}",
                    script.name,
                    if known.is_some() {
                        " (not as in KNOWN)"
                    } else {
                        ""
                    }
                );
            }
        }
    }
    println!(
        "{steps} steps compared with PostgreSQL {version}, {} known differences; {left_out} steps left out after one of the \
         two had closed the client",
        met.len()
    );
    assert!(wrong.is_empty(), "{wrong}");
    if only.is_none() {
        for (i, k) in KNOWN.iter().enumerate().filter(|(_, k)| version < k.until) {
            assert!(
                met.contains(&i),
                "no such step: {} / {} ({})",
                k.script,
                k.step,
                k.why
            );
            assert_ne!(
                k.arco, k.pgbouncer,
                "{} / {}: no difference",
                k.script, k.step
            );
        }
    }
}
