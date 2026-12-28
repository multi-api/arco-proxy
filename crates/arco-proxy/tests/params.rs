//! Session parameters per client in transaction pooling, through the real binary. Every pool here has one server
//! connection, so all clients of a test share one backend. They need the throwaway PostgreSQL
//! (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use arco_proxy_core::protocol::Message;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use test_support::raw::{Frame, RawClient, bind, execute, flush, parse, query, sync, tags, values};
use test_support::{
    TestPg, TestProxy, admin_client, assert_upstream_encryption, create_tenant, skipped,
    spawn_proxy, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const PROTOCOL_3_0: u32 = 196_608;

/// The test PostgreSQL allows 60 connections; each test uses up to about four, so at most four run at once.
static GATE: Semaphore = Semaphore::const_new(4);

struct Env {
    pg: TestPg,
    proxy: TestProxy,
    /// The role and the database share the name.
    name: String,
    pw: String,
    _permit: SemaphorePermit<'static>,
}

impl Env {
    async fn client(&self) -> Client {
        let mut cfg = tokio_postgres::Config::new();
        cfg.host("127.0.0.1")
            .port(self.proxy.port)
            .user(&self.name)
            .dbname(&self.name)
            .password(&self.pw)
            .ssl_mode(SslMode::Disable)
            .connect_timeout(Duration::from_secs(10));
        let (client, conn) = cfg.connect(NoTls).await.expect("connect via the proxy");
        tokio::spawn(conn);
        client
    }

    async fn raw(&self) -> RawClient {
        self.raw_with(&[]).await.expect("raw connect via the proxy")
    }

    /// A raw-protocol client with extra startup parameters.
    async fn raw_with(&self, extra: &[(&str, &str)]) -> Result<RawClient, (String, String)> {
        let mut params = vec![
            ("user", self.name.as_str()),
            ("database", self.name.as_str()),
        ];
        params.extend_from_slice(extra);
        RawClient::connect_with(self.proxy.port, PROTOCOL_3_0, &params, &self.pw).await
    }
}

/// Creates tenant `t8_<test>` and starts a proxy with one pool of size 1 for it.
async fn setup(test: &str) -> Option<Env> {
    setup_with(test, "").await
}

/// [`setup`] with more settings of the node.
async fn setup_with(test: &str, node: &str) -> Option<Env> {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("t8_{test}");
    let pw = create_tenant(&pg, &name).await;
    let toml = format!(
        "[node]\n{node}\n{}\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 1\n",
        pg.upstream("main", 10)
    );
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    Some(Env {
        pg,
        proxy,
        name,
        pw,
        _permit: permit,
    })
}

/// The first column of the first row of a simple query.
async fn first(c: &Client, sql: &str) -> String {
    for m in c.simple_query(sql).await.expect("simple query") {
        if let SimpleQueryMessage::Row(r) = m {
            return r.get(0).unwrap_or("").to_string();
        }
    }
    panic!("no row returned");
}

/// `SHOW name` through a raw client; also checks that nothing but the query's own replies arrived.
async fn show(c: &mut RawClient, name: &str) -> String {
    let r = c.query(&format!("show {name}")).await;
    assert_eq!(tags(&r), "TDCZ", "only the replies of the client's query");
    values(&r).remove(0)
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(env) = setup("encrypted").await else {
        return;
    };
    let c = env.client().await;
    first(&c, "select 1").await;
    assert_upstream_encryption(&env.pg, &env.name).await;
}

#[tokio::test]
async fn set_is_replayed_for_its_client() {
    let Some(env) = setup("replayed").await else {
        return;
    };
    let x = env.client().await;
    let y = env.client().await;
    x.batch_execute("set statement_timeout = 1234")
        .await
        .unwrap();
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(first(&x, "show statement_timeout").await, "1234ms");
    y.batch_execute("set statement_timeout = 99").await.unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "1234ms");
    assert_eq!(first(&y, "show statement_timeout").await, "99ms");
    // Inside a transaction as well, and both ran on the one backend.
    x.batch_execute("BEGIN").await.unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "1234ms");
    let pid_x = first(&x, "select pg_backend_pid()").await;
    x.batch_execute("COMMIT").await.unwrap();
    assert_eq!(first(&y, "select pg_backend_pid()").await, pid_x);
}

/// Laravel's `PostgresConnector` sends its settings through PDO prepare/execute: a named statement per setting.
#[tokio::test]
async fn laravel_connect_sequence() {
    let Some(env) = setup("laravel").await else {
        return;
    };
    let mut x = env.raw().await;
    let y = env.client().await;
    for (i, sql) in [
        "set names 'utf8'",
        "set time zone 'UTC'",
        "set search_path to \"public\"",
        "set application_name to 'laravel'",
        "set synchronous_commit to 'off'",
        "set session characteristics as transaction isolation level serializable",
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("pdo_stmt_{:08x}", i + 1);
        let r = x.exchange(&[parse(&name, sql, &[]), sync()]).await;
        assert_eq!(tags(&r), "1Z", "{sql}");
        let r = x
            .exchange(&[bind("", &name, &[]), execute("", 0), sync()])
            .await;
        let t = tags(&r);
        assert!(
            t.starts_with("2C") && t.ends_with('Z') && !t.contains('E'),
            "{sql}: {t}"
        );
        let r = x.query(&format!("DEALLOCATE {name}")).await;
        assert_eq!(tags(&r), "CZ");
        // Another client with other settings uses the backend in between.
        y.batch_execute("set search_path to pg_catalog")
            .await
            .unwrap();
        y.batch_execute("set time zone 'America/Santiago'")
            .await
            .unwrap();
    }
    for _ in 0..2 {
        assert_eq!(show(&mut x, "search_path").await, "public");
        assert_eq!(show(&mut x, "timezone").await, "UTC");
        assert_eq!(show(&mut x, "client_encoding").await, "UTF8");
        assert_eq!(show(&mut x, "application_name").await, "laravel");
        assert_eq!(show(&mut x, "synchronous_commit").await, "off");
        assert_eq!(
            show(&mut x, "default_transaction_isolation").await,
            "serializable"
        );
        assert_eq!(first(&y, "show search_path").await, "pg_catalog");
        assert_eq!(first(&y, "show timezone").await, "America/Santiago");
        assert_eq!(first(&y, "show application_name").await, "");
        assert_eq!(first(&y, "show synchronous_commit").await, "on");
    }
    // On later transactions too.
    assert_eq!(tags(&x.query("BEGIN").await), "CZ");
    assert_eq!(show(&mut x, "search_path").await, "public");
    assert_eq!(show(&mut x, "transaction_isolation").await, "serializable");
    assert_eq!(tags(&x.query("COMMIT").await), "CZ");
}

#[tokio::test]
async fn set_in_rolled_back_transaction_is_not_tracked() {
    let Some(env) = setup("rolledback").await else {
        return;
    };
    let x = env.client().await;
    let y = env.client().await;
    x.batch_execute("BEGIN").await.unwrap();
    x.batch_execute("set statement_timeout = 555")
        .await
        .unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "555ms");
    x.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "0");
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(first(&x, "show statement_timeout").await, "0");

    // A failed transaction ended with COMMIT rolls back as well.
    x.batch_execute("BEGIN").await.unwrap();
    x.batch_execute("set statement_timeout = 556")
        .await
        .unwrap();
    assert!(x.batch_execute("select 1/0").await.is_err());
    x.batch_execute("COMMIT").await.unwrap();
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(first(&x, "show statement_timeout").await, "0");

    // A committed one is kept.
    x.batch_execute("BEGIN").await.unwrap();
    x.batch_execute("set statement_timeout = 557")
        .await
        .unwrap();
    x.batch_execute("COMMIT").await.unwrap();
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(first(&x, "show statement_timeout").await, "557ms");
}

/// An extended-protocol batch is one implicit transaction: an error after the SET undoes it.
#[tokio::test]
async fn set_in_failed_extended_batch_is_not_tracked() {
    let Some(env) = setup("failedbatch").await else {
        return;
    };
    let mut x = env.raw().await;
    let y = env.client().await;
    let r = x
        .exchange(&[
            parse("", "set statement_timeout = 321", &[]),
            bind("", "", &[]),
            execute("", 0),
            parse("", "select 1/0", &[]),
            bind("", "", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    // `1/0` fails at Bind (constant folding).
    assert_eq!(tags(&r), "12C1EZ");
    assert_eq!(show(&mut x, "statement_timeout").await, "0");
    let r = x
        .exchange(&[
            parse("", "set statement_timeout = 322", &[]),
            bind("", "", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "12CZ");
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(show(&mut x, "statement_timeout").await, "322ms");
}

#[tokio::test]
async fn unreadable_set_is_reset_at_release() {
    let Some(env) = setup("unreadable").await else {
        return;
    };
    let x = env.client().await;
    let y = env.client().await;
    // One query with two statements: not tracked, so the connection is reset when it goes back.
    x.simple_query("SET statement_timeout = 777; SELECT 1")
        .await
        .unwrap();
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    // A role change is never tracked either; RESET ALL alone would not undo it.
    x.batch_execute(&format!("SET ROLE {}", env.name))
        .await
        .unwrap();
    assert_eq!(first(&y, "select current_user").await, env.name);
    assert_eq!(first(&y, "show role").await, "none");
}

#[tokio::test]
async fn reset_all_clears() {
    let Some(env) = setup("resetall").await else {
        return;
    };
    let x = env.client().await;
    let y = env.client().await;
    x.batch_execute("set statement_timeout = 1234")
        .await
        .unwrap();
    x.batch_execute("set lock_timeout = 4321").await.unwrap();
    y.batch_execute("set statement_timeout = 99").await.unwrap();
    x.batch_execute("RESET ALL").await.unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "0");
    assert_eq!(first(&y, "show statement_timeout").await, "99ms");
    assert_eq!(first(&x, "show statement_timeout").await, "0");
    assert_eq!(first(&x, "show lock_timeout").await, "0");
    // RESET returns to the client's own startup value, as in PostgreSQL.
    let mut z = env.raw_with(&[("application_name", "zed")]).await.unwrap();
    assert_eq!(show(&mut z, "application_name").await, "zed");
    assert_eq!(
        tags(&z.query("set application_name = 'other'").await),
        "CSZ"
    );
    assert_eq!(show(&mut z, "application_name").await, "other");
    // The server's default, and then the value that is back for the next transaction (see
    // `reset_all_reports_the_values_in_force`).
    assert_eq!(tags(&z.query("RESET ALL").await), "CSSZ");
    assert_eq!(first(&y, "show application_name").await, "");
    let mut told = Told::of(&z);
    assert_eq!(told.show(&mut z, "application_name").await, "zed");
}

#[tokio::test]
async fn savepoint_rollback_marks_dirty() {
    let Some(env) = setup("savepoint").await else {
        return;
    };
    let x = env.client().await;
    let y = env.client().await;
    for sql in [
        "BEGIN",
        "SAVEPOINT s",
        "set statement_timeout = 111",
        "ROLLBACK TO SAVEPOINT s",
        "set lock_timeout = 222",
        "COMMIT",
    ] {
        x.batch_execute(sql).await.unwrap();
    }
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(first(&y, "show lock_timeout").await, "0");
    assert_eq!(first(&x, "show statement_timeout").await, "0");
    assert_eq!(first(&x, "show lock_timeout").await, "222ms");
}

#[tokio::test]
async fn discard_all_clears_parameters() {
    let Some(env) = setup("discard").await else {
        return;
    };
    let x = env.client().await;
    let y = env.client().await;
    x.batch_execute("set statement_timeout = 99").await.unwrap();
    x.batch_execute("DISCARD ALL").await.unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "0");
    y.batch_execute("set statement_timeout = 98").await.unwrap();
    assert_eq!(first(&x, "show statement_timeout").await, "0");
    assert_eq!(first(&y, "show statement_timeout").await, "98ms");
}

#[tokio::test]
async fn startup_parameters_and_options_are_replayed() {
    let Some(env) = setup("startup").await else {
        return;
    };
    let mut x = env
        .raw_with(&[
            (
                "options",
                "-c statement_timeout=4321 --lock-timeout=1234 -c search_path=pg_catalog,public",
            ),
            ("application_name", "it's \\ me"),
        ])
        .await
        .unwrap();
    let y = env.client().await;
    for _ in 0..2 {
        assert_eq!(show(&mut x, "statement_timeout").await, "4321ms");
        assert_eq!(show(&mut x, "lock_timeout").await, "1234ms");
        assert_eq!(show(&mut x, "search_path").await, "pg_catalog, public");
        assert_eq!(show(&mut x, "application_name").await, "it's \\ me");
        assert_eq!(first(&y, "show statement_timeout").await, "0");
        assert_eq!(first(&y, "show search_path").await, "\"$user\", public");
    }
    // Anything else in options is refused at startup.
    for options in [
        "-x",
        "-c",
        "-c nonsense",
        "--x",
        "statement_timeout=1",
        "-c a=1 -P",
    ] {
        let err = env
            .raw_with(&[("options", options)])
            .await
            .err()
            .unwrap_or_else(|| panic!("{options} accepted"));
        assert_eq!(err.0, "0A000", "{options}");
    }
}

#[tokio::test]
async fn replication_connections_are_refused() {
    let Some(env) = setup("replication").await else {
        return;
    };
    // What PostgreSQL reads as "true", "database", or cannot read at all.
    for value in ["database", "true", "on", "1", "yes", "o", "", "nonsense"] {
        let err = env
            .raw_with(&[("replication", value)])
            .await
            .err()
            .unwrap_or_else(|| panic!("replication={value:?} accepted"));
        let wanted = "the proxy does not support replication connections";
        assert_eq!(err, ("0A000".into(), wanted.into()), "{value:?}");
    }
    env.proxy
        .expect_log(&["\"client_refused\"", "\"reason\":\"protocol\""])
        .await;
    // What PostgreSQL reads as "not a replication connection" gets an ordinary session.
    for value in ["false", "off", "0", "no", "FALSE", "f", "n", "of"] {
        let mut c = env
            .raw_with(&[("replication", value)])
            .await
            .unwrap_or_else(|e| panic!("replication={value:?}: {e:?}"));
        assert_eq!(values(&c.query("select 1").await), ["1"], "{value:?}");
    }
}

#[tokio::test]
async fn rejected_startup_parameter_closes_the_client() {
    let Some(env) = setup("rejected").await else {
        return;
    };
    // The replay runs at login, so the FATAL comes before the first ReadyForQuery, as from PostgreSQL.
    let err = env.raw_with(&[("no_such_parameter", "1")]).await.err();
    assert_eq!(
        err,
        Some(("42704".into(), "could not apply session parameters".into()))
    );
    // The connection stays usable for the others, with nothing of the failed client on it.
    let y = env.client().await;
    assert_eq!(first(&y, "select 1").await, "1");
    assert_eq!(first(&y, "show statement_timeout").await, "0");
}

const FLUSH: &str = "select pg_stat_force_next_flush() from public.t limit 1";

async fn xact_commits(admin: &Client, db: &str) -> i64 {
    admin
        .query_one(
            "select xact_commit from pg_stat_database where datname = $1",
            &[&db],
        )
        .await
        .unwrap()
        .get(0)
}

/// Transactions the backend ran while `work` ran. Every simple query is one transaction, and the replay of a diff
/// is one more, so `pg_stat_database.xact_commit` counts round trips. The backend's statistics are flushed by
/// `pg_stat_force_next_flush()` (PostgreSQL 15+) before its ReadyForQuery; that call counts one. It reads table `t`:
/// a backend with no pending relation statistics skips the flush, database counters included.
async fn transactions_during(
    env: &Env,
    admin: &Client,
    flusher: &Client,
    work: impl AsyncFnOnce(),
) -> i64 {
    flusher.batch_execute(FLUSH).await.unwrap();
    let before = xact_commits(admin, &env.name).await;
    work().await;
    flusher.batch_execute(FLUSH).await.unwrap();
    xact_commits(admin, &env.name).await - before
}

/// Two clients with equal parameters (same text: values are compared as text, so the same value spelled
/// differently would cost a replay) share the backend without any replay.
///
/// Three-try fallback: `xact_commit` is database-wide, and an autovacuum worker visiting the database can add a
/// commit inside the window. The exact count is accepted on any one of three tries; a proxy that replays adds at
/// least one transaction on every try, so it fails all three.
#[tokio::test]
async fn equal_state_costs_no_round_trip() {
    let Some(env) = setup("equalstate").await else {
        return;
    };
    // Autovacuum runs transactions in the database too; keep it off the tenant's table.
    admin_client(&env.pg, &env.name)
        .await
        .batch_execute("ALTER TABLE t SET (autovacuum_enabled = false)")
        .await
        .unwrap();
    let admin = admin_client(&env.pg, "postgres").await;
    let version: i32 = first(&admin, "show server_version_num")
        .await
        .parse()
        .unwrap();
    if version < 150_000 {
        // The measure needs pg_stat_force_next_flush(); before 15 the statistics reach pg_stat_database late and
        // in batches. What is tested does not depend on the server version.
        skipped(&format!(
            "this measure needs PostgreSQL 15 or later (server_version_num {version})"
        ));
        return;
    }
    let a = env.client().await;
    let b = env.client().await;
    let c = env.client().await;
    a.batch_execute("set search_path to \"public\"")
        .await
        .unwrap();
    b.batch_execute("set search_path to \"public\"")
        .await
        .unwrap();
    c.batch_execute("set search_path to pg_catalog")
        .await
        .unwrap();
    // The three-try fallback (see the doc comment).
    let mut seen = Vec::new();
    for _ in 0..3 {
        let n = transactions_during(&env, &admin, &a, async || {
            for _ in 0..5 {
                a.simple_query("select 1").await.unwrap();
                b.simple_query("select 1").await.unwrap();
            }
        })
        .await;
        seen.push(n);
        if n == 11 {
            break;
        }
    }
    assert_eq!(
        seen.last(),
        Some(&11),
        "10 statements and one flush, nothing else: {seen:?}"
    );
    // The measure sees replays: alternating with a client of another search_path costs one per switch.
    let n = transactions_during(&env, &admin, &a, async || {
        for _ in 0..5 {
            a.simple_query("select 1").await.unwrap();
            c.simple_query("select 1").await.unwrap();
        }
    })
    .await;
    assert!(n >= 20, "replays are counted: {n}");
}

/// What a raw client has been told about reported parameters: the ParameterStatus set at login, then every
/// ParameterStatus since.
struct Told(HashMap<String, String>);

impl Told {
    fn of(c: &RawClient) -> Self {
        Self(c.params.iter().cloned().collect())
    }

    fn absorb(&mut self, msgs: &[Message]) {
        for m in msgs.iter().filter(|m| m.tag == b'S') {
            let mut parts = m.payload.split(|b| *b == 0);
            let name = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
            let value = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
            self.0.insert(name, value);
        }
    }

    fn get(&self, name: &str) -> &str {
        self.0.get(name).map_or("<never told>", String::as_str)
    }

    /// `SHOW name`, taking in any ParameterStatus that came with the reply.
    async fn show(&mut self, c: &mut RawClient, name: &str) -> String {
        let r = c.query(&format!("show {name}")).await;
        self.absorb(&r);
        assert!(tags(&r).ends_with("TDCZ"), "{}", tags(&r));
        values(&r).remove(0)
    }

    /// Asserts that for every reported parameter in `names` what the client was told is what `SHOW` returns,
    /// checking each in a fresh transaction (the backend moves between clients in between).
    async fn assert_truthful(&mut self, c: &mut RawClient, names: &[&str]) {
        for name in names {
            let shown = self.show(c, name).await;
            assert_eq!(self.get(name), shown, "{name}: told vs SHOW");
        }
    }
}

const REPORTED: [&str; 6] = [
    "standard_conforming_strings",
    "DateStyle",
    "client_encoding",
    "TimeZone",
    "IntervalStyle",
    "application_name",
];

#[tokio::test]
async fn startup_parameter_is_reported_truthfully() {
    let Some(env) = setup("reported").await else {
        return;
    };
    let mut x = env
        .raw_with(&[
            ("standard_conforming_strings", "off"),
            ("DateStyle", "German"),
        ])
        .await
        .unwrap();
    let mut told = Told::of(&x);
    assert_eq!(told.get("standard_conforming_strings"), "off", "at login");
    assert_eq!(told.get("DateStyle"), "German, DMY", "at login");
    let y = env.client().await;
    for _ in 0..3 {
        assert_eq!(first(&y, "show DateStyle").await, "ISO, MDY");
        assert_eq!(first(&y, "show standard_conforming_strings").await, "on");
        told.assert_truthful(&mut x, &REPORTED).await;
        assert_eq!(told.get("standard_conforming_strings"), "off");
        assert_eq!(told.get("DateStyle"), "German, DMY");
        let r = x.query("BEGIN").await;
        told.absorb(&r);
        assert_eq!(told.show(&mut x, "DateStyle").await, "German, DMY");
        told.absorb(&x.query("COMMIT").await);
    }
}

#[tokio::test]
async fn reported_parameter_change_from_replay_reaches_the_client() {
    let Some(env) = setup("replayreport").await else {
        return;
    };
    let mut a = env
        .raw_with(&[("application_name", "alpha"), ("TimeZone", "Asia/Tokyo")])
        .await
        .unwrap();
    let mut told_a = Told::of(&a);
    let mut b = env.raw().await;
    let mut told_b = Told::of(&b);
    for sql in [
        "SET DateStyle = 'SQL, DMY'",
        "SET IntervalStyle = 'postgres_verbose'",
        "SET TimeZone = 'America/Santiago'",
        "SET application_name = 'bee'",
        "SET standard_conforming_strings = off",
        "SET client_encoding = 'LATIN1'",
    ] {
        told_b.absorb(&b.query(sql).await);
    }
    for _ in 0..2 {
        told_a.assert_truthful(&mut a, &REPORTED).await;
        assert_eq!(told_a.get("application_name"), "alpha");
        assert_eq!(told_a.get("TimeZone"), "Asia/Tokyo");
        told_b.assert_truthful(&mut b, &REPORTED).await;
        assert_eq!(told_b.get("DateStyle"), "SQL, DMY");
        assert_eq!(told_b.get("client_encoding"), "LATIN1");
    }
}

#[tokio::test]
async fn reset_all_reports_the_values_in_force() {
    let Some(env) = setup("resetreport").await else {
        return;
    };
    let mut z = env
        .raw_with(&[
            ("application_name", "zed"),
            ("standard_conforming_strings", "off"),
        ])
        .await
        .unwrap();
    let mut told = Told::of(&z);
    assert_eq!(told.get("application_name"), "zed");
    told.absorb(&z.query("SET application_name = 'other'").await);
    told.assert_truthful(&mut z, &REPORTED).await;
    // The server goes back to its own defaults, but the client's next statement runs with its startup values: it is
    // told those before the ReadyForQuery, in time to write that statement.
    let r = z.query("RESET ALL").await;
    told.absorb(&r);
    assert_eq!(tags(&r), "CSSSSZ");
    assert_eq!(told.get("application_name"), "zed");
    assert_eq!(told.get("standard_conforming_strings"), "off");
    told.assert_truthful(&mut z, &REPORTED).await;
    assert_eq!(told.get("application_name"), "zed");
    assert_eq!(told.get("standard_conforming_strings"), "off");
    // In a transaction the defaults are in force up to its end.
    z.query("BEGIN").await;
    told.absorb(&z.query("RESET application_name").await);
    assert_eq!(told.get("application_name"), "");
    assert_eq!(told.show(&mut z, "application_name").await, "");
    told.absorb(&z.query("COMMIT").await);
    assert_eq!(told.get("application_name"), "zed");
    // DISCARD ALL likewise.
    told.absorb(&z.query("DISCARD ALL").await);
    told.assert_truthful(&mut z, &REPORTED).await;
    assert_eq!(told.get("application_name"), "zed");
}

/// A client that gave its encoding at login and resets it writes its next statement in the one that statement is read in.
#[tokio::test]
async fn a_reset_startup_encoding_is_told_before_the_next_statement() {
    let Some(env) = setup("resetenc").await else {
        return;
    };
    let mut a = env
        .raw_with(&[("client_encoding", "LATIN1")])
        .await
        .unwrap();
    let mut told = Told::of(&a);
    for sql in ["RESET client_encoding", "RESET ALL", "DISCARD ALL"] {
        told.absorb(&a.query(sql).await);
        assert_eq!(told.get("client_encoding"), "LATIN1", "{sql}");
        told.absorb(&a.exchange(&one_batch(&[sql])).await);
        assert_eq!(told.get("client_encoding"), "LATIN1", "{sql} in a batch");
        assert_eq!(told.show(&mut a, "client_encoding").await, "LATIN1");
    }
}

/// A SET in a block committed with an extended-protocol COMMIT is kept.
#[tokio::test]
async fn set_committed_through_extended_commit_is_tracked() {
    let Some(env) = setup("extcommit").await else {
        return;
    };
    let mut x = env.raw().await;
    let y = env.client().await;
    let step = |sql: &str| {
        vec![
            parse("", sql, &[]),
            bind("", "", &[]),
            execute("", 0),
            sync(),
        ]
    };
    for sql in ["BEGIN", "set statement_timeout = 4242", "COMMIT"] {
        let r = x.exchange(&step(sql)).await;
        assert_eq!(tags(&r), "12CZ", "{sql}");
    }
    assert_eq!(first(&y, "show statement_timeout").await, "0");
    assert_eq!(show(&mut x, "statement_timeout").await, "4242ms");
    // One batch from BEGIN to COMMIT as well.
    let mut batch = Vec::new();
    for sql in ["BEGIN", "set lock_timeout = 4343", "COMMIT"] {
        batch.extend(step(sql).into_iter().take(3));
    }
    batch.push(sync());
    assert_eq!(tags(&x.exchange(&batch).await), "12C12C12CZ");
    assert_eq!(first(&y, "show lock_timeout").await, "0");
    assert_eq!(show(&mut x, "lock_timeout").await, "4343ms");
}

/// PostgreSQL reports that a parameter changed, whatever changed it: `set_config()` leaves nothing of it for the next
/// client.
#[tokio::test]
async fn a_reported_parameter_set_by_a_function_reaches_nobody_else() {
    let Some(env) = setup("setconfig").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    let call = "select set_config('datestyle', 'German, DMY', false)";
    let by_protocol = [
        parse("", call, &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
    ];
    let in_block = format!("begin; {call}; commit");
    for how in ["query", "protocol", "transaction"] {
        let reply = match how {
            "query" => a.query(call).await,
            "protocol" => a.exchange(&by_protocol).await,
            _ => a.query(&in_block).await,
        };
        assert!(tags(&reply).ends_with("SZ"), "{how}: {}", tags(&reply));
        assert_eq!(show(&mut b, "datestyle").await, "ISO, MDY", "{how}");
        a.query("select 1").await;
    }
}

/// `sql` in one extended-protocol batch, before a single Sync.
fn one_batch(sql: &[&str]) -> Vec<Frame> {
    let mut frames: Vec<Frame> = sql
        .iter()
        .flat_map(|s| [parse("", s, &[]), bind("", "", &[]), execute("", 0)])
        .collect();
    frames.push(sync());
    frames
}

const TO_ROME: &str = "select set_config('TimeZone', 'Europe/Rome', false)";
const TO_UTC: &str = "select set_config('TimeZone', 'UTC', false)";
const TO_TOKYO: &str = "set timezone = 'Asia/Tokyo'";
const BACK_TO_TOKYO: &str = "select set_config('TimeZone', 'Asia/Tokyo', false)";

/// One batch with more `SET`s than are remembered, and what undoes them at its end: the client goes on as before.
#[tokio::test]
async fn a_batch_with_too_many_sets_leaves_the_client_as_it_was() {
    let Some(env) = setup("setmany").await else {
        return;
    };
    let mut c = env.raw().await;
    c.query("set statement_timeout = 1234").await;
    for name in ["search_path", "statement_timeout"] {
        let before = show(&mut c, name).await;
        let sets: Vec<_> = (0..1100).map(|i| format!("set {name} = {i}")).collect();
        let sets: Vec<_> = sets
            .iter()
            .map(|s| s.replace("path = ", "path = tenant_"))
            .collect();
        let mut sql: Vec<&str> = sets.iter().map(String::as_str).collect();
        let reset = format!("reset {name}");
        sql.push(&reset);
        let reply = c.exchange(&one_batch(&sql)).await;
        assert!(tags(&reply).ends_with('Z') && !tags(&reply).contains('E'));
        let r = c.query(&format!("show {name}")).await;
        assert_eq!(values(&r), [before], "{name}");
    }
    // Many that end with their transaction take no room from one that does not.
    let locals: Vec<_> = (0..1100)
        .map(|i| format!("set local x.tenant = {i}"))
        .collect();
    let mut sql = vec!["begin"];
    sql.extend(locals.iter().map(String::as_str));
    sql.extend(["set x.kept = 'v'", "commit"]);
    c.exchange(&one_batch(&sql)).await;
    assert_eq!(show(&mut c, "x.kept").await, "v");
}

/// A tracked statement for a parameter does not vouch for what a function makes of the same parameter in the same
/// transaction. `plain` never sets one; `tokyo` has set the very text that the proxy may believe is in force.
#[tokio::test]
async fn a_function_after_a_tracked_statement_reaches_nobody_else() {
    let Some(env) = setup("setmixed").await else {
        return;
    };
    let in_block = |sql: &[&'static str]| -> Vec<Vec<Frame>> {
        let all = [&["begin"], sql, &["commit"]].concat();
        all.into_iter().map(|s| vec![query(s)]).collect()
    };
    let routes = [
        ("reset all", in_block(&["reset all", TO_ROME])),
        ("reset", in_block(&["reset timezone", TO_ROME])),
        ("set", in_block(&[TO_TOKYO, TO_ROME])),
        ("one batch", vec![one_batch(&[TO_TOKYO, TO_ROME])]),
        ("discard all", vec![one_batch(&["discard all", TO_ROME])]),
        // The value ends as it was: PostgreSQL reports nothing at all.
        ("one batch, back", vec![one_batch(&[TO_TOKYO, TO_UTC])]),
        (
            "a batch in a block",
            vec![
                one_batch(&["begin", TO_TOKYO, TO_ROME]),
                vec![query("commit")],
            ],
        ),
        ("chain", in_block(&[TO_TOKYO, "commit and chain", TO_ROME])),
        (
            "chain, then reset",
            in_block(&[TO_ROME, "commit and chain", "reset all", TO_ROME]),
        ),
        (
            "chain, rolled back",
            in_block(&[TO_TOKYO, TO_ROME, "commit and chain", "rollback and chain"]),
        ),
        (
            "set local, then set_config",
            in_block(&["set local timezone = 'Asia/Tokyo'", TO_ROME]),
        ),
        (
            "released",
            in_block(&["savepoint s", TO_TOKYO, TO_ROME, "release s"]),
        ),
        (
            "rolled back to",
            in_block(&[TO_TOKYO, "savepoint s", TO_ROME, "rollback to s", TO_ROME]),
        ),
        (
            "several in a query",
            vec![vec![query(
                "set timezone = 'Asia/Tokyo'; select set_config('TimeZone', 'Europe/Rome', false)",
            )]],
        ),
        (
            "a DO block",
            in_block(&[TO_TOKYO, "do $$ begin set timezone = 'Europe/Rome'; end $$"]),
        ),
        (
            "a portal in parts",
            vec![vec![
                parse("", TO_TOKYO, &[]),
                bind("", "", &[]),
                execute("", 0),
                parse(
                    "",
                    "select set_config('TimeZone', 'Europe/Rome', false) from generate_series(1, 2)",
                    &[],
                ),
                bind("", "", &[]),
                execute("", 1),
                sync(),
            ]],
        ),
    ];
    // The client has a value of its own, and `DISCARD ALL` clears its record at once.
    let discarded = [
        (
            "discard all, rollback, back",
            vec![
                vec![query(TO_TOKYO)],
                one_batch(&["discard all", "rollback", BACK_TO_TOKYO]),
            ],
        ),
        (
            "discard all, rollback, back, in two batches",
            vec![
                vec![query(TO_TOKYO)],
                one_batch(&["discard all", "begin", BACK_TO_TOKYO]),
                one_batch(&["rollback", BACK_TO_TOKYO]),
            ],
        ),
    ];
    let mut wrong = Vec::new();
    for (route, exchanges) in routes.into_iter().chain(discarded) {
        for next in ["plain", "tokyo"] {
            let (mut a, mut b) = (env.raw().await, env.raw().await);
            let expected = if next == "tokyo" {
                b.query(TO_TOKYO).await;
                "Asia/Tokyo"
            } else {
                "UTC"
            };
            // Starts from a connection as any client without settings leaves it.
            a.query("select 1").await;
            for frames in &exchanges {
                a.exchange(frames).await;
            }
            let seen = values(&b.query("show timezone").await).remove(0);
            if seen != expected {
                wrong.push(format!("{route}: {next} has {seen}"));
            }
            // Leaves the connection clean for the next route.
            b.query("discard all").await;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Leaves without a word, with Terminate, or by saying nothing until the proxy cuts it off.
#[derive(Clone, Copy, Debug)]
enum Leave {
    Disconnect,
    Terminate,
    Silence,
}

async fn leave(mut c: RawClient, how: Leave) {
    match how {
        Leave::Disconnect => {}
        Leave::Terminate => c.send(b'X', &[]).await,
        Leave::Silence => while c.try_recv().await.is_some() {},
    }
}

/// `sql` in one extended-protocol batch that a Flush ends: the server answers all but does not say what changed.
fn unsynced(sql: &[&str]) -> Vec<Frame> {
    let mut frames = one_batch(sql);
    *frames.last_mut().unwrap() = flush();
    frames
}

/// A transaction that the proxy ends itself, because its client is gone, is compared with the record like any other.
#[tokio::test]
async fn a_transaction_the_proxy_ends_leaves_nothing_to_others() {
    let node = "idle_in_transaction_timeout = \"1s\"";
    let Some(env) = setup_with("setleave", node).await else {
        return;
    };
    let queries =
        |sql: &[&'static str]| -> Vec<Vec<Frame>> { sql.iter().map(|s| vec![query(s)]).collect() };
    let chain = "commit and chain";
    let routes = [
        ("chain", queries(&["begin", TO_ROME, chain])),
        (
            "set, then chain",
            queries(&["begin", TO_TOKYO, TO_ROME, chain]),
        ),
        (
            "chain, then an error",
            queries(&["begin", TO_ROME, chain, "select 1/0"]),
        ),
        ("flush", vec![unsynced(&["begin", TO_ROME, "commit"])]),
        (
            "set, then flush",
            vec![unsynced(&["begin", TO_TOKYO, TO_ROME, "commit"])],
        ),
        (
            "discard all, then flush",
            vec![vec![query(TO_TOKYO)], unsynced(&["discard all"])],
        ),
    ];
    let mut wrong = Vec::new();
    for (route, exchanges) in &routes {
        for how in [Leave::Disconnect, Leave::Terminate, Leave::Silence] {
            for next in ["plain", "tokyo"] {
                let (mut a, mut b) = (env.raw().await, env.raw().await);
                let expected = if next == "tokyo" {
                    b.query(TO_TOKYO).await;
                    "Asia/Tokyo"
                } else {
                    "UTC"
                };
                a.query("select 1").await;
                for frames in exchanges {
                    if frames.last() != Some(&flush()) {
                        a.exchange(frames).await;
                        continue;
                    }
                    a.send_all(frames).await;
                    let mut left = frames.iter().filter(|f| f.0 == b'E').count();
                    while left > 0 {
                        left -= usize::from(a.recv().await.tag == b'C');
                    }
                }
                leave(a, how).await;
                let seen = values(&b.query("show timezone").await).remove(0);
                if seen != expected {
                    wrong.push(format!("{route}, {how:?}: {next} has {seen}"));
                }
                b.query("discard all").await;
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The check of a domain runs while a value is bound, and no statement answers for it.
#[tokio::test]
async fn a_function_run_by_a_bind_reaches_nobody_else() {
    let Some(env) = setup("setbind").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    for sql in [
        "create function f(text) returns boolean language plpgsql as \
         $$ begin perform set_config('TimeZone', 'Europe/Rome', false); return true; end $$",
        "create domain d as text check (f(value))",
    ] {
        assert_eq!(tags(&a.query(sql).await), "CZ", "{sql}");
    }
    b.query(TO_TOKYO).await;
    let set = [parse("", TO_TOKYO, &[]), bind("", "", &[]), execute("", 0)];
    let checked = parse("s", "select $1::d", &[]);
    let bound = bind("", "s", &["x"]);
    let together = [&set[..], &[checked.clone(), bound.clone(), sync()]].concat();
    // Prepared before, so that only the Bind is in the batch.
    let prepared = [&set[..], &[bound, sync()]].concat();
    for (route, frames, replies) in [
        ("prepared in the batch", together, "12C12SZ"),
        ("prepared before", prepared, "12C2SZ"),
    ] {
        assert_eq!(tags(&a.exchange(&frames).await), replies, "{route}");
        let seen = values(&b.query("show timezone").await).remove(0);
        assert_eq!(seen, "Asia/Tokyo", "{route}");
        a.query("reset timezone").await;
    }
}

/// `transaction_timeout` is named like the settings a transaction ends, but it is one of the session.
#[tokio::test]
async fn transaction_timeout_belongs_to_its_client() {
    let Some(env) = setup("txtimeout").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    let version: u32 = show(&mut a, "server_version_num").await.parse().unwrap();
    if version < 170_000 {
        return skipped("transaction_timeout is new in PostgreSQL 17");
    }
    a.query("set transaction_timeout = '5s'").await;
    assert_eq!(show(&mut b, "transaction_timeout").await, "0");
    assert_eq!(show(&mut a, "transaction_timeout").await, "5s");
}

/// `seed` cannot be reset (an error since PostgreSQL 16), so it is not tracked.
#[tokio::test]
async fn a_seed_does_not_disturb_the_next_client() {
    let Some(env) = setup("setseed").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    assert_eq!(tags(&a.query("set seed = 0.5").await), "CZ");
    b.send_query("select 1").await;
    let mut seen = String::new();
    while let Some(m) = b.try_recv().await {
        seen.push(m.tag as char);
        if m.tag == b'Z' {
            break;
        }
    }
    assert_eq!(seen, "TDCZ");
}

/// What no `RESET` undoes cannot be given to a client's transactions and taken away again: refused at login, whichever way
/// it is given, and nobody else notices.
#[tokio::test]
async fn what_reset_does_not_undo_is_refused_at_login() {
    let Some(env) = setup("setlogin").await else {
        return;
    };
    let mut other = env.raw().await;
    for (name, value) in [
        ("seed", "0.5"),
        ("Seed", "0.5"),
        ("transaction_isolation", "serializable"),
        ("transaction_read_only", "on"),
        ("transaction_deferrable", "on"),
        ("role", "postgres"),
        ("session_authorization", "postgres"),
    ] {
        let option = format!("-c {name}={value}");
        for given in [(name, value), ("options", option.as_str())] {
            let refused = env.raw_with(&[given]).await.err();
            other.send_query("select 1").await;
            let mut seen = String::new();
            while let Some(m) = other.try_recv().await {
                seen.push(m.tag as char);
                if m.tag == b'Z' {
                    break;
                }
            }
            assert_eq!(seen, "TDCZ", "the next client, after {given:?}");
            let (code, message) = refused.unwrap_or_else(|| panic!("{given:?} was accepted"));
            assert_eq!(code, "0A000", "{given:?}");
            assert!(message.contains("RESET does not undo"), "{message}");
        }
    }
}

/// A `Bind` without a `Parse` finds the unnamed statement that the client before left. If that is a `SET`, it is not the one
/// this client prepared in its last transaction: nobody is credited with that, and the next client has its own value.
#[tokio::test]
async fn an_unnamed_set_of_another_client_reaches_nobody_else() {
    let Some(env) = setup("setunnamed").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    let mut plain = env.raw().await;
    let run = [bind("", "", &[]), execute("", 0), sync()];
    for name in ["statement_timeout", "search_path"] {
        let set = |value: &str| parse("", &format!("set {name} = '{value}'"), &[]);
        let default = show(&mut plain, name).await;
        // Both clients have the same value, so nothing is replayed, which would drop the statement.
        a.query(&format!("set {name} = '1234'")).await;
        let own = show(&mut a, name).await;
        let batch = [&[set("1234")][..], &run].concat();
        // From PostgreSQL 18 on the client is told a search_path.
        assert_eq!(tags(&b.exchange(&batch).await).replace('S', ""), "12CZ");
        assert_eq!(tags(&a.exchange(&[set("4321"), sync()]).await), "1Z");
        let replies = tags(&b.exchange(&run).await);
        assert_eq!(replies.replace('S', ""), "2CZ", "{name}");
        assert_eq!(
            first_value(&mut a, name).await,
            own,
            "{name}, the other client"
        );
        assert_eq!(
            first_value(&mut b, name).await,
            own,
            "{name}, the client itself"
        );
        assert_eq!(
            first_value(&mut plain, name).await,
            default,
            "{name}, a third"
        );
        a.query(&format!("reset {name}")).await;
        b.query(&format!("reset {name}")).await;
    }
}

/// [`show`], whatever the client is told besides.
async fn first_value(c: &mut RawClient, name: &str) -> String {
    values(&c.query(&format!("show {name}")).await).remove(0)
}

/// A procedure that commits takes the `SET` before it along, though the batch fails after it and its ReadyForQuery tells
/// of no commit.
#[tokio::test]
async fn a_set_committed_by_a_procedure_reaches_nobody_else() {
    let Some(env) = setup("setcall").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    for how in ["commit", "rollback"] {
        let create =
            format!("create procedure {how}s() language plpgsql as $$ begin {how}; end $$");
        assert_eq!(tags(&a.query(&create).await), "CZ");
    }
    // PostgreSQL 18 refuses the CALL there, and then all of it is rolled back.
    let batch = one_batch(&[
        "set statement_timeout = 4321",
        "call commits()",
        "select 1/0",
    ]);
    let replies = tags(&a.exchange(&batch).await);
    println!("the batch was answered {replies}");
    assert!(replies.contains('E'), "{replies}");
    assert_eq!(show(&mut b, "statement_timeout").await, "0");

    // The other way round the SET is undone without a word, but the client was told it had worked: it keeps it.
    let batch = one_batch(&["set statement_timeout = 4321", "call rollbacks()"]);
    let replies = tags(&a.exchange(&batch).await);
    let kept = if replies.contains('E') { "0" } else { "4321ms" };
    assert_eq!(show(&mut a, "statement_timeout").await, kept, "{replies}");
    assert_eq!(show(&mut b, "statement_timeout").await, "0");
}

/// Whatever a client runs, in whatever framing, the next one has its own settings: a few thousand random statements
/// from one client, and after each transaction another that has set a value itself, or none. Now and then the first client
/// goes away in the middle, and the proxy ends its transaction. `ARCO_RANDOM_ROUNDS` sets the number of rounds. The rare
/// cases need a long run: of two defects this test was made to find, one showed after 1,458 rounds and one after 2,365.
///
/// Two parameters: `TimeZone`, which PostgreSQL reports, so that what a function does to it is noticed as well, and
/// `statement_timeout`, which it does not: there only the proxy's record of the statements stands between the clients. No
/// function changes the second one here: that is not noticed, as the README says.
#[tokio::test]
async fn random_transactions_leave_no_parameter_behind() {
    const SEED: u64 = 20_261_222;
    let rounds = std::env::var("ARCO_RANDOM_ROUNDS").map_or(400, |v| v.parse().expect("a number"));
    let Some(env) = setup("setrandom").await else {
        return;
    };
    let ends = [
        "begin",
        "commit",
        "rollback",
        "rollback",
        "commit and chain",
        "commit and chain",
        "rollback and chain",
    ];
    let rest = [
        "savepoint s",
        "rollback to s",
        "release s",
        "select 1/0",
        "select 1",
        "discard all",
    ];
    let mut others = Vec::new();
    for (zone, timeout) in [
        (None, None),
        (Some("Asia/Tokyo"), Some("60001")),
        (Some("Europe/Paris"), None),
        (None, Some("60002")),
    ] {
        let mut c = env.raw().await;
        if let Some(own) = zone {
            c.query(&format!("set timezone = '{own}'")).await;
        }
        if let Some(own) = timeout {
            c.query(&format!("set statement_timeout = {own}")).await;
        }
        let timeout = timeout.map_or("0".to_string(), |ms| format!("{ms}ms"));
        others.push((c, [zone.unwrap_or("UTC").to_string(), timeout]));
    }
    let mut a = env.raw().await;
    let mut r = StdRng::seed_from_u64(SEED);
    let mut wrong = Vec::new();
    for round in 0..rounds {
        // Few statements in each round, one or two of each kind and all about one zone, so that those that matter together
        // often meet: a function may well give the value that was there.
        let zone = ["Asia/Tokyo", "Europe/Paris"][r.random_range(0..2)];
        let own = format!("set timezone = '{zone}'");
        let local = format!("set local timezone = '{zone}'");
        let call = format!("select set_config('TimeZone', '{zone}', false)");
        let call_local = format!("select set_config('TimeZone', '{zone}', true)");
        let inside = format!("do $$ begin set timezone = '{zone}'; end $$");
        let tracked = [
            &own,
            "set timezone = 'UTC'",
            "reset timezone",
            "reset all",
            &local,
        ];
        let by_function = [&call, &call, TO_UTC, TO_ROME, &call_local, &inside];
        let ms = ["60001", "60002"][r.random_range(0..2)];
        let own_timeout = format!("set statement_timeout = {ms}");
        let local_timeout = format!("set local statement_timeout = {ms}");
        let unreported = [
            &own_timeout,
            &own_timeout,
            "set statement_timeout = 0",
            "reset statement_timeout",
            "reset all",
            &local_timeout,
        ];
        let kinds = [&tracked[..], &unreported, &by_function, &ends, &ends, &rest];
        let some: Vec<&str> = kinds
            .iter()
            .map(|kind| kind[r.random_range(0..kind.len())])
            .collect();
        if r.random_bool(0.4) {
            a.query(&own).await;
        }
        if r.random_bool(0.4) {
            a.query(&own_timeout).await;
        }
        let mut sql: Vec<&str> = (0..r.random_range(1..8))
            .map(|_| some[r.random_range(0..some.len())])
            .collect();
        // A savepoint does nothing without a change before it and the way back to it.
        if r.random_bool(0.3) {
            let from = r.random_range(0..=sql.len());
            sql.insert(from, [own.as_str(), &own_timeout][r.random_range(0..2)]);
            let from = r.random_range(from + 1..=sql.len());
            sql.insert(from, "savepoint s");
            sql.insert(r.random_range(from + 1..=sql.len()), "rollback to s");
        }
        // It runs only as the first statement outside a transaction.
        let discard = r.random_bool(0.35);
        if discard {
            sql.insert(0, "discard all");
        }
        let block = !discard && r.random_bool(0.6);
        if block {
            a.query("begin").await;
        }
        let mut left = &sql[..];
        let mut end = if r.random_bool(0.8) {
            "commit"
        } else {
            "rollback"
        };
        while !left.is_empty() {
            let (now, later) = left.split_at(r.random_range(1..=left.len()));
            if r.random_bool(0.25) {
                // Goes away: in the middle of a batch the server has answered in whole or in part, or between two.
                if r.random_bool(0.7) {
                    a.send_all(&unsynced(now)).await;
                    let quiet = Duration::from_millis(10);
                    while tokio::time::timeout(quiet, a.recv()).await.is_ok() {}
                }
                let how = [Leave::Disconnect, Leave::Terminate][r.random_range(0..2)];
                leave(std::mem::replace(&mut a, env.raw().await), how).await;
                end = "gone";
                break;
            }
            if r.random_bool(0.5) {
                a.exchange(&one_batch(now)).await;
            } else if r.random_bool(0.2) {
                a.query(&now.join("; ")).await;
            } else {
                for s in now {
                    a.query(s).await;
                }
            }
            left = later;
        }
        if end != "gone" {
            a.query(end).await;
        }
        // Half of the time the one without any setting, for whom nothing is replayed on a clean connection.
        let n = [0, 0, 0, 1, 2, 3][r.random_range(0..6)];
        let (c, own) = &mut others[n];
        let seen = values(&c.query("show timezone; show statement_timeout").await);
        if seen != *own {
            wrong.push(format!(
                "round {round}: {seen:?} for {own:?}; block {block}, {end}: {sql:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// `DateStyle` has two halves, and a `SET` may name one: the other stays as it was. What the client has afterwards is
/// both, on every connection, and no other client gets the half it did not name.
#[tokio::test]
async fn half_a_datestyle_leaves_the_other_half_alone() {
    let Some(env) = setup("halfstyle").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    a.query("set datestyle = 'German'").await;
    a.query("set datestyle = 'MDY'").await;
    assert_eq!(show(&mut a, "datestyle").await, "German, MDY");
    b.query("set datestyle = 'MDY'").await;
    let of_b = values(&b.query("show datestyle").await).remove(0);
    let of_a = values(&a.query("show datestyle").await).remove(0);
    let again = values(&b.query("show datestyle").await).remove(0);
    assert_eq!(
        [&*of_b, &*of_a, &*again],
        ["ISO, MDY", "German, MDY", "ISO, MDY"]
    );
}

/// What a client gave at login may be half a `DateStyle` too (`DateStyle=ISO`, as pgjdbc sends): the other half is the
/// server's, never that of the client before. And a half set along with something else is kept as the whole it gave.
#[tokio::test]
async fn half_a_datestyle_is_completed_by_nobody_else() {
    let Some(env) = setup("halfstart").await else {
        return;
    };
    let mut german = env.raw().await;
    german.query("set datestyle = 'German'").await;
    assert_eq!(show(&mut german, "datestyle").await, "German, DMY");
    // Logs in, and is served, on the connection the other left.
    let iso = [("DateStyle", "ISO")];
    let mut first = env.raw_with(&iso).await.unwrap();
    let mut told = Told::of(&first);
    assert_eq!(told.get("DateStyle"), "ISO, MDY", "at login");
    german.query("select 1").await;
    assert_eq!(told.show(&mut first, "datestyle").await, "ISO, MDY");
    let mut second = env.raw_with(&iso).await.unwrap();
    assert_eq!(show(&mut second, "datestyle").await, "ISO, MDY");

    let mut mixed = env.raw().await;
    mixed.query("set datestyle = 'German, MDY'").await;
    mixed
        .exchange(&one_batch(&["set datestyle = 'DMY'", "select 1"]))
        .await;
    second.query("select 1").await;
    let shown = values(&mixed.query("show datestyle").await).remove(0);
    assert_eq!(shown, "German, DMY");

    // One taken back in the same transaction leaves what was given at login, not what the server had.
    let german = [("DateStyle", "German")];
    let mut back = env.raw_with(&german).await.unwrap();
    let batch = ["set datestyle = 'MDY'", "reset datestyle", "select 1"];
    back.exchange(&one_batch(&batch)).await;
    let shown = values(&back.query("show datestyle").await).remove(0);
    assert_eq!(shown, "German, DMY");
}
