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
use test_support::raw::{Frame, RawClient, bind, execute, parse, query, sync, tags, values};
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
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("t8_{test}");
    let pw = create_tenant(&pg, &name).await;
    let toml = format!(
        "[node]\n{}\n\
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
    assert_eq!(tags(&z.query("RESET ALL").await), "CSZ");
    assert_eq!(first(&y, "show application_name").await, "");
    // The replay that restores it is reported to the client (see `reset_all_reports_the_values_in_force`).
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
    // Right after RESET ALL the server has its defaults, and says so.
    let r = z.query("RESET ALL").await;
    told.absorb(&r);
    assert_eq!(tags(&r), "CSSZ");
    assert_eq!(told.get("application_name"), "");
    assert_eq!(told.get("standard_conforming_strings"), "on");
    // From the next transaction on, the startup values are back, and reported.
    told.assert_truthful(&mut z, &REPORTED).await;
    assert_eq!(told.get("application_name"), "zed");
    assert_eq!(told.get("standard_conforming_strings"), "off");
    // DISCARD ALL likewise.
    told.absorb(&z.query("DISCARD ALL").await);
    told.assert_truthful(&mut z, &REPORTED).await;
    assert_eq!(told.get("application_name"), "zed");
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
    let mut wrong = Vec::new();
    for (route, exchanges) in routes {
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

/// Whatever a client runs, in whatever framing, the next one has its own settings: a few thousand random statements
/// from one client, and after each transaction another that has set a value itself, or none.
#[tokio::test]
async fn random_transactions_leave_no_reported_parameter_behind() {
    const SEED: u64 = 20_261_222;
    const ROUNDS: usize = 600;
    let Some(env) = setup("setrandom").await else {
        return;
    };
    let statements = [
        TO_TOKYO,
        "set timezone = 'Europe/Paris'",
        "set timezone = 'UTC'",
        "reset timezone",
        "reset all",
        "set local timezone = 'Asia/Tokyo'",
        TO_ROME,
        TO_UTC,
        "select set_config('TimeZone', 'Asia/Tokyo', false)",
        "select set_config('TimeZone', 'Europe/Paris', true)",
        "do $$ begin set timezone = 'Europe/Rome'; end $$",
        "savepoint s",
        "rollback to s",
        "release s",
        "commit and chain",
        "rollback and chain",
        "select 1/0",
        "select 1",
        "begin",
        "commit",
    ];
    let mut others = Vec::new();
    for own in [None, Some("Asia/Tokyo"), Some("Europe/Paris")] {
        let mut c = env.raw().await;
        if let Some(own) = own {
            c.query(&format!("set timezone = '{own}'")).await;
        }
        others.push((c, own.unwrap_or("UTC")));
    }
    let mut a = env.raw().await;
    let mut r = StdRng::seed_from_u64(SEED);
    for round in 0..ROUNDS {
        let sql: Vec<&str> = (0..r.random_range(1..6))
            .map(|_| statements[r.random_range(0..statements.len())])
            .collect();
        let block = r.random_bool(0.6);
        if block {
            a.query("begin").await;
        }
        let mut rest = &sql[..];
        while !rest.is_empty() {
            let (now, later) = rest.split_at(r.random_range(1..=rest.len()));
            if r.random_bool(0.5) {
                a.exchange(&one_batch(now)).await;
            } else if r.random_bool(0.2) {
                a.query(&now.join("; ")).await;
            } else {
                for s in now {
                    a.query(s).await;
                }
            }
            rest = later;
        }
        let end = if r.random_bool(0.8) {
            "commit"
        } else {
            "rollback"
        };
        a.query(end).await;
        let n = r.random_range(0..others.len());
        let (c, own) = &mut others[n];
        let seen = values(&c.query("show timezone").await).remove(0);
        assert_eq!(seen, *own, "round {round}, block {block}, {end}: {sql:#?}");
    }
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
