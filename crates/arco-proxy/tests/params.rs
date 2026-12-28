//! Session parameters per client in transaction pooling, through the real binary. Every pool here has one server
//! connection, so all clients of a test share one backend. They need the throwaway PostgreSQL
//! (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

mod raw;

use std::path::Path;
use std::time::Duration;

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use raw::{RawClient, bind, error_fields, execute, parse, sync, tags, values};
use test_support::{TestPg, TestProxy, admin_client, create_tenant, spawn_proxy, test_pg};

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
        println!("skipped: ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("t8_{test}");
    let pw = create_tenant(&pg, &name).await;
    let toml = format!(
        "[node]\n\n[upstreams.main]\nhost = \"{}\"\nport = {}\nupstream_max = 10\ntls = \"disable\"\n\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 1\n",
        pg.host, pg.port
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
    assert_eq!(show(&mut z, "application_name").await, "zed");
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
async fn rejected_startup_parameter_closes_the_client() {
    let Some(env) = setup("rejected").await else {
        return;
    };
    let mut x = env.raw_with(&[("no_such_parameter", "1")]).await.unwrap();
    x.send_query("select 1").await;
    let m = x.recv().await;
    assert_eq!(
        error_fields(&m),
        ("42704".into(), "could not apply session parameters".into())
    );
    assert!(x.try_recv().await.is_none(), "the client is closed");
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
    // A worker of another database can still count once in a window: an exact result on one of three tries.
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
