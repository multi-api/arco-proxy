//! The extended query protocol and prepared statements in transaction pooling, through the real binary. They need
//! the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

mod raw;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinHandle;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use raw::{
    Frame, RawClient, bind, close, describe, error_fields, execute, flush, parse, query, sync,
    tags, values,
};
use test_support::{TestPg, TestProxy, admin_client, create_tenant, spawn_proxy, test_pg};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");

/// The test PostgreSQL allows 60 connections; each test uses up to about five, so at most four run at once.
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

    /// A raw-protocol client through the proxy.
    async fn raw(&self) -> RawClient {
        RawClient::connect(self.proxy.port, &self.name, &self.name, &self.pw)
            .await
            .expect("raw connect via the proxy")
    }

    /// A raw-protocol client straight to PostgreSQL, as the same role.
    async fn direct(&self) -> RawClient {
        RawClient::connect_host(
            &self.pg.host,
            self.pg.port,
            &self.name,
            &self.name,
            &self.pw,
        )
        .await
        .expect("raw connect to PostgreSQL")
    }
}

/// Creates tenant `t7_<test>` and starts a proxy with one pool of size 2 for it. `node` holds extra `[node]` lines.
async fn setup(test: &str, node: &str) -> Option<Env> {
    let Some(pg) = test_pg() else {
        println!("skipped: ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("t7_{test}");
    let pw = create_tenant(&pg, &name).await;
    let toml = format!(
        "[node]\n{node}\n\n[upstreams.main]\nhost = \"{}\"\nport = {}\nupstream_max = 10\ntls = \"disable\"\n\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 2\n",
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

/// (tag, payload) of every message, for comparing whole reply sequences.
fn wire(msgs: &[arco_proxy_core::protocol::Message]) -> Vec<(char, Vec<u8>)> {
    msgs.iter()
        .map(|m| (m.tag as char, m.payload.to_vec()))
        .collect()
}

/// Like [`wire`], with the table OIDs in RowDescription zeroed: the compared runs use different tables.
fn wire_without_table_oids(msgs: &[arco_proxy_core::protocol::Message]) -> Vec<(char, Vec<u8>)> {
    let mut v = wire(msgs);
    for (tag, p) in &mut v {
        if *tag != 'T' {
            continue;
        }
        let fields = i16::from_be_bytes([p[0], p[1]]);
        let mut at = 2;
        for _ in 0..fields {
            at += p[at..].iter().position(|b| *b == 0).unwrap() + 1;
            p[at..at + 4].fill(0);
            // table OID, column number, type OID, type size, type modifier, format code
            at += 4 + 2 + 4 + 2 + 4 + 2;
        }
    }
    v
}

/// Repeatedly holds a backend in a transaction for a few milliseconds, so other clients move between backends.
fn churn(c: Client, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        while !stop.load(SeqCst) {
            c.batch_execute("BEGIN").await.unwrap();
            c.simple_query("select 1").await.unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
            c.batch_execute("COMMIT").await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
}

fn bind_exec(stmt: &str, params: &[&str]) -> Vec<Frame> {
    vec![bind("", stmt, params), execute("", 0), sync()]
}

#[tokio::test]
async fn prepared_statement_survives_backend_switch() {
    let Some(env) = setup("switch", "").await else {
        return;
    };
    let a = env.client().await;
    let st = a
        .prepare("select pg_backend_pid(), $1::int + 1")
        .await
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let churner = churn(env.client().await, stop.clone());
    let mut pids = HashSet::new();
    for i in 0..100i32 {
        let row = a.query_one(&st, &[&i]).await.expect("execute");
        assert_eq!(row.get::<_, i32>(1), i + 1);
        pids.insert(row.get::<_, i32>(0));
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    stop.store(true, SeqCst);
    churner.await.unwrap();
    assert!(pids.len() >= 2, "ran on backends {pids:?}");
}

#[tokio::test]
async fn two_clients_same_name_different_text() {
    let Some(env) = setup("samename", "").await else {
        return;
    };
    let mut x = env.raw().await;
    let mut y = env.raw().await;
    let r = x
        .exchange(&[parse("s1", "select $1::int + 1", &[]), sync()])
        .await;
    assert_eq!(tags(&r), "1Z");
    let r = y
        .exchange(&[parse("s1", "select $1::int + 100", &[]), sync()])
        .await;
    assert_eq!(tags(&r), "1Z");
    for i in 0..10 {
        let n = i.to_string();
        let r = x.exchange(&bind_exec("s1", &[&n])).await;
        assert_eq!(
            (tags(&r), values(&r)),
            ("2DCZ".into(), vec![(i + 1).to_string()])
        );
        let r = y.exchange(&bind_exec("s1", &[&n])).await;
        assert_eq!(
            (tags(&r), values(&r)),
            ("2DCZ".into(), vec![(i + 100).to_string()])
        );
    }
}

#[tokio::test]
async fn close_then_reuse_name() {
    let Some(env) = setup("reuse", "").await else {
        return;
    };
    let mut c = env.raw().await;
    let mut direct = env.direct().await;
    for conn in [&mut c, &mut direct] {
        assert_eq!(
            tags(&conn.exchange(&[parse("s1", "select 1", &[]), sync()]).await),
            "1Z"
        );
    }
    // A second Parse under a name in use fails as on PostgreSQL, and the statement keeps its text.
    let dup = [parse("s1", "select 2", &[]), sync()];
    let via_proxy = c.exchange(&dup).await;
    let straight = direct.exchange(&dup).await;
    assert_eq!(tags(&via_proxy), "EZ");
    assert_eq!(error_fields(&via_proxy[0]), error_fields(&straight[0]));
    assert_eq!(
        error_fields(&via_proxy[0]),
        (
            "42P05".to_string(),
            "prepared statement \"s1\" already exists".to_string()
        )
    );
    assert_eq!(values(&c.exchange(&bind_exec("s1", &[])).await), vec!["1"]);

    let r = c.exchange(&[close(b'S', "s1"), sync()]).await;
    assert_eq!(tags(&r), "3Z");
    let r = c
        .exchange(&[
            parse("s1", "select 2", &[]),
            bind("", "s1", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(
        (tags(&r), values(&r)),
        ("12DCZ".into(), vec!["2".to_string()])
    );

    // Closing a statement that does not exist is not an error.
    assert_eq!(
        tags(&c.exchange(&[close(b'S', "nope"), sync()]).await),
        "3Z"
    );

    // DEALLOCATE frees the name as well.
    let r = c.query("DEALLOCATE s1").await;
    assert_eq!(
        wire(&r),
        vec![('C', b"DEALLOCATE\0".to_vec()), ('Z', b"I".to_vec())]
    );
    let r = c
        .exchange(&[
            parse("s1", "select 3", &[]),
            bind("", "s1", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(values(&r), vec!["3"]);
}

#[tokio::test]
async fn deallocate_query_is_answered_locally() {
    let Some(env) = setup("dealloc", "query_wait_timeout = \"2s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    for s in ["s1", "s2", "s3"] {
        assert_eq!(
            tags(&c.exchange(&[parse(s, "select 1", &[]), sync()]).await),
            "1Z"
        );
    }
    // Both backends are pinned by other transactions: anything that needed a checkout would wait 2 s and fail.
    let p1 = env.client().await;
    let p2 = env.client().await;
    p1.batch_execute("BEGIN; SELECT 1").await.unwrap();
    p2.batch_execute("BEGIN; SELECT 1").await.unwrap();

    let start = Instant::now();
    let r = c.query("DEALLOCATE s1").await;
    assert_eq!(
        wire(&r),
        vec![('C', b"DEALLOCATE\0".to_vec()), ('Z', b"I".to_vec())]
    );
    let r = c.query("deallocate prepare \"s2\"  ").await;
    assert_eq!(
        wire(&r),
        vec![('C', b"DEALLOCATE\0".to_vec()), ('Z', b"I".to_vec())]
    );
    let r = c.query("DEALLOCATE ALL;").await;
    assert_eq!(
        wire(&r),
        vec![('C', b"DEALLOCATE ALL\0".to_vec()), ('Z', b"I".to_vec())]
    );
    // Closing a statement and syncing need no server either.
    let r = c.exchange(&[close(b'S', "s3"), sync()]).await;
    assert_eq!(tags(&r), "3Z");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "took {:?}",
        start.elapsed()
    );

    p1.batch_execute("COMMIT").await.unwrap();
    p2.batch_execute("COMMIT").await.unwrap();
    for s in ["s1", "s2", "s3"] {
        let r = c.exchange(&bind_exec(s, &[])).await;
        assert_eq!(tags(&r), "EZ");
        assert_eq!(
            error_fields(&r[0]),
            (
                "26000".into(),
                format!("prepared statement \"{s}\" does not exist")
            )
        );
    }
}

#[tokio::test]
async fn discard_all_then_execute_other_clients_statement() {
    let Some(env) = setup("discard", "").await else {
        return;
    };
    // One backend is pinned, so every other client runs on the other one.
    let pin = env.client().await;
    pin.batch_execute("BEGIN; SELECT 1").await.unwrap();

    let mut y = env.raw().await;
    let r = y
        .exchange(&[parse("s1", "select pg_backend_pid()", &[]), sync()])
        .await;
    assert_eq!(tags(&r), "1Z");
    let before = values(&y.exchange(&bind_exec("s1", &[])).await);

    let mut x = env.raw().await;
    assert_eq!(
        tags(&x.exchange(&[parse("mine", "select 1", &[]), sync()]).await),
        "1Z"
    );
    let r = x.query("DISCARD ALL").await;
    assert_eq!(tags(&r), "CZ");
    assert_eq!(values(&x.query("select pg_backend_pid()").await), before);
    // X's own statements are gone, as on PostgreSQL.
    let r = x.exchange(&bind_exec("mine", &[])).await;
    assert_eq!(error_fields(&r[0]).0, "26000");

    // Y's statement still works on the backend that was discarded.
    let r = y.exchange(&bind_exec("s1", &[])).await;
    assert_eq!(tags(&r), "2DCZ");
    assert_eq!(values(&r), before);
    let n = x
        .query("select count(*) from pg_prepared_statements where name like 'ARCO\\_%'")
        .await;
    assert_eq!(values(&n), vec!["1"]);
    pin.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn multiple_parse_before_sync() {
    let Some(env) = setup("multiparse", "").await else {
        return;
    };
    let mut via = env.raw().await;
    let mut direct = env.direct().await;

    // PgCat issue 875: two unnamed statements in one batch, the second using the table the first created.
    let batch = |table: &str| {
        vec![
            parse("", &format!("create table {table} (a int)"), &[]),
            bind("", "", &[]),
            execute("", 0),
            parse("", &format!("select a from {table}"), &[]),
            bind("", "", &[]),
            execute("", 0),
            sync(),
        ]
    };
    let a = via.exchange(&batch("t875_proxy")).await;
    let b = direct.exchange(&batch("t875_direct")).await;
    assert_eq!(tags(&a), "12C12CZ");
    assert_eq!(wire(&a), wire(&b));

    // The same with named statements, which the proxy renames.
    let named = |table: &str| {
        vec![
            parse("mk", &format!("create table {table} (a int)"), &[]),
            bind("", "mk", &[]),
            execute("", 0),
            parse("sel", &format!("select a from {table}"), &[]),
            describe(b'S', "sel"),
            bind("", "sel", &[]),
            execute("", 0),
            sync(),
        ]
    };
    let a = via.exchange(&named("t875n_proxy")).await;
    let b = direct.exchange(&named("t875n_direct")).await;
    assert_eq!(tags(&a), "12C1tT2CZ");
    assert_eq!(wire_without_table_oids(&a), wire_without_table_oids(&b));

    // An error in the middle: nothing after it is answered, synthesised replies included.
    let failing = vec![
        parse("", "select n / (n - n) from t", &[]),
        bind("", "", &[]),
        execute("", 0),
        parse("sel2", "select 2", &[]),
        close(b'S', "sel"),
        parse("sel", "select 3", &[]),
        sync(),
    ];
    let a = via.exchange(&failing).await;
    let b = direct.exchange(&failing).await;
    assert_eq!(tags(&a), "12EZ");
    assert_eq!(
        wire(&a)
            .into_iter()
            .map(|(t, p)| if t == 'E' { (t, vec![]) } else { (t, p) })
            .collect::<Vec<_>>(),
        wire(&b)
            .into_iter()
            .map(|(t, p)| if t == 'E' { (t, vec![]) } else { (t, p) })
            .collect::<Vec<_>>()
    );
    assert_eq!(error_fields(&a[2]), error_fields(&b[2]));
    // `sel` survived (its Close was skipped), `sel2` was never created.
    for conn in [&mut via, &mut direct] {
        let r = conn.exchange(&bind_exec("sel", &[])).await;
        assert_eq!(tags(&r), "2CZ");
        let r = conn.exchange(&bind_exec("sel2", &[])).await;
        assert_eq!(error_fields(&r[0]).0, "26000");
    }
}

#[tokio::test]
async fn parse_error_does_not_poison_name() {
    let Some(env) = setup("parseerr", "").await else {
        return;
    };
    let mut c = env.raw().await;
    let r = c.exchange(&[parse("s1", "selec 1", &[]), sync()]).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "42601");
    // A failed Parse skips the rest of its batch.
    let r = c
        .exchange(&[
            parse("s1", "selec 1", &[]),
            bind("", "s1", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "EZ");
    let r = c
        .exchange(&[
            parse("s1", "select 1", &[]),
            bind("", "s1", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(
        (tags(&r), values(&r)),
        ("12DCZ".into(), vec!["1".to_string()])
    );

    // A Parse the proxy injects can fail too: its error takes the place of the client's Bind, and the statement
    // is not recorded as present on that backend.
    let admin = admin_client(&env.pg, &env.name).await;
    admin
        .batch_execute("create table gone (n int); insert into gone values (7); alter table gone owner to t7_parseerr")
        .await
        .unwrap();
    let p1 = env.client().await;
    let p2 = env.client().await;
    p1.batch_execute("BEGIN").await.unwrap();
    let pinned = first(&p1, "select pg_backend_pid()").await;
    // Prepared on the backend p1 does not hold.
    let r = c
        .exchange(&[parse("g", "select n from gone", &[]), sync()])
        .await;
    assert_eq!(tags(&r), "1Z");
    let prepared_on = values(&c.query("select pg_backend_pid()").await);
    assert_ne!(prepared_on, vec![pinned.clone()]);
    // Now pin that backend instead, so `c` moves to the one that lacks the statement.
    p1.batch_execute("COMMIT").await.unwrap();
    p2.batch_execute("BEGIN").await.unwrap();
    let mut p2_pid = first(&p2, "select pg_backend_pid()").await;
    if vec![p2_pid.clone()] != prepared_on {
        // p2 got the other backend: let p1 take the one with the statement, then release p2.
        p1.batch_execute("BEGIN").await.unwrap();
        assert_eq!(
            vec![first(&p1, "select pg_backend_pid()").await],
            prepared_on
        );
        p2.batch_execute("COMMIT").await.unwrap();
        p2_pid = String::new();
    }
    admin.batch_execute("drop table gone").await.unwrap();
    let r = c.exchange(&bind_exec("g", &[])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "42P01");
    assert_ne!(
        values(&c.query("select pg_backend_pid()").await),
        prepared_on
    );
    admin
        .batch_execute("create table gone (n int); insert into gone values (8); alter table gone owner to t7_parseerr")
        .await
        .unwrap();
    let r = c.exchange(&bind_exec("g", &[])).await;
    assert_eq!(
        (tags(&r), values(&r)),
        ("2DCZ".into(), vec!["8".to_string()])
    );
    if p2_pid.is_empty() {
        p1.batch_execute("COMMIT").await.unwrap();
    } else {
        p2.batch_execute("COMMIT").await.unwrap();
    }
}

#[tokio::test]
async fn cache_eviction_closes_on_server() {
    let Some(env) = setup("evict", "prepared_cache_size = 2").await else {
        return;
    };
    let pin = env.client().await;
    pin.batch_execute("BEGIN; SELECT 1").await.unwrap();
    let mut c = env.raw().await;
    let count = "select count(*) from pg_prepared_statements where name like 'ARCO\\_%'";
    for (i, s) in ["s1", "s2", "s3"].into_iter().enumerate() {
        let r = c
            .exchange(&[parse(s, &format!("select {}", i + 1), &[]), sync()])
            .await;
        assert_eq!(tags(&r), "1Z");
    }
    assert_eq!(values(&c.query(count).await), vec!["2"]);
    // The evicted statement is prepared again on use, evicting another.
    for (i, s) in ["s1", "s2", "s3", "s1"].into_iter().enumerate() {
        let r = c.exchange(&bind_exec(s, &[])).await;
        assert_eq!(tags(&r), "2DCZ", "statement {s} (step {i})");
    }
    assert_eq!(values(&c.query(count).await), vec!["2"]);
    pin.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn pipelined_simple_queries_keep_order() {
    let Some(env) = setup("pipeline", "").await else {
        return;
    };
    let mut c = env.raw().await;
    c.send_all(&[
        query("select 1"),
        query("select 2"),
        parse("", "select 3", &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
        query("select 4"),
        parse("p", "select $1::int", &[]),
        bind("", "p", &["5"]),
        execute("", 0),
        sync(),
        query("select 6; select 7"),
    ])
    .await;
    let mut seen = Vec::new();
    for _ in 0..6 {
        seen.extend(values(&c.until_ready().await));
    }
    assert_eq!(seen, ["1", "2", "3", "4", "5", "6", "7"]);
}

/// What PHP PDO does with real prepares: prepare with Describe, execute many times on whatever backend is free,
/// then free the statement with Close (current libpq) or with a simple DEALLOCATE (older libpq).
#[tokio::test]
async fn pdo_style_prepare_execute_close() {
    let Some(env) = setup("pdo", "").await else {
        return;
    };
    let stop = Arc::new(AtomicBool::new(false));
    let churner = churn(env.client().await, stop.clone());
    let mut c = env.raw().await;

    let name = "pdo_stmt_00000001";
    let r = c
        .exchange(&[
            parse(name, "select $1::int * 2", &[]),
            describe(b'S', name),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "1tTZ");
    for i in 0..30 {
        let n = i.to_string();
        let r = c.exchange(&bind_exec(name, &[&n])).await;
        assert_eq!(
            (tags(&r), values(&r)),
            ("2DCZ".into(), vec![(2 * i).to_string()])
        );
    }
    assert_eq!(tags(&c.exchange(&[close(b'S', name), sync()]).await), "3Z");
    let r = c.exchange(&bind_exec(name, &[])).await;
    assert_eq!(error_fields(&r[0]).0, "26000");

    let name = "pdo_stmt_00000002";
    let prepare = [
        parse(name, "select $1::text || 'x'", &[]),
        describe(b'S', name),
        sync(),
    ];
    assert_eq!(tags(&c.exchange(&prepare).await), "1tTZ");
    for i in 0..10 {
        let n = i.to_string();
        let r = c.exchange(&bind_exec(name, &[&n])).await;
        assert_eq!(values(&r), vec![format!("{i}x")]);
    }
    let r = c.query(&format!("DEALLOCATE {name}")).await;
    assert_eq!(
        wire(&r),
        vec![('C', b"DEALLOCATE\0".to_vec()), ('Z', b"I".to_vec())]
    );
    let r = c.exchange(&bind_exec(name, &[])).await;
    assert_eq!(error_fields(&r[0]).0, "26000");
    assert_eq!(tags(&c.exchange(&prepare).await), "1tTZ");

    stop.store(true, SeqCst);
    churner.await.unwrap();
}

#[tokio::test]
async fn prepared_statements_inside_a_transaction() {
    let Some(env) = setup("txprep", "").await else {
        return;
    };
    let mut c = env.client().await;
    let tx = c.transaction().await.unwrap();
    let pid: i32 = tx
        .query_one("select pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let ins = tx
        .prepare("insert into t (who, n) values ($1, $2)")
        .await
        .unwrap();
    for n in 0..5 {
        tx.execute(&ins, &[&"tx", &n]).await.unwrap();
        let again: i32 = tx
            .query_one("select pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(again, pid, "the transaction keeps its backend");
    }
    tx.rollback().await.unwrap();
    let n: i64 = c
        .query_one("select count(*) from t where who = 'tx'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
}

#[tokio::test]
async fn copy_in_through_extended_protocol() {
    let Some(env) = setup("extcopy", "").await else {
        return;
    };
    let mut c = env.raw().await;
    // libpq style: Execute and Sync, then the data, then CopyDone and another Sync.
    c.send_all(&[
        parse("", "copy t (who, n) from stdin", &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
    ])
    .await;
    assert_eq!(c.recv().await.tag, b'1');
    assert_eq!(c.recv().await.tag, b'2');
    assert_eq!(c.recv().await.tag, b'G');
    c.send_all(&[
        (b'd', b"ext\t1\n".to_vec()),
        (b'd', b"ext\t2\n".to_vec()),
        (b'c', Vec::new()),
        sync(),
    ])
    .await;
    let r = c.until_ready().await;
    assert_eq!(
        wire(&r),
        vec![('C', b"COPY 2\0".to_vec()), ('Z', b"I".to_vec())]
    );

    // Pipelined: the data follows the Execute without waiting for CopyInResponse.
    let r = c
        .exchange(&[
            parse("", "copy t (who, n) from stdin", &[]),
            bind("", "", &[]),
            execute("", 0),
            (b'd', b"ext\t3\n".to_vec()),
            (b'c', Vec::new()),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "12GCZ");
    let r = c.query("select count(*) from t where who = 'ext'").await;
    assert_eq!(values(&r), vec!["3"]);
}

#[tokio::test]
async fn disconnect_after_flush_rolls_back() {
    let Some(env) = setup("flushdrop", "").await else {
        return;
    };
    let mut c = env.raw().await;
    // Flush without Sync: the replies arrive, the implicit transaction stays open.
    c.send_all(&[
        parse("", "insert into t (who, n) values ('flushed', 1)", &[]),
        bind("", "", &[]),
        execute("", 0),
        flush(),
    ])
    .await;
    for &tag in b"12C" {
        assert_eq!(c.recv().await.tag, tag);
    }
    drop(c);
    // Another client must neither see nor commit that insert.
    let other = env.client().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..4 {
        assert_eq!(
            first(&other, "select count(*) from t where who = 'flushed'").await,
            "0"
        );
    }
    let admin = admin_client(&env.pg, &env.name).await;
    let n: i64 = admin
        .query_one("select count(*) from t where who = 'flushed'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
}

#[tokio::test]
async fn flush_then_sync_keeps_one_backend() {
    let Some(env) = setup("flushsync", "").await else {
        return;
    };
    let mut c = env.raw().await;
    c.send_all(&[
        parse("", "select pg_backend_pid()", &[]),
        bind("", "", &[]),
        execute("", 0),
        flush(),
    ])
    .await;
    let mut first_reply = Vec::new();
    for _ in 0..4 {
        first_reply.push(c.recv().await);
    }
    assert_eq!(tags(&first_reply), "12DC");
    // Meanwhile another client must get the other backend.
    let other = env.client().await;
    let other_pid = first(&other, "select pg_backend_pid()").await;
    assert_ne!(values(&first_reply), vec![other_pid]);
    let r = c
        .exchange(&[bind("", "", &[]), execute("", 0), sync()])
        .await;
    assert_eq!(tags(&r), "2DCZ");
    assert_eq!(values(&r), values(&first_reply), "same backend until Sync");
}

#[tokio::test]
async fn oversized_batch_is_refused() {
    let Some(env) = setup("oversized", "").await else {
        return;
    };
    let mut c = env.raw().await;
    // Two messages of 36 MiB each: each fits the per-message limit, together they exceed the batch limit.
    let big = "x".repeat(36 * 1024 * 1024);
    c.send_all(&[parse("", &format!("select '{big}'"), &[])])
        .await;
    c.send_all(&[parse("", &format!("select '{big}'"), &[])])
        .await;
    let m = c.recv().await;
    assert_eq!(error_fields(&m).0, "54000");
}

#[tokio::test]
async fn large_pipeline_does_not_deadlock() {
    let Some(env) = setup("bigpipe", "").await else {
        return;
    };
    let mut c = env.raw().await;
    // About 16 MiB each way: far more than the socket buffers between the proxy and the server.
    let value = "v".repeat(1024);
    let mut frames = vec![parse("", "select $1::text", &[])];
    for _ in 0..16 * 1024 {
        frames.push(bind("", "", &[&value]));
        frames.push(execute("", 0));
    }
    frames.push(sync());
    let r = tokio::time::timeout(Duration::from_secs(60), c.exchange(&frames))
        .await
        .expect("the pipeline completes");
    assert_eq!(r.iter().filter(|m| m.tag == b'D').count(), 16 * 1024);
    assert_eq!(r.last().unwrap().tag, b'Z');
}
