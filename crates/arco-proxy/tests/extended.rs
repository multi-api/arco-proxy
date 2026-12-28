//! The extended query protocol and prepared statements in transaction pooling, through the real binary. They need
//! the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinHandle;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use test_support::raw::{
    Frame, RawClient, bind, close, describe, error_fields, execute, flush, parse, query, sync,
    tags, values,
};
use test_support::{
    TestPg, TestProxy, admin_client, assert_upstream_encryption, create_tenant, skipped,
    spawn_proxy, test_pg,
};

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
    setup_sized(test, node, 2).await
}

/// [`setup`] with a pool of `pool_size` connections.
async fn setup_sized(test: &str, node: &str, pool_size: usize) -> Option<Env> {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("t7_{test}");
    let pw = create_tenant(&pg, &name).await;
    let toml = format!(
        "[node]\n{node}\n{}\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = {pool_size}\n",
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

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(env) = setup("encrypted", "").await else {
        return;
    };
    let c = env.client().await;
    first(&c, "select 1").await;
    assert_upstream_encryption(&env.pg, &env.name).await;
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

/// Adds to `got` all that comes until nothing has for a while, or the end of the stream. `expected` messages are waited
/// for longer.
async fn until_quiet(
    c: &mut RawClient,
    got: &mut Vec<arco_proxy_core::protocol::Message>,
    expected: usize,
) {
    loop {
        let quiet = if got.len() < expected { 1000 } else { 100 };
        let next = tokio::time::timeout(Duration::from_millis(quiet), c.try_recv());
        let Ok(Some(m)) = next.await else { return };
        got.push(m);
    }
}

/// A COPY that fails: the client gets, step by step, the messages that a direct connection gives it. How many
/// ReadyForQuery that are depends on whether the server read the `Sync` sent with `Execute` as input of the COPY before
/// it failed. The connection is then of use to others.
#[tokio::test]
async fn a_failed_copy_is_answered_as_by_the_server() {
    let Some(env) = setup_sized("failedcopy", "", 1).await else {
        return;
    };
    let mut direct = env.direct().await;
    for sql in [
        format!("create schema authorization \"{}\"", env.name),
        "create table refused (a int)".to_string(),
        "create table slowly (a int)".to_string(),
        "create table checked (a int check (a > 0))".to_string(),
        "create table judged (a int)".to_string(),
        "create function no() returns trigger language plpgsql as $$ begin \
         if tg_table_name = 'slowly' then perform pg_sleep(0.3); end if; \
         if tg_level = 'ROW' and new.a > 0 then return new; end if; \
         raise exception 'no'; end $$"
            .to_string(),
        "create trigger t before insert on refused for each statement execute function no()".into(),
        "create trigger t before insert on slowly for each statement execute function no()".into(),
        "create trigger t before insert on judged for each row execute function no()".into(),
    ] {
        assert_eq!(tags(&direct.query(&sql).await), "CZ", "{sql}");
    }
    let start = |table: &str, end: Frame| {
        let copy = format!("copy {table} from stdin");
        [run("", &copy), vec![end]].concat()
    };
    let simple = |table: &str| vec![query(&format!("copy {table} from stdin"))];
    let data = |rows: &str| (b'd', rows.as_bytes().to_vec());
    let done = || (b'c', Vec::new());
    let fail = || (b'f', b"enough\0".to_vec());
    let another = [run("", "select 2"), vec![sync()]].concat();
    // The server has the statement of `x`, so the proxy answers these itself.
    let own = vec![close(b'S', "x"), parse("y", "select 7", &[])];
    // What is left of the client's statements: `x` as before, and no `y`.
    let names = [
        run_again("x"),
        vec![sync(), parse("x", "select 7", &[]), sync()],
        vec![bind("", "y", &[]), sync(), close(b'S', "x"), sync()],
    ]
    .concat();
    // What is sent at once, and what a direct connection answers to it.
    type Steps = Vec<(Vec<Frame>, &'static str)>;
    let cases: Vec<(&str, Steps)> = vec![
        (
            "extended, before it reads",
            vec![
                (start("refused", sync()), "12GEZ"),
                (vec![done(), sync()], "Z"),
            ],
        ),
        (
            "extended, before it reads, data on its way",
            vec![
                (start("refused", sync()), "12GEZ"),
                (vec![data("1\n"), data("2\n"), done(), sync()], "Z"),
            ],
        ),
        (
            "extended, before it reads, after CopyDone was sent",
            vec![(
                [
                    start("slowly", sync()),
                    vec![(0, vec![]), data("1\n"), done(), sync()],
                ]
                .concat(),
                "12GEZZ",
            )],
        ),
        (
            "extended with Flush, before it reads",
            vec![
                (start("refused", flush()), "12GE"),
                (vec![done(), sync()], "Z"),
            ],
        ),
        (
            "extended, a constraint",
            vec![
                (start("checked", sync()), "12G"),
                (vec![data("1\n"), data("0\n")], "E"),
                (vec![data("2\n"), done(), sync()], "Z"),
            ],
        ),
        (
            "extended, a row trigger",
            vec![
                (start("judged", sync()), "12G"),
                (vec![data("1\n"), data("0\n")], "E"),
                (vec![done(), sync()], "Z"),
            ],
        ),
        (
            "extended, a constraint, CopyDone sent with the data",
            vec![
                (start("checked", sync()), "12G"),
                (vec![data("1\n"), data("0\n"), done(), sync()], "EZ"),
            ],
        ),
        (
            "extended, a constraint, another batch behind it",
            vec![
                (start("checked", sync()), "12G"),
                ([vec![data("0\n"), done()], another.clone()].concat(), "EZ"),
            ],
        ),
        (
            "extended, a constraint, what the proxy answers itself behind it",
            vec![
                (start("checked", sync()), "12G"),
                (
                    [vec![data("0\n"), done()], own.clone(), vec![sync()]].concat(),
                    "EZ",
                ),
            ],
        ),
        (
            "extended, a constraint, the same with Flush",
            vec![
                (start("checked", sync()), "12G"),
                (
                    [vec![data("0\n"), done()], own.clone(), vec![flush()]].concat(),
                    "E",
                ),
                (vec![sync()], "Z"),
            ],
        ),
        (
            "extended, given up by the client",
            vec![
                (start("checked", sync()), "12G"),
                (vec![data("1\n"), fail(), sync()], "EZ"),
            ],
        ),
        (
            "simple, before it reads",
            vec![(simple("refused"), "GEZ"), (vec![done()], "")],
        ),
        (
            "simple, a constraint",
            vec![
                (simple("checked"), "G"),
                (vec![data("1\n"), data("0\n")], "EZ"),
                (vec![data("2\n"), done()], ""),
            ],
        ),
        (
            "simple, a row trigger",
            vec![(simple("judged"), "G"), (vec![data("0\n"), done()], "EZ")],
        ),
    ];
    // All steps are made on both before they are compared, so that a trace is whole.
    let mut wrong = Vec::new();
    for in_transaction in [false, true] {
        for (case, steps) in &cases {
            let mut steps = steps.clone();
            if in_transaction {
                steps.insert(0, (vec![query("begin")], "CZ"));
                steps.push((vec![query("select 3")], "EZ"));
                steps.push((vec![query("rollback")], "CZ"));
            }
            steps.insert(0, (vec![parse("x", "select 7", &[]), sync()], "1Z"));
            steps.push((names.clone(), "2DCZEZEZ3Z"));
            steps.push((vec![query("select 1")], "TDCZ"));
            let mut proxied = env.raw().await;
            let mut traces = Vec::new();
            for c in [&mut direct, &mut proxied] {
                let mut trace = Vec::new();
                for (frames, expected) in &steps {
                    let mut got = Vec::new();
                    // A tag of 0: what follows waits for CopyInResponse.
                    for (i, part) in frames.split(|(tag, _)| *tag == 0).enumerate() {
                        while i > 0 && !tags(&got).ends_with('G') {
                            got.push(c.recv().await);
                        }
                        if c.try_send_all(part).await.is_err() {
                            break;
                        }
                    }
                    until_quiet(c, &mut got, expected.len()).await;
                    trace.push(got);
                }
                traces.push(trace);
            }
            let shown = |t: &[Vec<_>]| {
                let step = |m: &Vec<_>| {
                    let mut s = tags(m);
                    for z in m.iter().filter(|m| m.tag == b'Z') {
                        s.push(if s.contains(' ') { ',' } else { ' ' });
                        s.push(z.payload[0] as char);
                    }
                    s
                };
                t.iter().map(step).collect::<Vec<_>>().join(" | ")
            };
            let place = if in_transaction {
                "in a block"
            } else {
                "alone"
            };
            println!("{case}, {place}\n  direct {}", shown(&traces[0]));
            println!("  proxy  {}", shown(&traces[1]));
            let expected: Vec<&str> = steps.iter().map(|(_, e)| *e).collect();
            let got: Vec<String> = traces[0].iter().map(|m| tags(m)).collect();
            assert_eq!(got, expected, "{case}, {place}: the server itself");
            let all = |t: &[Vec<_>]| t.iter().map(|m| seen(m)).collect::<Vec<_>>();
            if all(&traces[0]) != all(&traces[1]) {
                wrong.push(format!("{case}, {place}"));
            }
            // On the same connection: the pool has one.
            let mut other = env.raw().await;
            let limit = Duration::from_secs(5);
            let r = tokio::time::timeout(limit, other.query("select 'other'")).await;
            let r = r.expect("the pool has a connection");
            if (tags(&r).as_str(), values(&r)) != ("TDCZ", vec!["other".to_string()]) {
                wrong.push(format!(
                    "{case}, {place}: another client got {:?}",
                    seen(&r)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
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

#[tokio::test]
async fn deallocate_unknown_name_is_answered_locally() {
    let Some(env) = setup("deallocunknown", "query_wait_timeout = \"2s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    let p1 = env.client().await;
    let p2 = env.client().await;
    p1.batch_execute("BEGIN; SELECT 1").await.unwrap();
    p2.batch_execute("BEGIN; SELECT 1").await.unwrap();
    let start = Instant::now();
    let r = c.query("DEALLOCATE never_prepared").await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(
        error_fields(&r[0]),
        (
            "26000".to_string(),
            "prepared statement \"never_prepared\" does not exist".to_string()
        )
    );
    assert_eq!(&r[1].payload[..], b"I");
    assert!(start.elapsed() < Duration::from_secs(1), "no checkout");
    p1.batch_execute("COMMIT").await.unwrap();
    p2.batch_execute("COMMIT").await.unwrap();

    // Inside a transaction the error aborts it, as on PostgreSQL.
    let direct_reply = {
        let mut d = env.direct().await;
        d.query("BEGIN").await;
        let r = d.query("DEALLOCATE never_prepared").await;
        d.query("ROLLBACK").await;
        r
    };
    c.query("BEGIN").await;
    let r = c.query("DEALLOCATE never_prepared").await;
    assert_eq!(tags(&r), tags(&direct_reply));
    assert_eq!(error_fields(&r[0]), error_fields(&direct_reply[0]));
    assert_eq!(&r[1].payload[..], b"E");
    assert_eq!(&c.query("ROLLBACK").await.last().unwrap().payload[..], b"I");
}

/// What SQL prepares belongs to the server connection, which a transaction keeps: within one, `PREPARE`, `EXECUTE` and
/// `DEALLOCATE` work as on PostgreSQL.
#[tokio::test]
async fn sql_prepare_works_within_a_transaction() {
    let Some(env) = setup("sqlprepare", "").await else {
        return;
    };
    let mut c = env.raw().await;
    c.exchange(&[parse("mine", "select 7", &[]), sync()]).await;
    for (sql, tag) in [
        ("begin", "BEGIN"),
        ("prepare p as select 41", "PREPARE"),
        ("deallocate p", "DEALLOCATE"),
        ("prepare p as select 42", "PREPARE"),
        // One the client prepared by the protocol is still the proxy's.
        ("deallocate mine", "DEALLOCATE"),
        ("deallocate all", "DEALLOCATE ALL"),
        ("prepare p as select 43", "PREPARE"),
        ("deallocate prepare p", "DEALLOCATE"),
        ("commit", "COMMIT"),
    ] {
        let r = c.query(sql).await;
        assert_eq!(tags(&r), "CZ", "{sql}: {:?}", r.first());
        assert_eq!(r[0].payload, format!("{tag}\0").as_bytes(), "{sql}");
    }
}

/// `DEALLOCATE ALL` within a transaction goes to the server, where it frees the statements other clients share too:
/// they are prepared again when they are used.
#[tokio::test]
async fn deallocate_all_in_a_transaction_costs_other_clients_nothing() {
    let Some(env) = setup("deallocall", "").await else {
        return;
    };
    let (mut a, mut b) = (env.raw().await, env.raw().await);
    let pid = "select pg_backend_pid()";
    b.exchange(&[parse("s", "select n from t where n = $1", &[]), sync()])
        .await;
    let run = [bind("", "s", &["7"]), execute("", 0), sync()];
    assert_eq!(values(&b.exchange(&run).await), ["7"]);
    let held = values(&b.query(pid).await);

    assert_eq!(values(&a.query(pid).await), held, "one server connection");
    let on_server = "select count(*) from pg_prepared_statements where not from_sql";
    assert_ne!(values(&a.query(on_server).await), ["0"]);
    for sql in ["begin", "deallocate all"] {
        assert_eq!(tags(&a.query(sql).await), "CZ", "{sql}");
    }
    assert_eq!(
        values(&a.query(on_server).await),
        ["0"],
        "it went to the server"
    );
    assert_eq!(tags(&a.query("commit").await), "CZ");

    let r = b.exchange(&run).await;
    assert_eq!((&*tags(&r), values(&r)), ("2DCZ", vec!["7".to_string()]));
    assert_eq!(
        values(&b.query(pid).await),
        held,
        "still the same connection"
    );
}

#[tokio::test]
async fn sql_cannot_touch_shared_statement_names() {
    let Some(env) = setup("reserved", "").await else {
        return;
    };
    let mut c = env.raw().await;
    let reserved = "\"ARCO_0123456789abcdef\"";
    for sql in [
        format!("PREPARE {reserved} AS select 1"),
        format!("DEALLOCATE {reserved}"),
        format!("deallocate prepare {reserved};"),
        format!("select 1; DEALLOCATE {reserved}; PREPARE {reserved} AS select 2"),
        format!("/* c */ PREPARE {reserved} (int) AS select $1"),
    ] {
        let r = c.query(&sql).await;
        assert_eq!(tags(&r), "EZ", "{sql}");
        assert_eq!(error_fields(&r[0]).0, "42939", "{sql}");
    }
    // Not a statement: inside literals and comments, and ordinary names.
    for sql in [
        format!("select 'DEALLOCATE {reserved}'"),
        format!("select $$PREPARE {reserved} AS select 1$$"),
        format!("select 1 -- DEALLOCATE {reserved}"),
        format!("select 1 /* PREPARE {reserved} AS select 1 */"),
        "PREPARE arco_users AS select 1".to_string(),
        "PREPARE ARCO_0123456789abcdef AS select 1".to_string(),
    ] {
        let r = c.query(&sql).await;
        assert!(!tags(&r).contains('E'), "{sql}: {:?}", error_fields(&r[0]));
    }
    // A query inside an extended batch is checked too, and fails in its position.
    let r = c
        .exchange(&[
            parse("", "select 1", &[]),
            query(&format!("DEALLOCATE {reserved}")),
        ])
        .await;
    assert_eq!(tags(&r), "1EZ");
    assert_eq!(error_fields(&r[1]).0, "42939");
}

#[tokio::test]
async fn poisoned_backend_is_discarded() {
    let Some(env) = setup("poison", "").await else {
        return;
    };
    // One backend is pinned, so the client always runs on the other.
    let pin = env.client().await;
    pin.batch_execute("BEGIN; SELECT 1").await.unwrap();
    let mut c = env.raw().await;
    assert_eq!(
        tags(&c.exchange(&[parse("s1", "select 41", &[]), sync()]).await),
        "1Z"
    );
    let before = values(&c.query("select pg_backend_pid()").await);
    // Dynamic SQL is the gap no text check closes: it drops the shared statement behind the proxy's back.
    let r = c
        .query(
            "DO $$ BEGIN EXECUTE format('DEALLOCATE %I', \
             (select name from pg_prepared_statements where name like 'ARCO\\_%' limit 1)); END $$",
        )
        .await;
    assert_eq!(tags(&r), "CZ");
    // The client gets the error in place; the connection, now known to be out of step, is not reused.
    let r = c.exchange(&bind_exec("s1", &[])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "26000");
    let r = c.exchange(&bind_exec("s1", &[])).await;
    assert_eq!(
        (tags(&r), values(&r)),
        ("2DCZ".into(), vec!["41".to_string()])
    );
    let after = values(&c.query("select pg_backend_pid()").await);
    assert_ne!(after, before, "the poisoned backend was replaced");
    let admin = admin_client(&env.pg, "postgres").await;
    let pid: i32 = before[0].parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while admin
        .query_one(
            "select count(*) from pg_stat_activity where pid = $1",
            &[&pid],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
        > 0
    {
        assert!(
            Instant::now() < deadline,
            "the poisoned backend was not closed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    pin.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn statement_bytes_are_bounded() {
    let Some(env) = setup("stmtbytes", "").await else {
        return;
    };
    let mut c = env.raw().await;
    // Four statements of 20 MiB: the fourth exceeds the 64 MiB a client may keep.
    let big = "x".repeat(20 * 1024 * 1024);
    for i in 0..3 {
        let r = c
            .exchange(&[
                parse(&format!("big{i}"), &format!("select '{big}'"), &[]),
                sync(),
            ])
            .await;
        assert_eq!(tags(&r), "1Z", "statement {i}");
    }
    let r = c
        .exchange(&[parse("big3", &format!("select '{big}'"), &[]), sync()])
        .await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "53400");
    // Freeing one makes room again.
    assert_eq!(
        tags(&c.exchange(&[close(b'S', "big0"), sync()]).await),
        "3Z"
    );
    let r = c
        .exchange(&[parse("big3", &format!("select '{big}'"), &[]), sync()])
        .await;
    assert_eq!(tags(&r), "1Z");
}

#[tokio::test]
async fn parse_in_failed_transaction_is_refused() {
    let Some(env) = setup("failedtx", "").await else {
        return;
    };
    let mut c = env.raw().await;
    c.query("BEGIN").await;
    assert_eq!(
        tags(&c.exchange(&[parse("a", "select 1", &[]), sync()]).await),
        "1Z"
    );
    let r = c.query("select 1/0").await;
    assert_eq!(&r.last().unwrap().payload[..], b"E");
    // The server already has this text; PostgreSQL still refuses any Parse in a failed transaction.
    let r = c.exchange(&[parse("b", "select 1", &[]), sync()]).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(
        error_fields(&r[0]),
        (
            "25P02".to_string(),
            "current transaction is aborted, commands ignored until end of transaction block"
                .to_string()
        )
    );
    c.query("ROLLBACK").await;
    let r = c.exchange(&bind_exec("b", &[])).await;
    assert_eq!(error_fields(&r[0]).0, "26000", "b was not recorded");
}

#[tokio::test]
async fn function_call_inside_a_batch_is_refused() {
    let Some(env) = setup("fcall", "").await else {
        return;
    };
    let mut c = env.raw().await;
    c.send_all(&[
        parse("", "select 1", &[]),
        bind("", "", &[]),
        execute("", 0),
        flush(),
    ])
    .await;
    for &tag in b"12DC" {
        assert_eq!(c.recv().await.tag, tag);
    }
    // FunctionCall for oid 0 with no arguments: never answered with a ReadyForQuery here.
    c.send_all(&[(b'F', vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1])])
        .await;
    let m = c.recv().await;
    assert_eq!(m.tag, b'E');
    assert_eq!(error_fields(&m).0, "0A000");
    assert!(m.payload.starts_with(b"SFATAL\0"), "the session is closed");
    assert!(
        c.try_recv().await.is_none(),
        "no ReadyForQuery, the connection is closed"
    );
}

#[tokio::test]
async fn statement_names_are_bytes() {
    let Some(env) = setup("bytenames", "").await else {
        return;
    };
    let mut c = env.raw().await;
    // Two names that differ only in bytes that are not UTF-8: distinct statements, as on PostgreSQL.
    let frame = |name: &[u8], sql: &str| {
        let mut p = name.to_vec();
        p.push(0);
        p.extend_from_slice(sql.as_bytes());
        p.extend_from_slice(&[0, 0, 0]);
        (b'P', p)
    };
    let bind_named = |name: &[u8]| {
        let mut p = vec![0];
        p.extend_from_slice(name);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
        (b'B', p)
    };
    for (name, sql) in [
        (&[0xff, b'a'][..], "select 1"),
        (&[0xfe, b'a'][..], "select 2"),
    ] {
        assert_eq!(tags(&c.exchange(&[frame(name, sql), sync()]).await), "1Z");
    }
    for (name, want) in [(&[0xff, b'a'][..], "1"), (&[0xfe, b'a'][..], "2")] {
        let r = c
            .exchange(&[bind_named(name), execute("", 0), sync()])
            .await;
        assert_eq!(values(&r), vec![want]);
    }
}

/// Drivers such as tokio-postgres send transaction control as a named prepared statement. In a failed transaction
/// PostgreSQL accepts the Parse of a transaction-exit statement, also when the proxy already has its text prepared on
/// the backend (one connection: the second time it is cached).
#[tokio::test]
async fn named_rollback_in_failed_transaction_works() {
    let Some(env) = setup_sized("namedrollback", "", 1).await else {
        return;
    };
    let c = env.client().await;
    for round in 0..2 {
        c.batch_execute("BEGIN").await.unwrap();
        assert!(c.batch_execute("select 1/0").await.is_err());
        assert!(
            c.execute("select 1", &[]).await.is_err(),
            "round {round}: aborted"
        );
        c.execute("ROLLBACK", &[])
            .await
            .unwrap_or_else(|e| panic!("round {round}: ROLLBACK: {e}"));
        assert_eq!(first(&c, "select 'ok'").await, "ok");
    }
    // COMMIT of a failed transaction rolls it back (tag ROLLBACK), cached or not.
    for round in 0..2 {
        c.batch_execute("BEGIN").await.unwrap();
        assert!(c.batch_execute("select 1/0").await.is_err());
        c.execute("COMMIT", &[])
            .await
            .unwrap_or_else(|e| panic!("round {round}: COMMIT: {e}"));
        assert_eq!(first(&c, "select 'ok'").await, "ok");
    }
    // The raw view: COMMIT in E answers ParseComplete, and its execution reports ROLLBACK.
    let mut r = env.raw().await;
    r.query("BEGIN").await;
    assert_eq!(
        &r.query("select 1/0").await.last().unwrap().payload[..],
        b"E"
    );
    let mut frames = vec![parse("c1", "COMMIT", &[])];
    frames.extend(bind_exec("c1", &[]));
    let reply = r.exchange(&frames).await;
    assert_eq!(tags(&reply), "12CZ");
    assert_eq!(&reply[2].payload[..], b"ROLLBACK\0");
    assert_eq!(&reply[3].payload[..], b"I");
    // Not a transaction-exit statement: refused as PostgreSQL does.
    r.query("BEGIN").await;
    r.query("select 1/0").await;
    let reply = r.exchange(&[parse("s1", "select 1", &[]), sync()]).await;
    let reply2 = r.exchange(&[parse("s2", "select 1", &[]), sync()]).await;
    assert_eq!(error_fields(&reply[0]).0, "25P02");
    assert_eq!(error_fields(&reply2[0]).0, "25P02");
    r.query("ROLLBACK").await;
}

/// Runs the statement `name` once from the unnamed portal, prepared first with the text `sql`.
fn run(name: &str, sql: &str) -> Vec<Frame> {
    let mut frames = vec![parse(name, sql, &[])];
    frames.extend(run_again(name));
    frames
}

fn run_again(name: &str) -> Vec<Frame> {
    vec![bind("", name, &[]), execute("", 0)]
}

/// (tag, payload) of every message. Of an error only the code and the text: the proxy's own have no source line.
fn seen(msgs: &[arco_proxy_core::protocol::Message]) -> Vec<(char, String)> {
    let shown = |m: &arco_proxy_core::protocol::Message| match m.tag {
        b'E' => format!("{:?}", error_fields(m)),
        _ => String::from_utf8_lossy(&m.payload).into_owned(),
    };
    msgs.iter().map(|m| (m.tag as char, shown(m))).collect()
}

/// The queries that `batch` prepares, but one that fails.
fn queries(batch: &[Frame]) -> Vec<String> {
    let parses = batch.iter().filter(|(tag, _)| *tag == b'P');
    let texts = parses.map(|(_, payload)| {
        let text = payload.split(|b| *b == 0).nth(1).unwrap();
        String::from_utf8(text.to_vec()).unwrap()
    });
    texts
        .filter(|t| t.starts_with("select") && !t.contains("1/0"))
        .collect()
}

/// Sends `batches`, each with a Sync after it unless it ends with a Query, to PostgreSQL and through the proxy, whose only
/// server connection has the texts of [`KNOWN`] already. The replies must be the same. Returns their tags, batch by batch.
///
/// Afterwards other clients use the texts of [`KNOWN`] and of `batches`: what the proxy believes the connection has is what
/// it has.
async fn same_as_direct(env: &Env, what: &str, batches: &[Vec<Frame>]) -> Vec<String> {
    let mut other = env.raw().await;
    for (i, sql) in KNOWN.iter().enumerate() {
        let r = other
            .exchange(&[parse(&format!("k{i}"), sql, &[]), sync()])
            .await;
        assert_eq!(tags(&r), "1Z", "{what}: {sql}");
    }
    let (mut proxied, mut direct) = (env.raw().await, env.direct().await);
    let mut all = Vec::new();
    for (i, batch) in batches.iter().enumerate() {
        let mut batch = batch.clone();
        if batch.last().is_none_or(|(tag, _)| *tag != b'Q') {
            batch.push(sync());
        }
        let want = direct.exchange(&batch).await;
        let got = proxied.exchange(&batch).await;
        assert_eq!(seen(&got), seen(&want), "{what}: batch {i}");
        all.push(tags(&want));
    }
    let mut late = env.raw().await;
    for (i, sql) in batches.iter().flat_map(|b| queries(b)).enumerate() {
        let mut batch = run(&format!("l{i}"), &sql);
        batch.push(sync());
        let r = late.exchange(&batch).await;
        assert_eq!(
            seen(&r)[0].0,
            '1',
            "{what}: {sql} of a late client: {:?}",
            seen(&r)
        );
        assert_eq!(tags(&r), "12DCZ", "{what}: {sql} of a late client");
    }
    for (i, sql) in KNOWN
        .iter()
        .enumerate()
        .filter(|(_, s)| s.contains("select"))
    {
        let r = other.exchange(&bind_exec(&format!("k{i}"), &[])).await;
        assert_eq!(tags(&r), "2DCZ", "{what}: {sql} of another client");
    }
    all
}

const KNOWN: [&str; 9] = [
    "select 1",
    "select 2",
    "discard all",
    "deallocate all",
    "rollback",
    "rollback and chain",
    "commit",
    "rollback to savepoint a",
    "begin",
];

/// What a batch prepares after its `DISCARD ALL` or `DEALLOCATE ALL` stays, and what it prepared before is gone.
#[tokio::test]
async fn a_statement_parsed_after_discard_all_stays() {
    let Some(env) = setup_sized("afterdiscard", "", 1).await else {
        return;
    };
    for all in [
        "discard all",
        "deallocate all",
        "/* c */ DEALLOCATE prepare ALL;",
    ] {
        for text in ["select 22", "select 2"] {
            let batch = [run("s1", all), run("s2", text)].concat();
            let r = same_as_direct(&env, all, &[batch, run_again("s2"), run_again("s1")]).await;
            assert_eq!(r, ["12C12DCZ", "2DCZ", "EZ"], "{all}");
        }
        // The statement comes from the unnamed one.
        let batch = [run("", all), run("s2", "select 2")].concat();
        same_as_direct(&env, all, &[batch, run_again("s2")]).await;
        // A name of before is free again, also for another text.
        let batches = [
            vec![parse("s2", "select 1", &[]), parse("old", "select 1", &[])],
            [run("s1", all), run("s2", "select 2")].concat(),
            run_again("s2"),
            run_again("old"),
        ];
        let r = same_as_direct(&env, all, &batches).await;
        assert_eq!(r, ["11Z", "12C12DCZ", "2DCZ", "EZ"], "{all}");
        // An error afterwards takes back what it skips, not what ran.
        let batches = [
            vec![parse("old", "select 1", &[])],
            [
                run("s1", all),
                run("s2", "select 2"),
                run("bad", "select 1/0"),
                run("s3", "select 1"),
            ]
            .concat(),
            run_again("s2"),
            run_again("s3"),
            run_again("old"),
        ];
        same_as_direct(&env, all, &batches).await;
    }
    // Within a transaction, from a portal that an earlier batch bound.
    let batches = [
        run("b", "begin"),
        vec![
            parse("d", "deallocate all", &[]),
            parse("s1", "select 1", &[]),
            bind("p", "d", &[]),
        ],
        [vec![execute("p", 0)], run("s2", "select 2")].concat(),
        run_again("s2"),
        run_again("s1"),
        run("r", "rollback"),
        run_again("s2"),
        run_again("s1"),
    ];
    let r = same_as_direct(&env, "a portal", &batches).await;
    assert_eq!(r[2], "C12DCZ");
}

/// The texts the server connection had before a `DISCARD ALL` are prepared again after it, in the same batch.
#[tokio::test]
async fn discard_all_twice_in_a_batch_prepares_again() {
    let Some(env) = setup_sized("discardtwice", "", 1).await else {
        return;
    };
    for all in ["discard all", "deallocate all"] {
        let batch = [
            run("s1", all),
            run("s2", all),
            run("s3", "select 1"),
            run("s4", all),
            run("s5", "select 1"),
        ]
        .concat();
        let batches = [batch, run_again("s5"), run_again("s3"), run_again("s1")];
        let r = same_as_direct(&env, all, &batches).await;
        // After a query a `DISCARD ALL` is refused, within the batch as in a block.
        let want = match all {
            "discard all" => ["12C12C12DC12EZ", "EZ", "2DCZ", "EZ"],
            _ => ["12C12C12DC12C12DCZ", "2DCZ", "EZ", "EZ"],
        };
        assert_eq!(r, want, "{all}");
    }
}

/// PostgreSQL refuses `DISCARD ALL` in a transaction block and discards nothing. One that an error skips, or that is the
/// victim of a failed block, discards nothing either.
#[tokio::test]
async fn a_discard_all_that_fails_forgets_nothing() {
    let Some(env) = setup_sized("discardfails", "", 1).await else {
        return;
    };
    let prepare = || vec![parse("s1", "select 1", &[]), parse("s2", "select 22", &[])];
    let after = || [run("d", "discard all"), run("s3", "select 2")].concat();
    let left = || [run_again("s1"), run_again("s2")].concat();
    let cases: [(&str, Vec<Vec<Frame>>); 4] = [
        (
            "in a block",
            vec![prepare(), run("b", "begin"), after(), run("r", "rollback")],
        ),
        (
            "in the block of the batch",
            vec![
                prepare(),
                [run("b", "begin"), after()].concat(),
                run("r", "rollback"),
            ],
        ),
        (
            "skipped",
            vec![prepare(), [run("bad", "select 1/0"), after()].concat()],
        ),
        (
            "in a failed block",
            vec![
                prepare(),
                run("b", "begin"),
                run("bad", "select 1/0"),
                run("d", "deallocate all"),
                run("r", "rollback"),
            ],
        ),
    ];
    for (what, mut batches) in cases {
        batches.extend([left(), run_again("s3")]);
        let r = same_as_direct(&env, what, &batches).await;
        assert_eq!(r[r.len() - 2..], ["2DC2DCZ", "EZ"], "{what}");
    }
}

/// Once a statement of a batch has ended the failed block (or gone back to a savepoint), the next ones run.
#[tokio::test]
async fn a_parse_after_rollback_in_the_batch_runs() {
    let Some(env) = setup_sized("afterrollback", "", 1).await else {
        return;
    };
    let failed = || {
        vec![
            run("b", "begin"),
            run("sp", "savepoint a"),
            run("bad", "select 1/0"),
        ]
    };
    for exit in [
        "rollback",
        "rollback and chain",
        "commit",
        "rollback to savepoint a",
        "abort",
        "end",
        "prepare transaction 'x'",
        "; rollback",
    ] {
        for name in ["", "x"] {
            let what = format!("{exit} as {name:?}");
            let after = || run("s2", "select 2");
            // In one go; with a Flush between them; from a portal of the batch before.
            let batches = [
                vec![[run(name, exit), after()].concat()],
                vec![[run(name, exit), vec![flush()], after()].concat()],
                vec![
                    vec![parse(name, exit, &[]), bind("p", name, &[])],
                    [vec![execute("p", 0)], after()].concat(),
                ],
            ];
            for batch in batches {
                let mut all = failed();
                all.extend(batch);
                all.extend([run_again("s2"), run("end", "rollback")]);
                let r = same_as_direct(&env, &what, &all).await;
                assert_eq!(r[r.len() - 2], "2DCZ", "{what}");
                assert!(r[r.len() - 3].ends_with("C12DCZ"), "{what}");
            }
        }
        // A name in use is reported as such, no more as the fault of the block.
        let mut all = failed();
        all.push([run("x", exit), run("sp", "select 2")].concat());
        all.push(run("end", "rollback"));
        same_as_direct(&env, exit, &all).await;
    }
}

/// A `ROLLBACK` that did not run changes nothing: what follows is skipped, and the block stays failed.
#[tokio::test]
async fn a_rollback_that_is_skipped_ends_nothing() {
    let Some(env) = setup_sized("skippedrollback", "", 1).await else {
        return;
    };
    let batches = [
        run("b", "begin"),
        run("bad", "select 1/0"),
        [
            run("s1", "select 1"),
            run("x", "rollback"),
            run("s2", "select 2"),
        ]
        .concat(),
        run("s2", "select 2"),
        // No such savepoint.
        [run("y", "rollback to savepoint a"), run("s2", "select 2")].concat(),
        run("s2", "select 2"),
        run("x", "rollback"),
        run("s2", "select 2"),
        run_again("s2"),
    ];
    let r = same_as_direct(&env, "skipped", &batches).await;
    assert_eq!(r[2..], ["EZ", "EZ", "12EZ", "EZ", "12CZ", "12DCZ", "2DCZ"]);
}

/// A clear by a portal of the same batch or of one before, whatever its name: the batch and all after it go as on
/// PostgreSQL.
#[tokio::test]
async fn a_clear_through_a_portal_leaves_a_true_record() {
    let Some(env) = setup_sized("portalclear", "", 1).await else {
        return;
    };
    let long = "p".repeat(64);
    let begin = || [run("b", "begin"), vec![parse("old", "select 1", &[])]].concat();
    for all in ["deallocate all", "; ;deallocate all"] {
        for portal in ["", "p", &long] {
            let what = format!("{all} from {portal:?}");
            let (mut batches, clear) = match portal {
                "" => (vec![begin()], run("d", all)),
                portal => (
                    vec![begin(), vec![parse("d", all, &[]), bind(portal, "d", &[])]],
                    vec![execute(portal, 0)],
                ),
            };
            // `new` is not on the connection yet, and the name `old` is free again.
            batches.push(
                [
                    clear,
                    run("new", "select 'new'"),
                    run("old", "select 2"),
                    run("s", "select 1"),
                ]
                .concat(),
            );
            batches.extend([run_again("new"), run_again("old"), run("c", "commit")]);
            batches.extend([run_again("s"), run_again("new"), run_again("d")]);
            let r = same_as_direct(&env, &what, &batches).await;
            assert_eq!(r[r.len() - 3..], ["2DCZ", "2DCZ", "EZ"], "{what}");
        }
    }
}

/// What a batch prepares behind a clear that starts with an empty statement is there, for its client and for others.
#[tokio::test]
async fn a_text_prepared_behind_an_odd_clear_is_known() {
    let Some(env) = setup_sized("oddclear", "", 1).await else {
        return;
    };
    let batch = [
        run("d", ";deallocate all"),
        vec![parse("s", "select 'new'", &[])],
    ]
    .concat();
    let r = same_as_direct(&env, "prepared only", std::slice::from_ref(&batch)).await;
    assert_eq!(r, ["12C1Z"]);
    let r = same_as_direct(&env, "and used", &[batch, run_again("s")]).await;
    assert_eq!(r, ["12C1Z", "2DCZ"]);
}

/// The texts that other clients had prepared before, and those of the client in question, run for another one.
async fn others_are_served(env: &Env, what: &str, texts: &[&str]) {
    let mut late = env.raw().await;
    let known = KNOWN.iter().filter(|s| s.contains("select"));
    for (i, sql) in known.chain(texts).enumerate() {
        let mut batch = run(&format!("l{i}"), sql);
        batch.push(sync());
        let r = late.exchange(&batch).await;
        assert_eq!(tags(&r), "12DCZ", "{what}: {sql}: {:?}", seen(&r));
    }
}

/// Where a reply shows that a batch was planned with the wrong records, the server connection is closed at the end of the
/// transaction: no other client gets it. Until then, and from then on, the client prepares anew what it needs.
#[tokio::test]
async fn a_connection_with_a_doubtful_record_is_closed() {
    let Some(env) = setup_sized("doubtfulrecord", "", 1).await else {
        return;
    };
    let begin = || {
        let prepare = [
            parse("d", "deallocate all", &[]),
            parse("old", "select 'old'", &[]),
            bind("p", "d", &[]),
        ];
        [run("b", "begin"), prepare.to_vec()].concat()
    };
    let swap = || vec![query("close p; declare p cursor for select 1")];
    let news = ["'1'", "'2'", "'3'", "'4'", "'5'"].map(|n| format!("select {n}"));
    let new = |i: usize| run("new", &news[i]);
    let then = |first: Vec<Frame>, more: Vec<Frame>| [first, more].concat();
    // The last batch before the client goes on in the same transaction, or after it, and its replies.
    let cases: Vec<(&str, Vec<Vec<Frame>>, &str)> = vec![
        (
            "a clear by the unnamed statement of an earlier transaction",
            vec![
                vec![
                    parse("old", "select 'old'", &[]),
                    parse("", "deallocate all", &[]),
                ],
                then(run_again(""), new(0)),
            ],
            "2C12DCZ",
        ),
        (
            "a clear by one portal of too many",
            vec![
                begin(),
                (0..100).map(|i| bind(&format!("p{i}"), "d", &[])).collect(),
                then(vec![execute("p99", 0)], new(1)),
            ],
            "C12DCZ",
        ),
        (
            "a clear by a portal that an error kept open",
            vec![
                begin(),
                run("sp", "savepoint a"),
                then(run("bad", "select 1/0"), vec![close(b'P', "p")]),
                run("back", "rollback to savepoint a"),
                then(vec![execute("p", 0)], new(2)),
            ],
            "C12DCZ",
        ),
        (
            "another portal by now",
            vec![begin(), swap(), vec![execute("p", 0)]],
            "DCZ",
        ),
        (
            "another portal by now, with more behind it",
            vec![begin(), swap(), then(vec![execute("p", 0)], new(4))],
            "DC12DCZ",
        ),
        // Nobody knows what the unnamed statement does, so nothing behind it is taken for what the connection has.
        (
            "a known text behind a clear",
            vec![
                vec![parse("", "deallocate all", &[])],
                then(run_again(""), run("s", "select 1")),
            ],
            "2C12DCZ",
        ),
        // The proxy believes that the connection has the statement. It is gone, as in PostgreSQL.
        (
            "a known statement behind a clear",
            vec![
                vec![
                    parse("s", "select 1", &[]),
                    parse("", "deallocate all", &[]),
                ],
                then(run_again(""), run_again("s")),
            ],
            "2CEZ",
        ),
    ];
    let mut other = env.raw().await;
    for (i, sql) in KNOWN.iter().enumerate() {
        let parse = parse(&format!("k{i}"), sql, &[]);
        assert_eq!(tags(&other.exchange(&[parse, sync()]).await), "1Z");
    }
    let pid = "select pg_backend_pid()";
    for (i, (what, batches, last)) in cases.into_iter().enumerate() {
        let new = news.get(i).map_or("select 1", |n| n);
        let before = values(&other.query(pid).await);
        // The connection has the texts of `KNOWN`.
        for (i, _) in KNOWN
            .iter()
            .enumerate()
            .filter(|(_, s)| s.starts_with("select"))
        {
            let r = other.exchange(&bind_exec(&format!("k{i}"), &[])).await;
            assert_eq!(tags(&r), "2DCZ");
        }
        let mut a = env.raw().await;
        let mut told = String::new();
        for mut batch in batches {
            if batch.last().is_none_or(|(tag, _)| *tag != b'Q') {
                batch.push(sync());
            }
            told = tags(&a.exchange(&batch).await);
        }
        assert_eq!(told, last, "{what}");
        // Texts the connection may have or not, in what is left of the transaction or in a new one.
        for (name, sql) in [
            ("one", "select 1"),
            ("old", "select 'old'"),
            ("c", "commit"),
        ] {
            let mut batch = run(name, sql);
            batch.push(sync());
            let r = a.exchange(&batch).await;
            let want = if name == "c" { "12CZ" } else { "12DCZ" };
            // `commit` outside a transaction comes with a warning.
            let got = tags(&r).replace('N', "");
            assert_eq!(got, want, "{what}: {sql}: {:?}", seen(&r));
        }
        others_are_served(&env, what, &["select 'old'", new]).await;
        let after = values(&other.query(pid).await);
        assert_ne!(after, before, "{what}: closed");
    }
}

/// With nothing behind it that relies on the records, a clear that nobody foresaw costs no connection.
#[tokio::test]
async fn an_unforeseen_clear_alone_keeps_the_connection() {
    let Some(env) = setup_sized("unforeseen", "", 1).await else {
        return;
    };
    let mut c = env.raw().await;
    let before = values(&c.query("select pg_backend_pid()").await);
    let behind: [Vec<Frame>; 3] = [vec![], vec![close(b'S', "old")], run("", "select 3")];
    for behind in behind {
        let batches = [
            vec![parse("old", "select 1", &[]), parse("", "discard all", &[])],
            [run_again(""), behind].concat(),
            run_again("old"),
        ];
        let r = same_as_direct(&env, "nothing behind it", &batches).await;
        assert_eq!(r[2], "EZ");
        let same = values(&c.query("select pg_backend_pid()").await);
        assert_eq!(same, before, "the record is right");
    }
}

/// A function that is called while a statement is bound can close a portal and open a cursor of the same name, so what was
/// a `DEALLOCATE ALL` runs a query. A second clear in the batch must not hide that.
#[tokio::test]
async fn a_portal_swapped_while_binding_hurts_nobody_else() {
    let Some(env) = setup_sized("swapped", "", 1).await else {
        return;
    };
    let mut c = env.direct().await;
    for sql in [
        format!("create schema authorization \"{}\"", env.name),
        "create function swap(name text) returns int language plpgsql immutable as $$ \
         declare c refcursor := name; begin close c; open c for select 1; return 1; end $$"
            .to_string(),
    ] {
        let r = c.query(&sql).await;
        assert_eq!(tags(&r), "CZ", "{:?}", seen(&r));
    }
    let mut other = env.raw().await;
    for (i, sql) in KNOWN.iter().enumerate() {
        let parse = parse(&format!("k{i}"), sql, &[]);
        assert_eq!(tags(&other.exchange(&[parse, sync()]).await), "1Z");
    }
    let before = values(&other.query("select pg_backend_pid()").await);
    let mut a = env.raw().await;
    let prepare = [
        parse("old", "select 'old'", &[]),
        parse("w", "select swap('p')", &[]),
        sync(),
    ];
    assert_eq!(tags(&a.exchange(&prepare).await), "11Z");
    let r = a
        .exchange(&[
            parse("", "deallocate all", &[]),
            bind("p", "", &[]),
            bind("q", "w", &[]),
            execute("p", 0),
            execute("nosuch", 0),
            bind("p2", "", &[]),
            execute("p2", 0),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "122DCEZ", "{:?}", seen(&r));
    others_are_served(&env, "swapped", &["select 'old'"]).await;
    let after = values(&other.query("select pg_backend_pid()").await);
    assert_ne!(after, before, "the connection was closed");
}

/// The unnamed statement of an earlier transaction can be a COPY. What the client sent behind it is no data, and it waits
/// for replies: nobody waits for data from it.
#[tokio::test]
async fn a_copy_nobody_knows_of_does_not_stall() {
    let Some(env) = setup_sized("unknowncopy", "", 1).await else {
        return;
    };
    let mut c = env.direct().await;
    for sql in [
        format!("create schema authorization \"{}\"", env.name),
        "create table copied (a int)".to_string(),
    ] {
        assert_eq!(tags(&c.query(&sql).await), "CZ", "{sql}");
    }
    let mut a = env.raw().await;
    let copy = parse("", "copy copied from stdin", &[]);
    assert_eq!(tags(&a.exchange(&[copy, sync()]).await), "1Z");
    let mut batch = run_again("");
    batch.extend([parse("s", "select 1", &[]), sync()]);
    a.send_all(&batch).await;
    let limit = Duration::from_secs(5);
    let answered = async {
        loop {
            let m = a.recv().await;
            if m.tag == b'E' {
                return error_fields(&m).0;
            }
        }
    };
    let code = tokio::time::timeout(limit, answered).await;
    assert_eq!(code.expect("no stall"), "08P01");
    let next = async { env.raw().await.query("select 1").await };
    let r = tokio::time::timeout(limit, next).await;
    assert_eq!(tags(&r.expect("the pool has a connection")), "TDCZ");
}

/// Portals of a `DEALLOCATE ALL` or `ROLLBACK` take no room from those of a `SET`.
#[tokio::test]
async fn a_set_beside_many_other_portals_is_kept() {
    let Some(env) = setup_sized("manyportals", "", 1).await else {
        return;
    };
    for sql in ["deallocate all", "rollback"] {
        let batches = [
            run("b", "begin"),
            [parse("d", sql, &[])]
                .into_iter()
                .chain((0..1024).map(|i| bind(&format!("p{i}"), "d", &[])))
                .collect(),
            vec![
                parse("set", "set statement_timeout = 12345", &[]),
                bind("q", "set", &[]),
                execute("q", 0),
            ],
            run("c", "commit"),
            vec![query("show statement_timeout")],
        ];
        let r = same_as_direct(&env, sql, &batches).await;
        assert_eq!(r[4], "TDCZ");
    }
}

/// The tags without ParameterStatus: PostgreSQL reports `search_path` from 18 on.
fn answers(msgs: &[arco_proxy_core::protocol::Message]) -> String {
    tags(msgs).replace('S', "")
}

/// A text that a batch prepares after it changed the `search_path` is not the one another client prepares under the path of
/// before: its tables have another shape, or its parameters another type.
#[tokio::test]
async fn a_text_parsed_after_a_path_change_is_not_shared_with_the_old_path() {
    let Some(env) = setup_sized("oldpath", "", 1).await else {
        return;
    };
    // `"$user"`, the first of the default path, and `app`.
    let mut c = env.direct().await;
    for sql in [
        format!("create schema authorization \"{}\"", env.name),
        "create schema app".to_string(),
        format!("create table \"{}\".t (a date)", env.name),
        "create table app.t (a timestamp, b int)".to_string(),
        "insert into app.t values ('2026-01-01 10:00', 1)".to_string(),
    ] {
        assert_eq!(answers(&c.query(&sql).await), "CZ", "{sql}");
    }
    let mut wrong = Vec::new();
    for change in [
        "discard all".to_string(),
        format!("set search_path = \"{}\"", env.name),
    ] {
        for (i, (sql, params)) in [
            ("select * from t", vec![]),
            ("select 1 from t where a = $1", vec!["2026-01-01 10:00"]),
        ]
        .into_iter()
        .enumerate()
        {
            // Nothing of the case before is on the connection.
            let sql = format!("{sql} /* {} {i} */", change.len());
            let mut replies = Vec::new();
            for direct in [true, false] {
                let (mut a, mut b) = if direct {
                    (env.direct().await, env.direct().await)
                } else {
                    (env.raw().await, env.raw().await)
                };
                for c in [&mut a, &mut b] {
                    assert_eq!(answers(&c.query("set search_path = app").await), "CZ");
                }
                let mut batch = run("", &change);
                batch.extend([parse("s2", &sql, &[]), sync()]);
                assert_eq!(answers(&a.exchange(&batch).await), "12C1Z");
                let mut batch = vec![parse("x", &sql, &[])];
                batch.extend(bind_exec("x", &params));
                replies.push(seen(&b.exchange(&batch).await));
            }
            println!(
                "{sql}\n  PostgreSQL {:?}\n  proxy      {:?}",
                replies[0], replies[1]
            );
            if replies[0] != replies[1] {
                wrong.push(sql);
            }
        }
    }
    assert!(wrong.is_empty(), "not as PostgreSQL: {wrong:?}");
}

/// Schemas `a` and `b`, each with a table `t` whose column `v` has another type and value.
async fn two_schemas(env: &Env) {
    let mut c = env.direct().await;
    for sql in [
        "create schema a",
        "create schema b",
        "create table a.t (v text)",
        "create table b.t (v int)",
        "insert into a.t values ('of a')",
        "insert into b.t values (2)",
    ] {
        assert_eq!(answers(&c.query(sql).await), "CZ", "{sql}");
    }
}

/// Prepares `sql` under `name` and runs it: the first column of the rows, or the error.
async fn prepared(c: &mut RawClient, name: &str, sql: &str) -> Vec<String> {
    let mut batch = run(name, sql);
    batch.push(sync());
    let r = c.exchange(&batch).await;
    match r.iter().find(|m| m.tag == b'E') {
        Some(e) => vec![format!("{:?}", error_fields(e))],
        None => values(&r),
    }
}

/// How many statements with `text` in them the pool's only connection has.
async fn on_server(c: &mut RawClient, text: &str) -> String {
    let sql = format!(
        "select count(*) from pg_prepared_statements where name like 'ARCO%' and statement like '%{text}%'"
    );
    values(&c.query(&sql).await).remove(0)
}

const IN_DOUBT: [&str; 5] = [
    "begin",
    "set search_path = a",
    "savepoint s",
    "set search_path = b",
    "rollback to s",
];

/// The proxy does not know the `search_path` after `ROLLBACK TO`. It must not take it for the one the client had before.
#[tokio::test]
async fn after_a_rolled_back_savepoint_statements_are_not_shared() {
    let Some(env) = setup_sized("doubtfulpath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let ways: [(&str, &[&str]); 4] = [
        ("rolled back", &IN_DOUBT),
        // Not readable: a comment.
        ("unreadable", &["begin", "set search_path = a /* c */"]),
        ("several statements", &["begin; set search_path = a"]),
        (
            "by a procedure",
            &["begin", "set search_path = a", "do $$ begin end $$"],
        ),
    ];
    for (i, (what, statements)) in ways.into_iter().enumerate() {
        for before in [None, Some("set search_path = b")] {
            let sql = format!("select v from t /* {i} {} */", before.is_some());
            let (mut one, mut two) = (env.raw().await, env.raw().await);
            assert_eq!(answers(&two.query("set search_path = b").await), "CZ");
            for sql in before.iter().chain(statements) {
                assert!(!tags(&one.query(sql).await).contains('E'), "{what}: {sql}");
            }
            assert_eq!(prepared(&mut one, "q", &sql).await, ["of a"], "{what}");
            assert_eq!(answers(&one.query("commit").await), "CZ");
            assert_eq!(prepared(&mut two, "q", &sql).await, ["2"], "{what}");
            // Nor with a later transaction of its own.
            one.query("set search_path = b").await;
            assert_eq!(prepared(&mut one, "q2", &sql).await, ["2"], "{what}");
        }
    }
}

/// A statement the connection lacks is prepared again when it is used. By then the `search_path` can be another than when
/// the client prepared it, or not known: what is prepared then is not what others know by the path of before.
#[tokio::test]
async fn a_statement_prepared_again_under_another_path_is_not_shared() {
    let Some(env) = setup_sized("againpath", "prepared_cache_size = 1", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let known: &[&str] = &["begin", "set search_path = a"];
    for (i, change) in [known, &IN_DOUBT].into_iter().enumerate() {
        let sql = format!("select v from t /* {i} */");
        let (mut one, mut two) = (env.raw().await, env.raw().await);
        for c in [&mut one, &mut two] {
            assert_eq!(answers(&c.query("set search_path = b").await), "CZ");
        }
        assert_eq!(prepared(&mut one, "q", &sql).await, ["2"]);
        // There is room for one.
        prepared(&mut two, "other", "select 1").await;
        for sql in change {
            assert_eq!(answers(&one.query(sql).await), "CZ", "{sql}");
        }
        let r = one.exchange(&bind_exec("q", &[])).await;
        assert_eq!(values(&r), ["of a"], "case {i}");
        assert_eq!(answers(&one.query("commit").await), "CZ");
        assert_eq!(prepared(&mut two, "q", &sql).await, ["2"], "case {i}");
    }
}

/// A statement that is nobody else's is closed when its transaction ends, however it does. The client can go on using it,
/// and it is one as any other then.
#[tokio::test]
async fn a_statement_of_an_unknown_path_does_not_stay() {
    let Some(env) = setup_sized("nopathleft", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let mut watch = env.raw().await;
    let pid = backend(&mut watch).await;
    for end in ["commit", "rollback", "leave", "sync"] {
        for round in 0..3 {
            let mut c = env.raw().await;
            if end == "sync" {
                // All in one batch.
                let mut batch: Vec<Frame> = IN_DOUBT.iter().flat_map(|s| run("", s)).collect();
                batch.extend(run("q", "select v from t /* mark */"));
                batch.extend(run("", "commit"));
                batch.push(sync());
                let r = c.exchange(&batch).await;
                assert!(!tags(&r).contains('E'), "{}", tags(&r));
                assert_eq!(values(&r), ["of a"]);
            } else {
                for sql in IN_DOUBT {
                    assert_eq!(answers(&c.query(sql).await), "CZ", "{sql}");
                }
                for name in ["q", "q2"] {
                    let row = prepared(&mut c, name, "select v from t /* mark */").await;
                    assert_eq!(row, ["of a"]);
                }
                let there = on_server(&mut c, "mark").await;
                assert_ne!(there, "0", "within the transaction");
            }
            match end {
                "leave" => drop(c),
                "sync" => {}
                _ => assert_eq!(answers(&c.query(end).await), "CZ"),
            }
            assert_eq!(on_server(&mut watch, "mark").await, "0", "{end} {round}");
        }
    }
    // It outlives its transaction for the client, and is shared from then on.
    let mut clients = Vec::new();
    for _ in 0..2 {
        let mut c = env.raw().await;
        for sql in IN_DOUBT {
            c.query(sql).await;
        }
        prepared(&mut c, "q", "select v from t /* mark */").await;
        c.query("rollback").await;
        c.query("set search_path = b").await;
        clients.push(c);
    }
    for _ in 0..3 {
        for c in &mut clients {
            assert_eq!(values(&c.exchange(&bind_exec("q", &[])).await), ["2"]);
        }
        assert_eq!(on_server(&mut watch, "mark").await, "1");
    }
    assert_eq!(backend(&mut watch).await, pid, "it kept its connection");
}

/// The path that the statements before it in the batch leave, whatever they are.
#[tokio::test]
async fn a_text_has_the_path_of_its_place_in_the_batch() {
    let Some(env) = setup_sized("batchpath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let ways: [(&str, &[&str], &str); 9] = [
        ("set", &["set search_path = a"], "of a"),
        (
            "committed",
            &["begin", "set search_path = a", "commit"],
            "of a",
        ),
        ("undone", &["begin", "set search_path = a", "rollback"], "2"),
        ("to a savepoint", &IN_DOUBT, "of a"),
        ("unreadable", &["set search_path = a /* c */"], "of a"),
        (
            "another setting",
            &["set search_path = a", "set app.x = 1"],
            "of a",
        ),
        (
            "deallocate",
            &["set search_path = a", "deallocate all"],
            "of a",
        ),
        (
            "twice",
            &["set search_path = a", "set search_path = b"],
            "2",
        ),
        ("nothing", &["begin", "select 1", "rollback"], "2"),
    ];
    for (i, (what, statements, want)) in ways.into_iter().enumerate() {
        let sql = format!("select v from t /* {i} */");
        let (mut one, mut two, mut three) = (env.raw().await, env.raw().await, env.raw().await);
        for (c, path) in [(&mut one, "b"), (&mut two, "b"), (&mut three, "a")] {
            c.query(&format!("set search_path = {path}")).await;
        }
        let mut batch: Vec<Frame> = statements.iter().flat_map(|s| run("", s)).collect();
        batch.extend(run("q", &sql));
        batch.push(sync());
        let r = one.exchange(&batch).await;
        assert!(!tags(&r).contains('E'), "{what}: {:?}", seen(&r));
        assert_eq!(values(&r).last().unwrap(), want, "{what}");
        one.query("rollback").await;
        assert_eq!(prepared(&mut two, "q", &sql).await, ["2"], "{what}");
        assert_eq!(prepared(&mut three, "q", &sql).await, ["of a"], "{what}");
    }
}

/// PostgreSQL leaves out the schemas of a `search_path` that the role may not use. So behind a `SET ROLE` a path the client
/// sets, or goes back to, does not say what a text means: not until the transaction ends.
#[tokio::test]
async fn behind_a_set_role_a_known_path_is_not_shared() {
    let Some(env) = setup_sized("rolepath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    // It may not use schema `a`.
    let (name, role) = (&env.name, format!("{}_other", env.name));
    let admin = admin_client(&env.pg, "postgres").await;
    for sql in [
        format!("drop role if exists {role}"),
        format!("create role {role}"),
        format!("grant {role} to {name}"),
        // For the connection of the pool, which there is not yet.
        format!("alter role {name} set search_path = a, b"),
    ] {
        admin.batch_execute(&sql).await.expect("prepare the role");
    }
    migrate(&env, &format!("grant usage on schema b to {role}")).await;
    migrate(&env, &format!("grant select on b.t to {role}")).await;

    let set_role = format!("set role {role}");
    let set_path = "set search_path = a, b";
    let mut wrong = Vec::new();
    for (i, (what, back)) in [("set search_path", set_path), ("reset all", "reset all")]
        .into_iter()
        .enumerate()
    {
        let sql = format!("select v from t /* {i} */");
        let (mut one, mut two) = (env.raw().await, env.raw().await);
        if back == set_path {
            assert!(!tags(&two.query(set_path).await).contains('E'));
        }
        let mut batch: Vec<Frame> = ["begin", &set_role, back]
            .iter()
            .flat_map(|s| run("", s))
            .collect();
        batch.extend(run("q", &sql));
        batch.push(sync());
        let r = one.exchange(&batch).await;
        assert!(!tags(&r).contains('E'), "{what}: {:?}", seen(&r));
        assert_eq!(values(&r), ["2"], "{what}: the role sees b.t only");
        assert_eq!(answers(&one.query("rollback").await), "CZ");
        let got = prepared(&mut two, "q", &sql).await;
        if got != ["of a"] {
            wrong.push(format!("{what}: another client got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Its rights are in the tenant's database.
    migrate(&env, &format!("drop owned by {role}")).await;
    admin
        .batch_execute(&format!("drop role {role}"))
        .await
        .expect("drop the role");
}

/// Two clients whose own path is `b`: `one` runs `before` in a transaction, prepares a text there and runs `after`; then `two`
/// prepares the same text, which has to be about `b.t` for it. `known`: the proxy can read the path. Says what went wrong.
async fn shared_wrongly(
    env: &Env,
    known: bool,
    what: &str,
    before: &[&str],
    after: &[&str],
) -> Vec<String> {
    let mut wrong = Vec::new();
    for batched in [false, true] {
        let sql = format!("select v from t /* {what} {batched} */");
        let (mut one, mut two) = (env.raw().await, env.raw().await);
        for c in [&mut one, &mut two] {
            assert_eq!(answers(&c.query("set search_path = b").await), "CZ");
        }
        if batched {
            let mut batch: Vec<Frame> = before.iter().flat_map(|s| run("", s)).collect();
            batch.extend(run("q", &sql));
            batch.push(sync());
            let r = one.exchange(&batch).await;
            assert!(!tags(&r).contains('E'), "{what}: {:?}", seen(&r));
        } else {
            for sql in before {
                assert!(!tags(&one.query(sql).await).contains('E'), "{what}: {sql}");
            }
            prepared(&mut one, "q", &sql).await;
        }
        for sql in after {
            assert!(!tags(&one.query(sql).await).contains('E'), "{what}: {sql}");
        }
        let got = prepared(&mut two, "q", &sql).await;
        if got != ["2"] {
            wrong.push(format!("{what}, one batch {batched}: {got:?}"));
        }
        // The client's own use of it later: prepared anew if nobody knew the path, else what a session of its own gets, which
        // is a refusal, since the row has another type under the path it has now.
        let later = one.exchange(&bind_exec("q", &[])).await;
        let mut direct = env.direct().await;
        for sql in ["set search_path = b"].iter().chain(before) {
            direct.query(sql).await;
        }
        prepared(&mut direct, "q", &sql).await;
        for sql in after {
            direct.query(sql).await;
        }
        let theirs = direct.exchange(&bind_exec("q", &[])).await;
        // Where the path is reported a client keeps the one that a function gave it for the session.
        let same = seen(&later) == seen(&theirs) && (known || answers(&later) != "EZ");
        if values(&later) != ["2"] && !same {
            wrong.push(format!(
                "{what}, one batch {batched}, later: {:?}",
                seen(&later)
            ));
        }
    }
    wrong
}

/// What `SET LOCAL` gives is the path a text means its tables by, up to the end of the transaction.
#[tokio::test]
async fn a_local_path_is_not_shared_with_the_session_path() {
    let Some(env) = setup_sized("localpath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let ways: [(&str, &[&str]); 4] = [
        ("local", &["begin", "set local search_path = a"]),
        (
            "over the session's",
            &[
                "begin",
                "set search_path = b",
                "set local search_path to 'a'",
            ],
        ),
        ("by its other name", &["begin", "set local schema 'a'"]),
        ("quoted", &["begin", "set local \"search_path\" = a"]),
    ];
    let mut wrong = Vec::new();
    for (what, before) in ways {
        for end in ["commit", "rollback"] {
            let what = format!("{what}, {end}");
            let known = !what.starts_with("by its") && !what.starts_with("quoted");
            wrong.extend(shared_wrongly(&env, known, &what, before, &[end]).await);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_local_path_undone_by_a_savepoint_is_nobody_elses() {
    let Some(env) = setup_sized("localundone", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let ways: [(&str, &[&str]); 2] = [
        (
            "back to another",
            &[
                "begin",
                "set local search_path = a",
                "savepoint s",
                "set local search_path = b",
                "rollback to s",
            ],
        ),
        (
            "back to the session's",
            &[
                "begin",
                "savepoint s",
                "set local search_path = a",
                "rollback to s",
            ],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, before) in ways {
        wrong.extend(shared_wrongly(&env, false, what, before, &["commit"]).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The role decides which schemas of a path count, and what `"$user"` is.
#[tokio::test]
async fn a_local_role_is_nobody_elses() {
    let Some(env) = setup_sized("localrole", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let (name, role) = (&env.name, format!("{}_other", env.name));
    let admin = admin_client(&env.pg, "postgres").await;
    for sql in [
        format!("drop role if exists {role}"),
        format!("create role {role}"),
        format!("grant {role} to {name}"),
    ] {
        admin.batch_execute(&sql).await.expect("prepare the role");
    }
    // It may not use schema `a`, and has one of its own name.
    for sql in [
        format!("grant usage on schema b to {role}"),
        format!("grant select on b.t to {role}"),
        format!("create schema {role}"),
        format!("create table {role}.t (v date)"),
        format!("insert into {role}.t values ('2026-01-01')"),
        format!("grant usage on schema {role} to {role}"),
        format!("grant select on {role}.t to {role}"),
    ] {
        migrate(&env, &sql).await;
    }
    let mut wrong = Vec::new();
    for (i, (path, as_role, as_self)) in
        [("a, b", "2", "of a"), ("\"$user\", b", "2026-01-01", "2")]
            .into_iter()
            .enumerate()
    {
        for form in ["set local role", "set local role ="] {
            let sql = format!("select v from t /* {i} {} */", form.len());
            let (mut one, mut two) = (env.raw().await, env.raw().await);
            for c in [&mut one, &mut two] {
                let set = format!("set search_path = {path}");
                assert_eq!(answers(&c.query(&set).await), "CZ");
            }
            for sql in ["begin", &format!("{form} {role}")] {
                assert!(!tags(&one.query(sql).await).contains('E'), "{sql}");
            }
            assert_eq!(prepared(&mut one, "q", &sql).await, [as_role]);
            assert_eq!(answers(&one.query("commit").await), "CZ");
            let got = prepared(&mut two, "q", &sql).await;
            if got != [as_self] {
                wrong.push(format!("{path}, {form}: {got:?}"));
            }
        }
    }
    migrate(&env, &format!("drop schema {role} cascade")).await;
    migrate(&env, &format!("drop owned by {role}")).await;
    let drop = format!("drop role {role}");
    admin.batch_execute(&drop).await.expect("drop the role");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_path_set_by_set_config_is_nobody_elses() {
    let Some(env) = setup_sized("configpath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let mut wrong = Vec::new();
    for (what, call) in [
        ("local", "select set_config('search_path', 'a', true)"),
        ("session", "select set_config('search_path', 'a', false)"),
        (
            "quoted",
            "select pg_catalog.\"set_config\"('search_path', 'a', true)",
        ),
        (
            "by a cursor",
            "declare c cursor for select set_config('search_path', 'a', true)",
        ),
    ] {
        let fetch = if what == "by a cursor" {
            "fetch c"
        } else {
            "select 1"
        };
        let before = ["begin", call, fetch];
        wrong.extend(shared_wrongly(&env, false, what, &before, &["commit"]).await);
    }
    // Several statements in one query, and one that was prepared by the protocol in an earlier transaction.
    let query = "begin; select set_config('search_path', 'a', true)";
    let sql = "select v from t /* several */";
    let (mut one, mut two) = (env.raw().await, env.raw().await);
    for c in [&mut one, &mut two] {
        assert_eq!(answers(&c.query("set search_path = b").await), "CZ");
    }
    assert!(!tags(&one.query(query).await).contains('E'));
    assert_eq!(prepared(&mut one, "q", sql).await, ["of a"]);
    one.query("commit").await;
    let got = prepared(&mut two, "q", sql).await;
    if got != ["2"] {
        wrong.push(format!("several: {got:?}"));
    }
    let sql = "select v from t /* bound */";
    let parse = parse("set", "select set_config($1, $2, true)", &[]);
    assert_eq!(answers(&one.exchange(&[parse, sync()]).await), "1Z");
    one.query("begin").await;
    let r = one.exchange(&bind_exec("set", &["search_path", "a"])).await;
    assert_eq!(values(&r), ["a"]);
    assert_eq!(prepared(&mut one, "q2", sql).await, ["of a"]);
    one.query("commit").await;
    let got = prepared(&mut two, "q2", sql).await;
    if got != ["2"] {
        wrong.push(format!("bound: {got:?}"));
    }
    // One for the session does not stay on the connection either.
    let mut nobody = env.raw().await;
    let shown = values(&nobody.query("show search_path").await);
    one.query("select set_config('search_path', 'a', false)")
        .await;
    let now = values(&nobody.query("show search_path").await);
    if now != shown {
        wrong.push(format!("left to another client: {now:?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_block_that_may_set_the_path_is_nobody_elses() {
    let Some(env) = setup_sized("blockpath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let body = "$$ begin set local search_path = a; end $$";
    migrate(
        &env,
        &format!("create procedure b.p() language plpgsql as {body}"),
    )
    .await;
    let block = format!("do {body}");
    let mut wrong = Vec::new();
    for (what, sql) in [("do", block.as_str()), ("call", "call b.p()")] {
        wrong.extend(shared_wrongly(&env, false, what, &["begin", sql], &["commit"]).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A function whose call does not show that it changes the path: PostgreSQL tells of it from 18 on, with the next
/// ReadyForQuery.
#[tokio::test]
async fn a_path_changed_by_a_function_is_nobody_elses_where_it_is_reported() {
    let Some(env) = setup_sized("functionpath", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    if !env
        .raw()
        .await
        .params
        .iter()
        .any(|(k, _)| k == "search_path")
    {
        skipped("search_path is reported from PostgreSQL 18 on");
        return;
    }
    let body = "$$ begin set local search_path = a; return 1; end $$";
    let create = format!("create function b.moves() returns int language plpgsql as {body}");
    migrate(&env, &create).await;
    let sql = "select v from t";
    let (mut one, mut two) = (env.raw().await, env.raw().await);
    for c in [&mut one, &mut two] {
        c.query("set search_path = b").await;
    }
    for sql in ["begin", "select b.moves()"] {
        assert!(!tags(&one.query(sql).await).contains('E'), "{sql}");
    }
    assert_eq!(prepared(&mut one, "q", sql).await, ["of a"]);
    one.query("commit").await;
    assert_eq!(prepared(&mut two, "q", sql).await, ["2"]);
}

/// `pg_temp` is searched before all others. A temporary table is there up to the end of its transaction, or for as long as
/// the connection: then whatever is prepared on it later can be about the table.
#[tokio::test]
async fn a_temp_table_is_nobody_elses() {
    let Some(env) = setup_sized("temptable", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let drops = "create temp table t (v date) on commit drop";
    let stays = "create temporary table t (v date)";
    let drop = "drop table pg_temp.t";
    let mut wrong = Vec::new();
    for (what, before, after) in [
        ("on commit drop", &["begin", drops][..], &["commit"][..]),
        ("rolled back", &["begin", stays], &["rollback"]),
        ("dropped", &["begin", stays], &["commit", drop]),
        (
            "into",
            &["begin", "select 'x' as v into temp t"],
            &["commit", drop],
        ),
        (
            "by its schema",
            &["begin", "create table pg_temp.t (v date)"],
            &["rollback"],
        ),
        // The transaction of the table is long over.
        ("stayed", &[stays, "begin", "select 1"], &["commit", drop]),
    ] {
        wrong.extend(shared_wrongly(&env, false, what, before, after).await);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A path that the proxy could read is known: what is prepared under it is for all who have it.
#[tokio::test]
async fn two_clients_with_the_same_local_path_share() {
    let Some(env) = setup_sized("localshared", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let mut watch = env.raw().await;
    let pid = backend(&mut watch).await;
    let sql = "select v from t /* mark */";
    for own in ["b", "a", "public"] {
        let mut c = env.raw().await;
        c.query(&format!("set search_path = {own}")).await;
        for sql in ["begin", "set local search_path = a"] {
            assert_eq!(answers(&c.query(sql).await), "CZ");
        }
        // Were it sent to the server, there would be another or an error.
        assert_eq!(prepared(&mut c, "q", sql).await, ["of a"], "{own}");
        assert_eq!(answers(&c.query("commit").await), "CZ");
        assert_eq!(on_server(&mut watch, "mark").await, "1", "{own}");
    }
    // In a batch, and by one who has the path for the session.
    let mut c = env.raw().await;
    let mut batch: Vec<Frame> = ["begin", "set local search_path = a"]
        .iter()
        .flat_map(|s| run("", s))
        .collect();
    batch.extend(run("q", sql));
    batch.extend(run("", "commit"));
    batch.push(sync());
    assert_eq!(values(&c.exchange(&batch).await), ["of a"]);
    let mut c = env.raw().await;
    c.query("set search_path = a").await;
    assert_eq!(prepared(&mut c, "q", sql).await, ["of a"]);
    assert_eq!(on_server(&mut watch, "mark").await, "1");
    assert_eq!(backend(&mut watch).await, pid);
}

/// A tenant id for row-level security, given in every transaction. After a `SET LOCAL` of it, which cannot be about the
/// path, a statement is for all; after a `set_config` it is prepared anew each time.
#[tokio::test]
async fn a_local_value_of_another_name_does_not_end_the_sharing() {
    let Some(env) = setup_sized("localtenant", "", 1).await else {
        return;
    };
    let mut watch = env.raw().await;
    let pid = backend(&mut watch).await;
    for (what, there) in [("set local", "1"), ("set_config", "0")] {
        let sql = format!("select current_setting('app.tenant') /* mark {what} */");
        let mut clients = [env.raw().await, env.raw().await];
        for round in 0..2 {
            for (i, c) in clients.iter_mut().enumerate() {
                let tenant = format!("t{i}");
                let give = match what {
                    "set local" => format!("set local app.tenant = '{tenant}'"),
                    _ => format!("select set_config('app.tenant', '{tenant}', true)"),
                };
                for sql in ["begin", &give] {
                    assert!(!tags(&c.query(sql).await).contains('E'), "{sql}");
                }
                let seen = match round {
                    0 => prepared(c, "q", &sql).await,
                    _ => values(&c.exchange(&bind_exec("q", &[])).await),
                };
                assert_eq!(seen, [tenant]);
                assert_eq!(answers(&c.query("commit").await), "CZ");
                // Closes what waits for it.
                watch.exchange(&[parse("", "select 1", &[]), sync()]).await;
            }
            let mark = format!("mark {what}");
            assert_eq!(on_server(&mut watch, &mark).await, there, "{what}");
        }
    }
    assert_eq!(backend(&mut watch).await, pid);
}

#[tokio::test]
async fn a_local_path_ends_with_its_transaction() {
    let Some(env) = setup_sized("localends", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let mut watch = env.raw().await;
    for (i, end) in [
        "commit",
        "rollback",
        "commit and chain",
        "rollback and chain",
    ]
    .into_iter()
    .enumerate()
    {
        for batched in [false, true] {
            let sql = format!("select v from t /* mark {i} {batched} */");
            let (mut one, mut two) = (env.raw().await, env.raw().await);
            for c in [&mut one, &mut two] {
                assert_eq!(answers(&c.query("set search_path = b").await), "CZ");
            }
            if batched {
                let mut batch: Vec<Frame> = ["begin", "set local search_path = a"]
                    .iter()
                    .flat_map(|s| run("", s))
                    .collect();
                batch.extend(run("q", &sql));
                batch.extend(run("", end));
                batch.extend(run("q2", &sql));
                batch.push(sync());
                let r = one.exchange(&batch).await;
                assert_eq!(values(&r), ["of a", "2"], "{end}: {:?}", seen(&r));
            } else {
                for sql in ["begin", "set local search_path = a"] {
                    assert_eq!(answers(&one.query(sql).await), "CZ", "{sql}");
                }
                assert_eq!(prepared(&mut one, "q", &sql).await, ["of a"]);
                assert_eq!(answers(&one.query(end).await), "CZ");
                assert_eq!(prepared(&mut one, "q2", &sql).await, ["2"], "{end}");
            }
            one.query("commit").await;
            assert_eq!(prepared(&mut two, "q", &sql).await, ["2"], "{end}");
            // One for each path: the session's is known again, so the last is shared.
            let there = on_server(&mut watch, &format!("mark {i} {batched}")).await;
            assert_eq!(there, "2", "{end}");
        }
    }
}

/// What is nobody else's is of no use after its transaction. It is closed with the next batch on its connection, whoever
/// sends that, and costs no round trip of its own.
#[tokio::test]
async fn unshared_statements_are_closed_with_the_next_batch() {
    let Some(env) = setup_sized("closedlater", "", 1).await else {
        return;
    };
    two_schemas(&env).await;
    let mut watch = env.raw().await;
    let pid = backend(&mut watch).await;
    for (round, end) in ["commit", "rollback", "leave"].into_iter().enumerate() {
        for next in ["batch", "failed", "simple"] {
            let mut one = env.raw().await;
            one.query("set search_path = a").await;
            for sql in ["begin", "do $$ begin end $$"] {
                one.query(sql).await;
            }
            for i in 0..5 {
                let name = format!("q{i}");
                let row = prepared(&mut one, &name, "select v from t /* mark */").await;
                assert_eq!(row, ["of a"]);
            }
            match end {
                "leave" => drop(one),
                _ => assert_eq!(answers(&one.query(end).await), "CZ"),
            }
            // Not what the batches of before left.
            let left = on_server(&mut watch, "mark").await;
            assert_eq!(left, "5", "{round} {next}: still there, and no more");
            let mut two = env.raw().await;
            match next {
                "batch" => {
                    assert_eq!(prepared(&mut two, "q", "select 1").await, ["1"]);
                }
                // It fails at its first message; the closes went before that.
                "failed" => {
                    let r = two.exchange(&bind_exec("none", &[])).await;
                    assert_eq!(answers(&r), "EZ");
                }
                _ => {
                    assert_eq!(values(&two.query("select 7").await), ["7"]);
                    let r = two.exchange(&[parse("", "select 8", &[]), sync()]).await;
                    assert_eq!(answers(&r), "1Z");
                }
            }
            assert_eq!(on_server(&mut watch, "mark").await, "0", "{round} {next}");
        }
    }
    assert_eq!(backend(&mut watch).await, pid, "it kept its connection");
}

/// More of them than are kept waiting: they are closed with a reset, at once.
#[tokio::test]
async fn too_many_unshared_statements_are_closed_at_once() {
    let Some(env) = setup_sized("closedatonce", "prepared_cache_size = 400", 1).await else {
        return;
    };
    let mut watch = env.raw().await;
    let pid = backend(&mut watch).await;
    for (many, left) in [(200, "200"), (300, "0")] {
        let mut one = env.raw().await;
        for sql in ["begin", "do $$ begin end $$"] {
            one.query(sql).await;
        }
        let mut batch: Vec<Frame> = (0..many)
            .map(|i| parse(&format!("q{i}"), &format!("select {i} /* mark */"), &[]))
            .collect();
        batch.push(sync());
        assert!(!tags(&one.exchange(&batch).await).contains('E'));
        assert_eq!(answers(&one.query("commit").await), "CZ");
        assert_eq!(on_server(&mut watch, "mark").await, left, "{many}");
        // They are the client's all the same.
        let r = one.exchange(&bind_exec("q7", &[])).await;
        assert_eq!(values(&r), ["7"], "{many}");
        watch.exchange(&[parse("", "select 1", &[]), sync()]).await;
        assert_eq!(on_server(&mut watch, "mark").await, "1", "{many}: q7");
        watch.query("select 1").await;
        let mut clear = env.raw().await;
        assert_eq!(answers(&clear.query("discard all").await), "CZ");
    }
    assert_eq!(backend(&mut watch).await, pid);
}

/// Every DataRow of `msgs`, all columns as text (`NULL` for null).
fn rows(msgs: &[arco_proxy_core::protocol::Message]) -> Vec<Vec<String>> {
    msgs.iter()
        .filter(|m| m.tag == b'D')
        .map(|m| {
            let p = &m.payload;
            let n = i16::from_be_bytes([p[0], p[1]]);
            let mut at = 2;
            (0..n)
                .map(|_| {
                    let len = i32::from_be_bytes(p[at..at + 4].try_into().unwrap());
                    at += 4;
                    if len < 0 {
                        return "NULL".to_string();
                    }
                    let v = String::from_utf8_lossy(&p[at..at + len as usize]).into_owned();
                    at += len as usize;
                    v
                })
                .collect()
        })
        .collect()
}

/// Waits up to 5 s for backend `pid` to be gone.
async fn assert_backend_closed(env: &Env, pid: i32) {
    let admin = admin_client(&env.pg, "postgres").await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while admin
        .query_one(
            "select count(*) from pg_stat_activity where pid = $1",
            &[&pid],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
        > 0
    {
        assert!(Instant::now() < deadline, "backend {pid} was not closed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

const BY_ID: &str = "select * from t where id = $1";

/// The backend that serves `c` now. For a pool of size 1.
async fn backend(c: &mut RawClient) -> i32 {
    values(&c.query("select pg_backend_pid()").await)[0]
        .parse()
        .unwrap()
}

/// Runs `sql` as the pool's role, straight on PostgreSQL.
async fn migrate(env: &Env, sql: &str) {
    let r = env.direct().await.query(sql).await;
    assert!(!tags(&r).contains('E'), "{:?}", error_fields(&r[0]));
}

const ADD_COLUMN: &str = "ALTER TABLE t ADD COLUMN extra int DEFAULT 7";

/// A client that prepared `sql` as `s1` on the pool's only backend, before `t` got a fourth column.
async fn stale_client(env: &Env, sql: &str) -> RawClient {
    let mut c = env.raw().await;
    let r = c
        .exchange(&[parse("s1", sql, &[]), describe(b'S', "s1"), sync()])
        .await;
    assert_eq!(tags(&r), "1tTZ");
    migrate(env, ADD_COLUMN).await;
    c
}

/// `Bind`, `Describe` of the portal, `Execute`, `Sync`: what libpq sends for each execution. Only a batch that asks for
/// the description is sent again when its statement went stale.
fn bind_describe_exec(stmt: &str, params: &[&str]) -> Vec<Frame> {
    vec![
        bind("", stmt, params),
        describe(b'P', ""),
        execute("", 0),
        sync(),
    ]
}

/// Inside a transaction the stale statement fails once per server connection, and that connection is replaced.
#[tokio::test]
async fn schema_change_costs_one_error_per_connection() {
    let Some(env) = setup_sized("schemachange", "", 1).await else {
        return;
    };
    let prepare_exec = |name: &str| {
        vec![
            parse(name, BY_ID, &[]),
            bind("", name, &["1"]),
            execute("", 0),
            sync(),
        ]
    };
    let mut c = env.raw().await;
    let r = c.exchange(&prepare_exec("s1")).await;
    assert_eq!(tags(&r), "12DCZ");
    assert_eq!(rows(&r)[0].len(), 3);
    let before = backend(&mut c).await;
    migrate(&env, ADD_COLUMN).await;

    assert_eq!(tags(&c.query("BEGIN").await), "CZ");
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "0A000");
    assert_eq!(tags(&c.query("ROLLBACK").await), "CZ");
    // After that a fresh prepare, by the same client or another, sees the new column.
    let r = c.exchange(&prepare_exec("s2")).await;
    assert_eq!(tags(&r), "12DCZ");
    assert_eq!(rows(&r)[0].len(), 4);
    assert_eq!(rows(&r)[0][3], "7");
    let mut d = env.raw().await;
    let r = d.exchange(&prepare_exec("s1")).await;
    assert_eq!(tags(&r), "12DCZ");
    assert_eq!(rows(&r)[0].len(), 4);
    // So does the statement prepared before the change.
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "2TDCZ");
    assert_eq!(rows(&r)[0].len(), 4);

    assert_ne!(
        backend(&mut c).await,
        before,
        "the stale backend was replaced"
    );
    assert_backend_closed(&env, before).await;
}

#[tokio::test]
async fn schema_change_is_invisible_outside_a_transaction() {
    let Some(env) = setup_sized("reprepare", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    for _ in 0..3 {
        let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
        assert_eq!(tags(&r), "2TDCZ");
        assert_eq!(rows(&r)[0].len(), 4);
        assert_eq!(rows(&r)[0][3], "7");
    }
    // Each change is absorbed, and the connection stays in the pool.
    migrate(&env, "ALTER TABLE t DROP COLUMN extra").await;
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("2TDCZ", 3));
    assert_eq!(backend(&mut c).await, before, "the backend was kept");
    // The stale server-side statement was replaced, not left beside the new one.
    let r = c
        .query(
            "select count(*) from pg_prepared_statements where statement like '%from t where id%'",
        )
        .await;
    assert_eq!(values(&r), ["1"]);
}

#[tokio::test]
async fn schema_change_inside_a_transaction_still_errors_once() {
    let Some(env) = setup_sized("reprepare_tx", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    assert_eq!(tags(&c.query("BEGIN").await), "CZ");
    assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "0A000");
    assert_eq!(&r[1].payload[..], b"E", "the transaction is aborted");
    assert_eq!(tags(&c.query("ROLLBACK").await), "CZ");
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("2TDCZ", 4));
    assert_ne!(backend(&mut c).await, before);
    assert_backend_closed(&env, before).await;
}

#[tokio::test]
async fn retry_happens_at_most_once() {
    let Some(env) = setup_sized("reprepare_once", "", 1).await else {
        return;
    };
    // Declared immutable, so the planner runs it during Bind. Once `broken` has a row it fails with 0A000 itself; the
    // sequence, which no rollback takes back, counts how often.
    migrate(
        &env,
        "CREATE TABLE broken (x int); CREATE SEQUENCE attempts; \
         CREATE FUNCTION f(int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN \
         IF EXISTS (SELECT FROM broken) THEN PERFORM nextval('attempts'); \
         RAISE 'still unsupported' USING ERRCODE = '0A000'; END IF; RETURN 1; END $$",
    )
    .await;
    let mut c = stale_client(&env, "select t.*, f(1) from t where id = $1").await;
    migrate(&env, "INSERT INTO broken VALUES (1)").await;
    let before = backend(&mut c).await;
    // First the stale plan, then, prepared again, the function's own error: relayed.
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(
        error_fields(&r[0]),
        ("0A000".into(), "still unsupported".into())
    );
    assert_eq!(
        values(&c.query("select nextval('attempts')").await),
        ["2"],
        "the batch was sent once more, not twice"
    );
    assert_ne!(backend(&mut c).await, before);
    assert_backend_closed(&env, before).await;
}

#[tokio::test]
async fn nothing_is_executed_twice() {
    let Some(env) = setup_sized("reprepare_insert", "", 1).await else {
        return;
    };
    let sql = "insert into t (who, n) values ($1, 5) returning *";
    let mut c = stale_client(&env, sql).await;
    let before = backend(&mut c).await;
    let r = c.exchange(&bind_describe_exec("s1", &["once"])).await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("2TDCZ", 4));
    let count = "select count(*) from t where who like 'once%'";
    assert_eq!(values(&c.query(count).await), ["1"]);

    // A pipeline far larger than the socket buffers: the error arrives while the batch is still being written.
    migrate(&env, "ALTER TABLE t ADD COLUMN more int").await;
    let who = format!("once{}", "x".repeat(100_000));
    let mut batch = vec![describe(b'S', "s1")];
    for _ in 0..100 {
        batch.extend([bind("", "s1", &[&who]), execute("", 0)]);
    }
    batch.push(sync());
    let r = c.exchange(&batch).await;
    assert_eq!(tags(&r), format!("tT{}Z", "2DC".repeat(100)));
    assert_eq!(values(&c.query(count).await), ["101"]);
    assert_eq!(backend(&mut c).await, before);
}

/// The stale statement comes second: the first one has run, so the batch is not sent again.
#[tokio::test]
async fn no_retry_once_an_earlier_statement_has_run() {
    let Some(env) = setup_sized("reprepare_pipe", "", 1).await else {
        return;
    };
    migrate(&env, "CREATE SEQUENCE runs").await;
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    let r = c
        .exchange(&[
            parse("a", "select nextval('runs')", &[]),
            bind("", "a", &[]),
            execute("", 0),
            bind("", "s1", &["1"]),
            describe(b'P', ""),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "12DCEZ");
    assert_eq!(values(&r), ["1"]);
    assert_eq!(error_fields(&r[4]).0, "0A000");
    assert_eq!(values(&c.query("select nextval('runs')").await), ["2"]);
    assert_ne!(backend(&mut c).await, before);
    assert_backend_closed(&env, before).await;
}

/// The stale statement comes first: nothing has run, and the second send answers both in order.
#[tokio::test]
async fn retry_keeps_reply_order_when_the_stale_statement_is_first() {
    let Some(env) = setup_sized("reprepare_first", "", 1).await else {
        return;
    };
    migrate(&env, "CREATE SEQUENCE runs").await;
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    let batch = |stale: &str| {
        [
            bind("", stale, &["1"]),
            describe(b'P', ""),
            execute("", 0),
            parse("a", "select nextval('runs')", &[]),
            bind("", "a", &[]),
            execute("", 0),
            close(b'S', "a"),
            sync(),
        ]
    };
    let r = c.exchange(&batch("s1")).await;
    let mut direct = env.direct().await;
    direct.exchange(&[parse("s1", BY_ID, &[]), sync()]).await;
    direct.query("select setval('runs', 1, false)").await;
    assert_eq!(tags(&r), "2TDC12DC3Z");
    assert_eq!(values(&r), ["1", "1"]);
    assert_eq!(wire(&r), wire(&direct.exchange(&batch("s1")).await));
    assert_eq!(backend(&mut c).await, before);
}

/// There is one second send: it runs the first statement, so the second one's error is relayed.
#[tokio::test]
async fn two_stale_statements_in_one_batch() {
    let Some(env) = setup_sized("reprepare_two", "", 1).await else {
        return;
    };
    let mut c = env.raw().await;
    let r = c
        .exchange(&[
            parse("s1", BY_ID, &[]),
            parse("s2", "select * from t where id = $1 + 1", &[]),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "11Z");
    let before = backend(&mut c).await;
    migrate(&env, ADD_COLUMN).await;
    let batch = [
        bind("", "s1", &["1"]),
        describe(b'P', ""),
        execute("", 0),
        bind("", "s2", &["1"]),
        describe(b'P', ""),
        execute("", 0),
        sync(),
    ];
    let r = c.exchange(&batch).await;
    assert_eq!(tags(&r), "2TDCEZ");
    assert_eq!(rows(&r)[0].len(), 4);
    assert_eq!(error_fields(&r[4]).0, "0A000");
    assert_eq!(tags(&c.exchange(&batch).await), "2TDC2TDCZ");
    assert_ne!(backend(&mut c).await, before);
    assert_backend_closed(&env, before).await;
}

/// A client that does not ask for the description decodes rows with the one it got at prepare time: it must hear of
/// the change.
#[tokio::test]
async fn undescribed_execute_still_reports_the_schema_change() {
    let Some(env) = setup_sized("reprepare_bare", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    let r = c.exchange(&bind_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "0A000");
    let r = c
        .exchange(&[
            parse("s2", BY_ID, &[]),
            describe(b'S', "s2"),
            bind("", "s2", &["1"]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("1tT2DCZ", 4));
    assert_ne!(backend(&mut c).await, before);
    assert_backend_closed(&env, before).await;

    // The description of another statement, or one asked for only after the first Execute, does not count.
    for (column, batch) in [
        (
            "x1",
            vec![
                parse("", "select 1", &[]),
                describe(b'S', ""),
                bind("", "s2", &["1"]),
                execute("", 0),
                sync(),
            ],
        ),
        (
            "x2",
            vec![
                bind("", "s2", &["1"]),
                execute("", 0),
                describe(b'S', "s2"),
                sync(),
            ],
        ),
    ] {
        migrate(&env, &format!("ALTER TABLE t ADD COLUMN {column} int")).await;
        let r = c.exchange(&batch).await;
        let error = r.iter().find(|m| m.tag == b'E').expect("an error");
        assert_eq!(error_fields(error).0, "0A000", "{column}");
        let r = c.exchange(&bind_exec("s2", &["1"])).await;
        assert_eq!(tags(&r), "2DCZ");
    }
}

/// `Bind` of `stmt` to the unnamed portal with one text result format per column.
fn bind_per_column(stmt: &str, params: &[&str], columns: i16) -> Frame {
    let (tag, mut p) = bind("", stmt, params);
    p.truncate(p.len() - 2);
    p.extend_from_slice(&columns.to_be_bytes());
    p.extend_from_slice(&vec![0; 2 * columns as usize]);
    (tag, p)
}

/// A driver that sends a result format for each column would get a format-count error on a second send: it must get
/// the `0A000` it knows.
#[tokio::test]
async fn per_column_result_formats_are_not_retried() {
    let Some(env) = setup_sized("reprepare_formats", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let batch = |columns| {
        vec![
            bind_per_column("s1", &["1"], columns),
            describe(b'P', ""),
            execute("", 0),
            sync(),
        ]
    };
    let r = c.exchange(&batch(3)).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "0A000");
    let r = c.exchange(&batch(4)).await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("2TDCZ", 4));
    // One format for all columns fits any number of them.
    migrate(&env, "ALTER TABLE t DROP COLUMN extra").await;
    let r = c.exchange(&batch(1)).await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("2TDCZ", 3));
}

/// Two names of a client for one text are one statement on the server, but the client keeps a description for each: a
/// batch that asks for that of one and runs the other must not hide the change.
#[tokio::test]
async fn describe_of_another_name_for_the_same_text_does_not_arm() {
    let Some(env) = setup_sized("reprepare_names", "", 1).await else {
        return;
    };
    let mut c = env.raw().await;
    let prepare = |name| [parse(name, BY_ID, &[]), describe(b'S', name), sync()];
    assert_eq!(tags(&c.exchange(&prepare("s1")).await), "1tTZ");
    assert_eq!(tags(&c.exchange(&prepare("s2")).await), "1tTZ");
    // The server describes the parameters before it looks at the result.
    for (column, expected, describes) in [
        ("x1", "tEZ", vec![describe(b'S', "s2")]),
        (
            "x2",
            "EZ",
            vec![bind("p", "s2", &["1"]), describe(b'P', "p")],
        ),
    ] {
        migrate(&env, &format!("ALTER TABLE t ADD COLUMN {column} int")).await;
        let mut batch = describes;
        batch.extend(bind_exec("s1", &["1"]));
        let r = c.exchange(&batch).await;
        assert_eq!(tags(&r), expected, "{column}");
        let error = r.iter().find(|m| m.tag == b'E').expect("an error");
        assert_eq!(error_fields(error).0, "0A000", "{column}");
        // Asked for by the name that runs, the change is absorbed.
        migrate(&env, &format!("ALTER TABLE t ADD COLUMN {column}b int")).await;
        assert_eq!(
            tags(&c.exchange(&bind_describe_exec("s1", &["1"])).await),
            "2TDCZ"
        );
    }
}

/// What PDO does with a statement text another client prepared before the change.
#[tokio::test]
async fn describe_statement_path_is_retried() {
    let Some(env) = setup_sized("reprepare_pdo", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    let name = "pdo_stmt_00000001";
    let mut d = env.raw().await;
    let r = d
        .exchange(&[parse(name, BY_ID, &[]), describe(b'S', name), sync()])
        .await;
    assert_eq!(tags(&r), "1tTZ");
    assert_eq!(&r[2].payload[..2], &4i16.to_be_bytes(), "four columns");
    let r = d.exchange(&bind_exec(name, &["1"])).await;
    assert_eq!((tags(&r).as_str(), rows(&r)[0].len()), ("2DCZ", 4));
    // The name was recorded once: closing it frees it.
    assert_eq!(tags(&d.exchange(&[close(b'S', name), sync()]).await), "3Z");
    let r = d.exchange(&bind_exec(name, &["1"])).await;
    assert_eq!(error_fields(&r[0]).0, "26000");
    assert_eq!(backend(&mut c).await, before);
}

/// Session parameters set by a batch that was sent again are tracked as for any batch, and a cancel during the second
/// send reaches it.
#[tokio::test]
async fn a_retried_batch_is_one_batch() {
    let Some(env) = setup_sized("reprepare_one", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    let r = c
        .exchange(&[
            bind("", "s1", &["1"]),
            describe(b'P', ""),
            execute("", 0),
            parse("", "set statement_timeout to '31s'", &[]),
            bind("", "", &[]),
            execute("", 0),
            sync(),
        ])
        .await;
    assert_eq!(tags(&r), "2TDC12CZ");
    let mut other = env.raw().await;
    let show = "show statement_timeout";
    assert_eq!(values(&other.query(show).await), ["0"]);
    assert_eq!(values(&c.query(show).await), ["31s"]);

    let sql = "select t.*, pg_sleep(20) from t where id = $1";
    let r = c.exchange(&[parse("slow", sql, &[]), sync()]).await;
    assert_eq!(tags(&r), "1Z");
    migrate(&env, "ALTER TABLE t ADD COLUMN more int").await;
    c.send_all(&bind_describe_exec("slow", &["1"])).await;
    let admin = admin_client(&env.pg, "postgres").await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let sleeping = "select 1 from pg_stat_activity where pid = $1 and wait_event = 'PgSleep'";
    while admin.query(sleeping, &[&before]).await.unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the second send never ran");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (pid, key) = &c.backend_key;
    let mut packet = (12 + key.len() as u32).to_be_bytes().to_vec();
    packet.extend_from_slice(&80_877_102u32.to_be_bytes());
    packet.extend_from_slice(&pid.to_be_bytes());
    packet.extend_from_slice(key);
    let mut cancel = TcpStream::connect(("127.0.0.1", env.proxy.port))
        .await
        .unwrap();
    cancel.write_all(&packet).await.unwrap();
    let r = c.until_ready().await;
    let error = r.iter().find(|m| m.tag == b'E').expect("cancelled");
    assert_eq!(error_fields(error).0, "57014");
    assert_eq!(backend(&mut c).await, before);
}

#[tokio::test]
async fn retry_is_not_attempted_without_sync() {
    let Some(env) = setup_sized("reprepare_flush", "", 1).await else {
        return;
    };
    let mut c = stale_client(&env, BY_ID).await;
    let before = backend(&mut c).await;
    c.send_all(&[
        bind("", "s1", &["1"]),
        describe(b'P', ""),
        execute("", 0),
        flush(),
    ])
    .await;
    assert_eq!(error_fields(&c.recv().await).0, "0A000");
    assert_eq!(tags(&c.exchange(&[sync()]).await), "Z");

    // Nor for a batch with a Sync whose head went ahead with a Flush.
    assert_ne!(backend(&mut c).await, before);
    let before = backend(&mut c).await;
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "2TDCZ");
    c.send_all(&[parse("", "select 1", &[]), flush()]).await;
    assert_eq!(c.recv().await.tag, b'1');
    migrate(&env, "ALTER TABLE t ADD COLUMN more int").await;
    let r = c.exchange(&bind_describe_exec("s1", &["1"])).await;
    assert_eq!(tags(&r), "EZ");
    assert_eq!(error_fields(&r[0]).0, "0A000");
    assert_backend_closed(&env, before).await;
}

/// The replies to a batch that was sent again are, byte for byte, those of a PostgreSQL session that prepared the
/// statement after the change.
#[tokio::test]
async fn client_sees_no_duplicate_messages() {
    let Some(env) = setup_sized("reprepare_bytes", "", 1).await else {
        return;
    };
    let mut first = stale_client(&env, BY_ID).await;
    let before = backend(&mut first).await;
    let with_parse = [
        parse("other", "select 1", &[]),
        close(b'S', "other"),
        parse("mine", BY_ID, &[]),
        describe(b'S', "mine"),
        bind("p", "mine", &["2"]),
        describe(b'P', "p"),
        execute("p", 0),
        close(b'P', "p"),
        sync(),
    ];
    let mut proxied = env.raw().await;
    let mut direct = env.direct().await;
    let want = direct.exchange(&with_parse).await;
    assert_eq!(tags(&want), "131tT2TDC3Z");
    assert_eq!(wire(&proxied.exchange(&with_parse).await), wire(&want));

    migrate(&env, "ALTER TABLE t ADD COLUMN more text DEFAULT 'm'").await;
    let reuse = [
        bind("", "mine", &["3"]),
        describe(b'P', ""),
        execute("", 0),
        sync(),
    ];
    let mut direct = env.direct().await;
    direct.exchange(&[parse("mine", BY_ID, &[]), sync()]).await;
    let want = direct.exchange(&reuse).await;
    assert_eq!(tags(&want), "2TDCZ");
    assert_eq!(rows(&want)[0].len(), 5);
    assert_eq!(wire(&proxied.exchange(&reuse).await), wire(&want));
    // And nothing is left over for the next exchange.
    assert_eq!(wire(&proxied.exchange(&reuse).await), wire(&want));
    assert_eq!(backend(&mut first).await, before);
}

#[tokio::test]
async fn search_path_separates_shared_statements() {
    let Some(env) = setup_sized("searchpath", "", 1).await else {
        return;
    };
    let mut owner = env.direct().await;
    let r = owner
        .query(
            "CREATE SCHEMA sa; CREATE SCHEMA sb; \
             CREATE TABLE sa.t (id int, a text); INSERT INTO sa.t VALUES (1, 'a'); \
             CREATE TABLE sb.t (id int, b int, c int); INSERT INTO sb.t VALUES (1, 2, 3)",
        )
        .await;
    assert!(!tags(&r).contains('E'), "schema setup failed");
    let mut x = env.raw().await;
    let mut y = env.raw().await;
    assert!(!tags(&x.query("set search_path to sa").await).contains('E'));
    assert!(!tags(&y.query("set search_path to sb").await).contains('E'));
    let sql = "select * from t where id = $1";
    let want_x = vec![vec!["1".to_string(), "a".to_string()]];
    let want_y = vec![vec!["1".to_string(), "2".to_string(), "3".to_string()]];
    for round in 0..5 {
        let name = format!("s{round}");
        for (c, want) in [(&mut x, &want_x), (&mut y, &want_y)] {
            let r = c
                .exchange(&[
                    parse(&name, sql, &[]),
                    bind("", &name, &["1"]),
                    execute("", 0),
                    sync(),
                ])
                .await;
            assert_eq!(tags(&r), "12DCZ", "round {round}");
            assert_eq!(&rows(&r), want, "round {round}");
            let r = c.exchange(&bind_exec("s0", &["1"])).await;
            assert_eq!(tags(&r), "2DCZ", "round {round}");
            assert_eq!(&rows(&r), want, "round {round}");
        }
    }
}

/// An error far longer than what the proxy holds of a reply, in the middle of a batch: the client gets it whole and in its
/// place, nothing of what was to follow, and the connection stays in step.
#[tokio::test]
async fn a_large_error_keeps_the_batch_in_step() {
    let Some(env) = setup_sized("largeerror", "", 1).await else {
        return;
    };
    let raise = |level: &str| {
        format!("do $$ begin raise {level} '%', repeat('m', 200 * 1024) || 'end'; end $$")
    };
    let batch = |level: &str| {
        let mut frames = Vec::new();
        for (name, sql) in [
            ("before", "select 'before'"),
            ("raise", &raise(level)),
            ("after", "select 'after'"),
        ] {
            frames.extend([
                parse(name, sql, &[]),
                bind("", name, &[]),
                describe(b'P', ""),
                execute("", 0),
            ]);
        }
        frames.push(sync());
        frames
    };
    for (level, seen) in [("exception", "12TDC12nEZ"), ("notice", "12TDC12nNC12TDCZ")] {
        // The second client finds the statements prepared: the proxy answers for them.
        for _ in 0..2 {
            let (mut direct, mut c) = (env.direct().await, env.raw().await);
            for (sent, seen) in [
                (batch(level), seen),
                (vec![query("select 1")], "TDCZ"),
                (vec![query(&raise(level))], &seen[seen.len() - 2..]),
                (
                    vec![bind("", "before", &[]), execute("", 0), sync()],
                    "2DCZ",
                ),
            ] {
                let want = direct.exchange(&sent).await;
                let got = c.exchange(&sent).await;
                assert_eq!(tags(&got), tags(&want));
                assert!(tags(&want).ends_with(seen), "{}", tags(&want));
                assert!(wire(&got) == wire(&want), "{level}: another reply");
            }
        }
    }
    let mut c = env.raw().await;
    let backend = values(&c.query("select pg_backend_pid()").await);
    c.exchange(&batch("exception")).await;
    let after = values(&c.query("select pg_backend_pid()").await);
    assert_eq!(after, backend, "the connection is kept");
}
