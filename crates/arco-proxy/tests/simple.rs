//! Client sessions and transaction pooling with the simple query protocol, through the real binary. They need the
//! throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use arco_proxy_core::protocol::{Message, write_message};
use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinHandle;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use test_support::raw::{
    Frame, RawClient, bind, describe, error_fields, execute, parse, query, sync, tags,
};
use test_support::relay::Relay;
use test_support::{
    TempDir, TestPg, TestProxy, admin_client, assert_upstream_encryption, create_tenant, skipped,
    spawn_proxy, spawn_proxy_with_env, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");

/// The test PostgreSQL allows 60 connections; each test uses up to about six, so at most four run at once.
static GATE: Semaphore = Semaphore::const_new(4);

struct Env {
    pg: TestPg,
    proxy: TestProxy,
    /// (name, password); the role and the database share the name.
    tenants: Vec<(String, String)>,
    _permit: SemaphorePermit<'static>,
    _dir: Option<TempDir>,
}

impl Env {
    fn name(&self, i: usize) -> &str {
        &self.tenants[i].0
    }
    fn pw(&self, i: usize) -> &str {
        &self.tenants[i].1
    }
    async fn client(&self, i: usize) -> Client {
        connect(self.proxy.port, self.name(i), self.name(i), self.pw(i))
            .await
            .expect("connect through the proxy")
            .0
    }
}

fn config(pg: &TestPg, node: &str, tenants: &[(String, String)], pool_size: usize) -> String {
    let mut s = format!("[node]\n{node}\n\n{}", pg.upstream("main", 10));
    for (name, pw) in tenants {
        s += &format!(
            "\n[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\npool_size = {pool_size}\n"
        );
    }
    s
}

/// Creates `count` tenants named `t6_<test>_a`, `t6_<test>_b`, ... and starts a proxy with one pool of size 2 for
/// each. `node` holds extra `[node]` lines.
async fn setup(test: &str, count: usize, node: &str) -> Option<Env> {
    setup_with(test, count, node, None).await
}

async fn setup_with(test: &str, count: usize, node: &str, dir: Option<TempDir>) -> Option<Env> {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let mut tenants = Vec::new();
    for suffix in ["a", "b", "c"].into_iter().take(count) {
        let name = format!("t6_{test}_{suffix}");
        let pw = create_tenant(&pg, &name).await;
        tenants.push((name, pw));
    }
    let proxy = spawn_proxy(Path::new(BIN), &config(&pg, node, &tenants, 2)).await;
    Some(Env {
        pg,
        proxy,
        tenants,
        _permit: permit,
        _dir: dir,
    })
}

type ConnTask = JoinHandle<Result<(), tokio_postgres::Error>>;

fn pg_config(port: u16, user: &str, db: &str, pw: &str) -> tokio_postgres::Config {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host("127.0.0.1")
        .port(port)
        .user(user)
        .dbname(db)
        .password(pw)
        .ssl_mode(SslMode::Disable)
        .connect_timeout(Duration::from_secs(10));
    cfg
}

async fn connect(
    port: u16,
    user: &str,
    db: &str,
    pw: &str,
) -> Result<(Client, ConnTask), tokio_postgres::Error> {
    let (client, conn) = pg_config(port, user, db, pw).connect(NoTls).await?;
    Ok((client, tokio::spawn(conn)))
}

/// SQLSTATE of a server error, or a description of what else it was.
fn code(e: &tokio_postgres::Error) -> String {
    e.as_db_error()
        .map(|d| d.code().code().to_string())
        .unwrap_or_else(|| format!("<not a server error: {e}>"))
}

fn message(e: &tokio_postgres::Error) -> String {
    e.as_db_error()
        .map(|d| d.message().to_string())
        .unwrap_or_default()
}

/// The first row of a simple query, as text.
async fn row(c: &Client, sql: &str) -> Vec<String> {
    for m in c.simple_query(sql).await.expect("simple query") {
        if let SimpleQueryMessage::Row(r) = m {
            return (0..r.len())
                .map(|i| r.get(i).unwrap_or("").to_string())
                .collect();
        }
    }
    panic!("no row returned");
}

async fn backends(admin: &Client, user: &str) -> i64 {
    admin
        .query_one(
            "select count(*) from pg_stat_activity where usename = $1",
            &[&user],
        )
        .await
        .unwrap()
        .get(0)
}

async fn backend_states(admin: &Client, user: &str) -> Vec<String> {
    admin
        .query(
            "select coalesce(state, '') from pg_stat_activity where usename = $1",
            &[&user],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(env) = setup("encrypted", 1, "").await else {
        return;
    };
    row(&env.client(0).await, "select 1").await;
    assert_upstream_encryption(&env.pg, env.name(0)).await;
}

#[tokio::test]
async fn select_through_proxy() {
    let Some(env) = setup("select", 2, "").await else {
        return;
    };
    for i in 0..2 {
        let c = env.client(i).await;
        let r = row(&c, "select current_user, current_database()").await;
        assert_eq!(r, vec![env.name(i).to_string(), env.name(i).to_string()]);
        let who = row(&c, "select distinct who from t").await;
        assert_eq!(who, vec![env.name(i).to_string()]);
    }
}

#[tokio::test]
async fn wrong_password_and_unknown_user_look_the_same() {
    let Some(env) = setup("lookalike", 1, "").await else {
        return;
    };
    let port = env.proxy.port;
    let a = env.name(0);
    let wrong = connect(port, a, a, "wrong-password").await.err().unwrap();
    let unknown_user = connect(port, "t6_nobody", a, "whatever")
        .await
        .err()
        .unwrap();
    let unknown_db = connect(port, a, "t6_no_such_db", env.pw(0))
        .await
        .err()
        .unwrap();
    for (e, user) in [(&wrong, a), (&unknown_user, "t6_nobody"), (&unknown_db, a)] {
        assert_eq!(code(e), "28P01", "{e}");
        assert_eq!(
            message(e),
            format!("password authentication failed for user \"{user}\"")
        );
    }
    let admin = admin_client(&env.pg, "postgres").await;
    assert_eq!(backends(&admin, a).await, 0, "no server connection opened");

    // The salt in server-first gives nothing away either: stable per (database, user), different between
    // unknown users, and of the same shape and iteration count as a real user's.
    let real = RawClient::scram_salt(port, a, a).await;
    assert_eq!(
        RawClient::scram_salt(port, a, a).await,
        real,
        "a real salt is stable"
    );
    let ghost1 = RawClient::scram_salt(port, "t6_ghost1", a).await;
    let ghost2 = RawClient::scram_salt(port, "t6_ghost2", a).await;
    assert_ne!(ghost1.0, ghost2.0, "unknown users get different salts");
    assert_eq!(
        RawClient::scram_salt(port, "t6_ghost1", a).await,
        ghost1,
        "an unknown user's salt is stable"
    );
    for probe in [&ghost1, &ghost2] {
        assert_ne!(probe.0, real.0);
        assert_eq!(probe.0.len(), real.0.len(), "same salt length");
        assert_eq!(probe.1, real.1, "same iteration count");
    }
}

#[tokio::test]
async fn cross_tenant_login_is_refused() {
    let Some(env) = setup("cross", 2, "").await else {
        return;
    };
    let (a, b) = (env.name(0), env.name(1));
    for pw in [env.pw(0), env.pw(1)] {
        let e = connect(env.proxy.port, a, b, pw).await.err().unwrap();
        assert_eq!(code(&e), "28P01", "{e}");
    }
    let admin = admin_client(&env.pg, "postgres").await;
    assert_eq!(backends(&admin, a).await, 0);
    assert_eq!(backends(&admin, b).await, 0);
}

#[tokio::test]
async fn ten_clients_share_two_server_connections() {
    let Some(env) = setup("ten", 1, "").await else {
        return;
    };
    let admin = admin_client(&env.pg, "postgres").await;
    let stop = Arc::new(AtomicBool::new(false));
    let max = Arc::new(AtomicI64::new(0));
    let user = env.name(0).to_string();
    let monitor = {
        let (stop, max) = (stop.clone(), max.clone());
        tokio::spawn(async move {
            while !stop.load(SeqCst) {
                max.fetch_max(backends(&admin, &user).await, SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let c = env.client(0).await;
        let who = env.name(0).to_string();
        tasks.push(tokio::spawn(async move {
            for i in 0..50 {
                let r = row(&c, &format!("select who, n from t where id = {}", i + 1)).await;
                assert_eq!(r, vec![who.clone(), (i + 1).to_string()]);
            }
        }));
    }
    for t in tasks {
        t.await.expect("client task");
    }
    stop.store(true, SeqCst);
    monitor.await.unwrap();
    let max = max.load(SeqCst);
    assert!((1..=2).contains(&max), "saw {max} backends for the tenant");
}

#[tokio::test]
async fn transaction_pins_one_backend() {
    let Some(env) = setup("pin", 1, "").await else {
        return;
    };
    let c1 = env.client(0).await;
    let c2 = env.client(0).await;
    c1.batch_execute("BEGIN").await.unwrap();
    let pinned = row(&c1, "select pg_backend_pid()").await;
    for _ in 0..10 {
        let other = row(&c2, "select pg_backend_pid()").await;
        assert_ne!(other, pinned, "another client ran on the pinned backend");
        assert_eq!(row(&c1, "select pg_backend_pid()").await, pinned);
    }
    c1.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn disconnect_mid_transaction_rolls_back() {
    let Some(env) = setup("dropped", 1, "").await else {
        return;
    };
    let a = env.name(0);
    let (c, conn) = connect(env.proxy.port, a, a, env.pw(0)).await.unwrap();
    c.batch_execute("BEGIN; INSERT INTO t (who, n) VALUES ('gone', -1)")
        .await
        .unwrap();
    drop(c);
    let _ = conn.await;

    let admin = admin_client(&env.pg, "postgres").await;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let states = backend_states(&admin, a).await;
        if !states.is_empty() && states.iter().all(|s| s == "idle") {
            break;
        }
        assert!(Instant::now() < deadline, "backend states: {states:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let tenant = admin_client(&env.pg, a).await;
    let n: i64 = tenant
        .query_one("select count(*) from t where n = -1", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0, "the insert was rolled back");
}

#[tokio::test]
async fn server_death_mid_transaction() {
    let Some(env) = setup("death", 1, "").await else {
        return;
    };
    let c = env.client(0).await;
    c.batch_execute("BEGIN").await.unwrap();
    let pid: i32 = row(&c, "select pg_backend_pid()").await[0].parse().unwrap();
    let admin = admin_client(&env.pg, "postgres").await;
    admin
        .execute("select pg_terminate_backend($1)", &[&pid])
        .await
        .unwrap();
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
        assert!(Instant::now() < deadline, "backend did not exit");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let Err(e) = c.simple_query("select 1").await else {
        panic!("must fail")
    };
    assert_eq!(code(&e), "08006", "{e}");

    let fresh = env.client(0).await;
    assert_eq!(row(&fresh, "select 1").await, vec!["1"]);
}

#[tokio::test]
async fn saturated_pool_times_out_then_recovers() {
    let Some(env) = setup("saturated", 1, "query_wait_timeout = \"1s\"").await else {
        return;
    };
    let c1 = env.client(0).await;
    let c2 = env.client(0).await;
    let c3 = env.client(0).await;
    c1.batch_execute("BEGIN; SELECT 1").await.unwrap();
    c2.batch_execute("BEGIN; SELECT 1").await.unwrap();

    let start = Instant::now();
    let Err(e) = c3.simple_query("select 1").await else {
        panic!("must time out")
    };
    let waited = start.elapsed();
    assert_eq!(code(&e), "53300", "{e}");
    assert_eq!(message(&e), "no server connection available");
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
        "waited {waited:?}"
    );

    c1.batch_execute("COMMIT").await.unwrap();
    assert_eq!(row(&c3, "select 1").await, vec!["1"]);
    c2.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn copy_in_and_out() {
    let Some(env) = setup("copy", 1, "").await else {
        return;
    };
    let a = env.name(0);
    let mut c = RawClient::connect(env.proxy.port, a, a, env.pw(0))
        .await
        .unwrap();

    c.send_query("COPY t (who, n) FROM STDIN").await;
    assert_eq!(c.recv().await.tag, b'G', "CopyInResponse");
    for n in 1..=3 {
        c.send(b'd', format!("copy\t{n}\n").as_bytes()).await;
    }
    c.send(b'c', b"").await;
    let reply = c.until_ready().await;
    assert_eq!(reply[0].tag, b'C');
    assert_eq!(&reply[0].payload[..], b"COPY 3\0");
    assert_eq!(&reply.last().unwrap().payload[..], b"I");

    let reply = c
        .query("COPY (SELECT n FROM t WHERE who = 'copy' ORDER BY n) TO STDOUT")
        .await;
    assert_eq!(reply[0].tag, b'H', "CopyOutResponse");
    let data: Vec<&[u8]> = reply
        .iter()
        .filter(|m| m.tag == b'd')
        .map(|m| &m.payload[..])
        .collect();
    assert_eq!(data, vec![&b"1\n"[..], b"2\n", b"3\n"]);
    assert!(reply.iter().any(|m| m.tag == b'c'), "CopyDone");
    assert_eq!(&reply.last().unwrap().payload[..], b"I");

    // CopyFail aborts the COPY; the session stays usable.
    c.send_query("COPY t (who, n) FROM STDIN").await;
    assert_eq!(c.recv().await.tag, b'G');
    c.send(b'd', b"never\t1\n").await;
    c.send(b'f', b"client gave up\0").await;
    let reply = c.until_ready().await;
    assert_eq!(error_fields(&reply[0]).0, "57014");
    let reply = c.query("select count(*) from t where who = 'never'").await;
    let d = reply.iter().find(|m| m.tag == b'D').expect("a row");
    // DataRow: column count (2 bytes), value length (4 bytes), value.
    let count: i64 = std::str::from_utf8(&d.payload[6..])
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(count, 0, "no row from the failed COPY");
}

/// Tens of megabytes in each direction are, byte for byte, what they are on a direct connection.
#[tokio::test]
async fn large_results_and_copies_arrive_unchanged() {
    let Some(env) = setup("large", 1, "").await else {
        return;
    };
    let (a, pw) = (env.name(0), env.pw(0));
    let mut c = RawClient::connect(env.proxy.port, a, a, pw).await.unwrap();
    let direct = RawClient::connect_host(&env.pg.host, env.pg.port, a, a, pw).await;
    let mut direct = direct.unwrap();
    let wire = |reply: Vec<arco_proxy_core::protocol::Message>| -> Vec<_> {
        reply.into_iter().map(|m| (m.tag, m.payload)).collect()
    };
    let rows = "select g, md5(g::text) a, repeat(md5((g * 7)::text), 1 + g % 40) b from generate_series(1, 50000) g";
    let copy = format!("copy ({rows}) to stdout");
    // Many rows, one value of 19 MB, and a COPY.
    let one = "select string_agg(md5(g::text), '') from generate_series(1, 600000) g";
    let mut copied = Vec::new();
    for sql in [rows, one, &copy] {
        let (got, want) = (wire(c.query(sql).await), wire(direct.query(sql).await));
        let size: usize = want.iter().map(|(_, p)| p.len()).sum();
        assert!(size > 15_000_000, "{size}");
        // Not `assert_eq`, which would print them.
        assert!(got == want, "{sql}: another reply than from the server");
        copied = want;
    }

    let data: Vec<u8> = copied
        .iter()
        .filter(|(tag, _)| *tag == b'd')
        .flat_map(|(_, p)| p.to_vec())
        .collect();
    c.query("create table big (g int, a text, b text)").await;
    c.send_query("copy big from stdin").await;
    assert_eq!(c.recv().await.tag, b'G');
    // In messages of many sizes, which end anywhere in a line.
    let (mut rest, mut size) = (&data[..], 1);
    while !rest.is_empty() {
        let (now, later) = rest.split_at(size.min(rest.len()));
        c.send(b'd', now).await;
        (rest, size) = (later, size * 7 % 400_009 + 1);
    }
    c.send(b'c', b"").await;
    let reply = c.until_ready().await;
    assert_eq!(&reply[0].payload[..], b"COPY 50000\0", "{reply:?}");
    let stored = direct
        .query("copy (select * from big order by g) to stdout")
        .await;
    let stored: Vec<u8> = stored
        .iter()
        .filter(|m| m.tag == b'd')
        .flat_map(|m| m.payload.to_vec())
        .collect();
    assert!(stored == data, "the table has other data than was sent");
}

/// A trigger says more during a COPY than the buffers between the server and the client hold. PostgreSQL then takes no
/// more data until its notices are read. Each client gets what a direct connection gives, whether the COPY ends well or
/// with an error while the client still sends.
#[tokio::test]
async fn a_copy_with_many_notices_does_not_hang() {
    let Some(env) = setup("copynotices", 1, "").await else {
        return;
    };
    let (a, pw) = (env.name(0), env.pw(0));
    let mut c = RawClient::connect(env.proxy.port, a, a, pw).await.unwrap();
    let direct = RawClient::connect_host(&env.pg.host, env.pg.port, a, a, pw).await;
    let mut direct = direct.unwrap();
    let schema = "create table noisy (n int, v text); \
         create function noise() returns trigger language plpgsql as $$ begin \
             if new.n < 0 then raise exception 'no'; end if; \
             raise notice '% %', new.n, repeat('x', case new.n % 1000 when 0 then 100000 else 4000 end); \
             return new; \
         end $$; \
         create trigger noise before insert on noisy for each row execute function noise()";
    assert_eq!(tags(&c.query(schema).await), "CCCZ");
    let copy = "copy noisy from stdin";
    let simple = vec![query(copy)];
    let extended = vec![
        parse("", copy, &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
    ];
    // 32 MiB of data and as much of notices; in the second case none are for the second half.
    for refused in [None, Some(4000i64)] {
        let mut data = BytesMut::new();
        for n in 1..=8000 {
            let shown = if refused == Some(n) { -1 } else { n };
            let line = format!("{shown}\t{}\n", "y".repeat(4000));
            write_message(&mut data, b'd', line.as_bytes());
        }
        write_message(&mut data, b'c', b"");
        for (start, last) in [(&simple, None), (&extended, Some(b'S'))] {
            let mut data = data.clone();
            if let Some(tag) = last {
                write_message(&mut data, tag, b"");
            }
            let mut told = Vec::new();
            for c in [&mut direct, &mut c] {
                c.send_all(start).await;
                while c.recv().await.tag != b'G' {}
                let all =
                    tokio::time::timeout(Duration::from_secs(30), c.send_while_reading(&data));
                let all = all.await.expect("neither side waits for the other");
                assert_eq!(tags(&c.query("select 1").await), "TDCZ");
                told.push(all);
            }
            let (got, want) = (told.pop().unwrap(), told.pop().unwrap());
            let notices = refused.unwrap_or(8001) - 1;
            let end = if refused.is_some() { "EZ" } else { "CZ" };
            assert_eq!(
                tags(&want),
                format!("{}{end}", "N".repeat(notices as usize))
            );
            let plain = |m: &Message| (m.tag, m.payload.clone());
            // Not `assert_eq`, which would print them.
            assert!(
                got.iter().map(plain).eq(want.iter().map(plain)),
                "{}",
                tags(&got)
            );
        }
    }
}

/// The reply to `frames` up to ReadyForQuery: of each message its kind, its length and a hash of its body.
async fn digests(c: &mut RawClient, frames: &[Frame]) -> Vec<(char, usize, u64)> {
    use std::hash::{DefaultHasher, Hasher};
    c.send_all(frames).await;
    let mut all = Vec::new();
    loop {
        let m = tokio::time::timeout(Duration::from_secs(60), c.recv()).await;
        let m = m.expect("a reply");
        let mut hash = DefaultHasher::new();
        hash.write(&m.payload);
        all.push((m.tag as char, m.payload.len(), hash.finish()));
        if m.tag == b'Z' {
            return all;
        }
    }
}

/// A client of `env`, over TLS if there is a CA to trust.
async fn raw(env: &Env, ca: Option<&[u8]>) -> RawClient {
    let (a, pw) = (env.name(0), env.pw(0));
    let Some(ca) = ca else {
        return RawClient::connect(env.proxy.port, a, a, pw).await.unwrap();
    };
    let stream = Box::new(tls_stream(env.proxy.port, ca).await);
    let params = [("user", a), ("database", a)];
    let c = RawClient::connect_over(stream, 196_608, &params, pw).await;
    c.expect("login over TLS")
}

#[tokio::test]
async fn a_large_row_arrives_unchanged() {
    const MIB: usize = 1 << 20;
    let Some((env, ca)) = setup_tls("largerow", false).await else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let (a, pw) = (env.name(0), env.pw(0));
    let direct = RawClient::connect_host(&env.pg.host, env.pg.port, a, a, pw).await;
    let mut direct = direct.unwrap();
    // 100 rows of 1 MiB and one of 60 MiB, in which no part is like another.
    let sql = "select (select string_agg(md5((g * i)::text), '') \
                       from generate_series(1, case i when 101 then 60 else 1 end * 32768) g) \
               from generate_series(1, 101) i";
    let simple = vec![query(sql)];
    let extended = vec![
        parse("", sql, &[]),
        bind("", "", &[]),
        describe(b'P', ""),
        execute("", 0),
        sync(),
    ];
    let small = [query("select 1")];
    for frames in [&simple, &extended] {
        let want = digests(&mut direct, frames).await;
        let rows: Vec<usize> = want.iter().filter(|m| m.0 == 'D').map(|m| m.1).collect();
        assert_eq!(rows.len(), 101);
        assert!(rows.iter().filter(|&&len| len == MIB + 6).count() == 100);
        assert_eq!(rows.iter().max(), Some(&(60 * MIB + 6)));
        for ca in [None, Some(&ca[..])] {
            let mut c = raw(&env, ca).await;
            let got = digests(&mut c, frames).await;
            assert!(got == want, "TLS: {}, {got:?}", ca.is_some());
            let after = digests(&mut c, &small).await;
            assert_eq!(after, digests(&mut direct, &small).await);
        }
    }
}

#[tokio::test]
async fn large_copy_out_and_descriptions() {
    let Some((env, ca)) = setup_tls("largecopy", false).await else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let (a, pw) = (env.name(0), env.pw(0));
    let direct = RawClient::connect_host(&env.pg.host, env.pg.port, a, a, pw).await;
    let mut direct = direct.unwrap();
    let lines = "select string_agg(md5((g * i)::text), '') \
                 from generate_series(1, 20) i, generate_series(1, 32768) g group by i order by i";
    let copy = format!("copy ({lines}) to stdout");
    let columns: Vec<String> = (0..1600)
        .map(|i| format!("{i} as c{i:04}_{}", "n".repeat(57)))
        .collect();
    let wide = format!("select {}", columns.join(", "));
    let batch = |sql: &str| {
        vec![
            parse("wide", sql, &[]),
            describe(b'S', "wide"),
            bind("", "wide", &[]),
            describe(b'P', ""),
            execute("", 0),
            parse("after", "select 1", &[]),
            sync(),
        ]
    };
    let copy_batch = vec![
        parse("", &copy, &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
    ];
    for (frames, tag, large) in [
        (vec![query(&copy)], 'd', 20),
        (copy_batch, 'd', 20),
        (vec![query(&wide)], 'T', 1),
        (batch(&wide), 'T', 2),
    ] {
        let want = digests(&mut direct, &frames).await;
        let long = want.iter().filter(|m| m.0 == tag && m.1 > 100_000);
        assert_eq!(long.count(), large, "{want:?}");
        for ca in [None, Some(&ca[..])] {
            // The second time the proxy answers a `Parse` of the batch itself, in its place after the descriptions.
            for _ in 0..2 {
                let mut c = raw(&env, ca).await;
                let got = digests(&mut c, &frames).await;
                assert!(got == want, "TLS: {}, {got:?}", ca.is_some());
                assert_eq!(tags(&c.query("select 1").await), "TDCZ");
            }
        }
    }
}

/// A client that is cut in the middle of a row over TLS is told nothing, but the end of the stream is announced: it can
/// tell it from an attack, and that the message is not whole it sees from its length.
#[tokio::test]
async fn a_silent_close_over_tls_is_in_good_order() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let permit = GATE.acquire().await.unwrap();
    let relay = Relay::start(&pg).await;
    let dir = TempDir::new("arco-proxy-tls");
    let ca = make_certs(dir.path());
    let name = "t6_silenttls_a".to_string();
    let tenants = vec![(name.clone(), create_tenant(&pg, &name).await)];
    let toml = config(&relay.pg(), &tls_node(dir.path(), true), &tenants, 1);
    let proxy = spawn_proxy_with_env(Path::new(BIN), &toml, &[("ARCO_LOG", "debug")]).await;
    let env = Env {
        pg,
        proxy,
        tenants,
        _permit: permit,
        _dir: Some(dir),
    };
    let mut c = raw(&env, Some(&ca)).await;
    assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    relay.cut_after(1_000_000);
    c.send_query("select repeat('x', 16 * 1024 * 1024)").await;
    assert_eq!(c.recv().await.tag, b'T');
    let rest = tokio::time::timeout(Duration::from_secs(10), c.rest()).await;
    let (got, end) = rest.expect("closed");
    assert!(end.is_ok(), "{end:?}");
    assert_eq!(&got[..5], b"D\x01\0\0\x0a");
    assert!(got.len() < 1_000_000 && got[11..].iter().all(|&b| b == b'x'));
    let line = ["\"client_disconnected\"", "\"cut_short\":true"];
    env.proxy.expect_log(&line).await;
    relay.mend();
    let mut c = raw(&env, Some(&ca)).await;
    assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    c.send(b'X', b"").await;
    let line = ["\"client_disconnected\"", "\"cut_short\":false"];
    env.proxy.expect_log(&line).await;
}

#[tokio::test]
async fn startup_reports_server_parameters_and_a_proxy_key() {
    let Some(env) = setup("startup", 1, "").await else {
        return;
    };
    let a = env.name(0);
    let mut c = RawClient::connect(env.proxy.port, a, a, env.pw(0))
        .await
        .unwrap();
    let param = |c: &RawClient, name: &str| {
        c.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    assert!(param(&c, "server_version").is_some(), "{:?}", c.params);
    assert_eq!(param(&c, "client_encoding").as_deref(), Some("UTF8"));
    assert!(c.negotiate.is_none());
    let (pid, key) = c.backend_key.clone();
    assert_eq!(key.len(), 4, "protocol 3.0 key");
    let reply = c.query("select pg_backend_pid()").await;
    let d = reply.iter().find(|m| m.tag == b'D').unwrap();
    let backend: i32 = std::str::from_utf8(&d.payload[6..])
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(
        pid, backend,
        "the client sees the proxy's key, not the server's"
    );

    // Protocol 3.2: accepted as is, with a 32-byte key.
    let p = [("user", a), ("database", a)];
    let c = RawClient::connect_with(env.proxy.port, 196_610, &p, env.pw(0))
        .await
        .unwrap();
    assert!(c.negotiate.is_none());
    assert_eq!(c.backend_key.1.len(), 32);
    // A newer minor version and an unknown protocol option: negotiated down to 3.2, option reported.
    let p = [("user", a), ("database", a), ("_pq_.something", "on")];
    let c = RawClient::connect_with(env.proxy.port, 196_611, &p, env.pw(0))
        .await
        .unwrap();
    let mut expected = 2u32.to_be_bytes().to_vec();
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(b"_pq_.something\0");
    assert_eq!(c.negotiate.as_deref(), Some(&expected[..]));
    assert_eq!(c.backend_key.1.len(), 32);
}

#[tokio::test]
async fn partial_startup_holds_nothing() {
    let Some(env) = setup("partial", 1, "").await else {
        return;
    };
    let mut stalled = TcpStream::connect(("127.0.0.1", env.proxy.port))
        .await
        .unwrap();
    stalled.write_all(&[0, 0, 0, 40]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let admin = admin_client(&env.pg, "postgres").await;
    assert_eq!(backends(&admin, env.name(0)).await, 0);

    let c = env.client(0).await;
    assert_eq!(row(&c, "select 1").await, vec!["1"]);
    drop(stalled);
}

/// Writes a CA and a certificate for `localhost` signed by it into `dir`; returns the CA in DER.
fn make_certs(dir: &Path) -> Vec<u8> {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "arco-proxy test CA");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca_cert, &ca_key)
        .unwrap();
    std::fs::write(dir.join("cert.pem"), leaf.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), key.serialize_pem()).unwrap();
    ca_cert.der().to_vec()
}

/// The `[node.tls]` section for the certificate in `dir`.
fn tls_node(dir: &Path, required: bool) -> String {
    format!(
        "[node.tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\nrequired = {required}\n",
        dir.join("cert.pem").display(),
        dir.join("key.pem").display()
    )
}

/// A proxy that takes TLS, and nothing else if `required`, and the CA of its certificate.
async fn setup_tls(test: &str, required: bool) -> Option<(Env, Vec<u8>)> {
    test_pg()?;
    let dir = TempDir::new("arco-proxy-tls");
    let ca = make_certs(dir.path());
    let env = setup_with(test, 1, &tls_node(dir.path(), required), Some(dir)).await?;
    Some((env, ca))
}

/// Asks the proxy for TLS and negotiates it, trusting `ca` only.
async fn tls_stream(port: u16, ca: &[u8]) -> tokio_rustls::client::TlsStream<TcpStream> {
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F])
        .await
        .unwrap();
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[0], b'S');
    TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("TLS handshake with the proxy")
}

#[tokio::test]
async fn tls_client_connects() {
    let Some((env, ca)) = setup_tls("tls", true).await else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let stream = tls_stream(env.proxy.port, &ca).await;
    let a = env.name(0);
    let (c, conn) = pg_config(env.proxy.port, a, a, env.pw(0))
        .connect_raw(stream, NoTls)
        .await
        .expect("login over TLS");
    tokio::spawn(conn);
    assert_eq!(row(&c, "select current_user").await, vec![a.to_string()]);
}

#[tokio::test]
async fn plaintext_refused_when_required() {
    let Some((env, _)) = setup_tls("plain", true).await else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let a = env.name(0);
    let e = connect(env.proxy.port, a, a, env.pw(0))
        .await
        .err()
        .unwrap();
    assert_eq!(code(&e), "28000", "{e}");
    let admin = admin_client(&env.pg, "postgres").await;
    assert_eq!(backends(&admin, a).await, 0);
}

#[tokio::test]
async fn rate_limits_failed_logins() {
    let Some(env) = setup("ratelimit", 1, "").await else {
        return;
    };
    let a = env.name(0);
    for _ in 0..10 {
        let e = connect(env.proxy.port, a, a, "wrong").await.err().unwrap();
        assert_eq!(code(&e), "28P01", "{e}");
    }
    let start = Instant::now();
    let e = connect(env.proxy.port, a, a, "wrong").await.err().unwrap();
    assert_eq!(code(&e), "53300", "{e}");
    assert!(start.elapsed() < Duration::from_secs(1));
    // The limit holds for the right password too, until the minute is over.
    let e = connect(env.proxy.port, a, a, env.pw(0))
        .await
        .err()
        .unwrap();
    assert_eq!(code(&e), "53300", "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_of_valid_logins_is_not_limited() {
    // 200 logins at once are 200 key derivations by an unoptimized build; on a small machine that also runs other
    // tests they take longer than the default `startup_timeout`, and the proxy then closes a login without a message.
    let Some(env) = setup("burst", 1, "startup_timeout = \"120s\"\n").await else {
        return;
    };
    let a = env.name(0).to_string();
    let pw = env.pw(0).to_string();
    let logins: Vec<_> = (0..200)
        .map(|_| {
            let (port, a, pw) = (env.proxy.port, a.clone(), pw.clone());
            tokio::spawn(async move { connect(port, &a, &a, &pw).await.map_err(|e| code(&e)) })
        })
        .collect();
    let mut clients = Vec::new();
    for t in logins {
        match t.await.unwrap() {
            Ok(c) => clients.push(c),
            Err(code) => panic!("a valid login was refused with {code}"),
        }
    }
    assert_eq!(clients.len(), 200);
    // Sessions are usable (one at a time: the pool has two connections).
    for (c, _) in clients.iter().take(5) {
        assert_eq!(row(c, "select 1").await, vec!["1"]);
    }
}

#[tokio::test]
async fn one_tenant_failing_does_not_lock_out_another() {
    let Some(env) = setup("lockout", 2, "").await else {
        return;
    };
    let (a, b) = (env.name(0), env.name(1));
    let mut answers = Vec::new();
    for _ in 0..15 {
        let e = connect(env.proxy.port, a, a, "wrong").await.err().unwrap();
        answers.push(code(&e));
    }
    assert!(answers[..10].iter().all(|c| c == "28P01"), "{answers:?}");
    assert!(answers[10..].iter().all(|c| c == "53300"), "{answers:?}");
    // Same address, another tenant: not affected.
    let c = env.client(1).await;
    assert_eq!(row(&c, "select current_user").await, vec![b.to_string()]);
    // The failing tenant itself stays limited, right password or not, until its minute is over.
    let e = connect(env.proxy.port, a, a, env.pw(0))
        .await
        .err()
        .unwrap();
    assert_eq!(code(&e), "53300", "{e}");
}

#[tokio::test]
async fn parallel_failures_are_limited() {
    let Some(env) = setup("parallel", 1, "").await else {
        return;
    };
    let a = env.name(0).to_string();
    let attempts: Vec<_> = (0..30)
        .map(|_| {
            let (port, a) = (env.proxy.port, a.clone());
            tokio::spawn(
                async move { connect(port, &a, &a, "wrong").await.err().map(|e| code(&e)) },
            )
        })
        .collect();
    let (mut checked, mut limited) = (0, 0);
    for t in attempts {
        match t.await.unwrap().as_deref() {
            Some("28P01") => checked += 1,
            Some("53300") => limited += 1,
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert!(checked <= 10, "{checked} attempts reached the proof check");
    assert_eq!(checked + limited, 30);
}

#[tokio::test]
async fn max_clients_refuses_the_extra_one() {
    let Some(env) = setup("maxclients", 1, "max_clients = 3").await else {
        return;
    };
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(env.client(0).await);
    }
    let a = env.name(0);
    let e = connect(env.proxy.port, a, a, env.pw(0))
        .await
        .err()
        .unwrap();
    assert_eq!(code(&e), "53300", "{e}");
    assert_eq!(message(&e), "too many clients");
    for c in &clients {
        assert_eq!(row(c, "select 1").await, vec!["1"]);
    }
}

#[tokio::test]
async fn extended_protocol_works_and_session_stays_usable() {
    let Some(env) = setup("extended", 1, "").await else {
        return;
    };
    let c = env.client(0).await;
    let r = c.query("select $1::int + 1", &[&1i32]).await.unwrap();
    assert_eq!(r[0].get::<_, i32>(0), 2);
    assert_eq!(row(&c, "select 2").await, vec!["2"]);
    // Inside a transaction the extended protocol runs on the pinned backend.
    c.batch_execute("BEGIN").await.unwrap();
    let pid = row(&c, "select pg_backend_pid()").await;
    let r = c.query("select pg_backend_pid()::text", &[]).await.unwrap();
    assert_eq!(vec![r[0].get::<_, String>(0)], pid);
    assert_eq!(row(&c, "select pg_backend_pid()").await, pid);
    c.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn sigterm_lets_the_open_transaction_finish() {
    let Some(mut env) = setup("sigterm", 1, "").await else {
        return;
    };
    let a = env.name(0).to_string();
    let (busy, _busy_conn) = connect(env.proxy.port, &a, &a, env.pw(0)).await.unwrap();
    let (_idle, idle_conn) = connect(env.proxy.port, &a, &a, env.pw(0)).await.unwrap();
    busy.batch_execute("BEGIN; INSERT INTO t (who, n) VALUES ('shutdown', 1)")
        .await
        .unwrap();

    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("kill -TERM {}", env.proxy.pid()))
        .status()
        .unwrap();
    assert!(status.success());

    // The idle client is closed at once with 57P01.
    let closed = tokio::time::timeout(Duration::from_secs(5), idle_conn)
        .await
        .expect("idle client closed")
        .unwrap();
    let Err(e) = closed else {
        panic!("closed with an error")
    };
    assert_eq!(code(&e), "57P01", "{e}");

    // The client inside a transaction finishes it.
    busy.batch_execute("INSERT INTO t (who, n) VALUES ('shutdown', 2); COMMIT")
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !env.proxy.has_exited() {
        assert!(Instant::now() < deadline, "the proxy did not exit");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let tenant = admin_client(&env.pg, &a).await;
    let n: i64 = tenant
        .query_one("select count(*) from t where who = 'shutdown'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 2);
}
