//! Time bounds on what a client can hold, through the real binary: a client that stops reading, goes silent inside a
//! transaction or a COPY, or stays idle past the limit. Every pool here has one server connection, so a connection
//! that is still held shows as a second client that cannot run its query. They need the throwaway PostgreSQL
//! (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::path::Path;
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_postgres::Client;

use test_support::raw::{RawClient, bind, error_fields, execute, flush, parse, sync, tags, values};
use test_support::{
    FrozenClient, TestProxy, admin_client, assert_upstream_encryption, create_tenant, skipped,
    spawn_proxy, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
/// Both transaction-time bounds in these tests: the smallest the configuration accepts.
const LIMIT: Duration = Duration::from_secs(1);
/// `client_idle_timeout` in the tests about idle sessions: the smallest the configuration accepts.
const IDLE_LIMIT: Duration = Duration::from_secs(10);
/// How late after its bound a client may be closed, or its connection serve someone else.
const SLACK: Duration = Duration::from_secs(2);

const IN_TRANSACTION: &str = "terminating connection due to idle-in-transaction timeout";
const IDLE_SESSION: &str = "terminating connection due to idle-session timeout";

/// The test PostgreSQL allows 60 connections; each test uses up to about four, so at most six run at once.
static GATE: Semaphore = Semaphore::const_new(6);

struct Env {
    proxy: TestProxy,
    /// A superuser connection straight to PostgreSQL.
    admin: Client,
    /// The role and the database share the name.
    name: String,
    pw: String,
    _permit: SemaphorePermit<'static>,
}

impl Env {
    async fn raw(&self) -> RawClient {
        RawClient::connect(self.proxy.port, &self.name, &self.name, &self.pw)
            .await
            .expect("log in through the proxy")
    }

    async fn frozen(&self) -> FrozenClient {
        FrozenClient::connect(self.proxy.port, &self.name, &self.name, &self.pw).await
    }

    /// Waits until no server process of the tenant satisfies `condition`.
    async fn until_no_backend(&self, condition: &str) {
        let sql =
            format!("select count(*) from pg_stat_activity where usename = $1 and ({condition})");
        let deadline = Instant::now() + SLACK;
        loop {
            let n: i64 = self
                .admin
                .query_one(&sql, &[&self.name])
                .await
                .unwrap()
                .get(0);
            if n == 0 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "still a server process: {condition}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Creates tenant `to_<test>` and starts a proxy with the `[node]` settings `node` and one pool of size 1 for it.
async fn setup(test: &str, node: &str) -> Option<Env> {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("to_{test}");
    let pw = create_tenant(&pg, &name).await;
    let admin = admin_client(&pg, "postgres").await;
    let upstream = pg.upstream("main", 10);
    let toml = format!(
        "[node]\n{node}\n{upstream}\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 1\n"
    );
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    Some(Env {
        proxy,
        admin,
        name,
        pw,
        _permit: permit,
    })
}

async fn backend_pid(c: &mut RawClient) -> String {
    values(&c.query("select pg_backend_pid()").await).remove(0)
}

/// The next messages of `c` must be `FATAL sqlstate message` and the end of the stream, no earlier than `limit` after
/// `since` and at most [`SLACK`] later.
async fn assert_closed(
    c: &mut RawClient,
    since: Instant,
    limit: Duration,
    sqlstate: &str,
    message: &str,
) {
    let left = (limit + SLACK).saturating_sub(since.elapsed());
    let m = tokio::time::timeout(left, c.try_recv())
        .await
        .expect("the proxy must close the client within its bound")
        .expect("an error before the close");
    let waited = since.elapsed();
    assert!(waited >= limit, "closed after only {waited:?}");
    assert!(m.payload.starts_with(b"SFATAL\0"), "FATAL, got {m:?}");
    assert_eq!(error_fields(&m), (sqlstate.into(), message.into()));
    let end = tokio::time::timeout(SLACK, c.try_recv())
        .await
        .expect("the socket is closed after the error");
    assert!(end.is_none(), "nothing after the FATAL error: {end:?}");
}

/// A client runs `sql`, whose reply is far larger than every buffer between the server and the client, and never
/// reads. A second client must get the pool's only slot, on another server connection, and the first is closed
/// without a word. `expected` is the tag of the messages the reply consists of.
async fn non_reading_client_is_cut(env: Env, sql: &str, expected: u8) {
    let mut frozen = env.frozen().await;
    let first = backend_pid(frozen.raw()).await;
    let mut second = env.raw().await;
    let start = Instant::now();
    frozen.raw().send_query(sql).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let other = tokio::time::timeout(LIMIT + SLACK, backend_pid(&mut second))
        .await
        .expect("the connection of a client that does not read must be given up");
    assert!(
        start.elapsed() >= LIMIT,
        "the first client was not holding the connection"
    );
    assert_ne!(first, other, "a connection with an unread reply was reused");
    env.until_no_backend(&format!("pid = {first}")).await;
    env.proxy
        .expect_log(&["\"client_timeout\"", "\"kind\":\"write\""])
        .await;

    let thawed = frozen.freeze(Duration::ZERO).await;
    assert!(thawed.closed, "the client's socket is closed");
    assert!(thawed.received.iter().any(|m| m.tag == expected));
    assert!(
        thawed
            .received
            .iter()
            .all(|m| m.tag == expected || m.tag == b'T'),
        "nothing but the start of the reply"
    );
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(env) = setup("encrypted", "").await else {
        return;
    };
    env.raw().await.query("select 1").await;
    let pg = test_pg().expect("set up");
    assert_upstream_encryption(&pg, &env.name).await;
}

#[tokio::test]
async fn non_reading_client_mid_result_is_cut() {
    let Some(env) = setup("mid_result", "client_write_timeout = \"1s\"").await else {
        return;
    };
    let sql = "select repeat('x',1000) from generate_series(1,200000)";
    non_reading_client_is_cut(env, sql, b'D').await;
}

#[tokio::test]
async fn non_reading_client_at_a_notice_is_cut() {
    let Some(env) = setup("notice", "client_write_timeout = \"1s\"").await else {
        return;
    };
    let sql =
        "do $$ begin for i in 1..200000 loop raise notice '%', repeat('x',1000); end loop; end $$";
    non_reading_client_is_cut(env, sql, b'N').await;
}

#[tokio::test]
async fn non_reading_client_in_copy_out_is_cut() {
    let Some(env) = setup("copy_out", "client_write_timeout = \"1s\"").await else {
        return;
    };
    let mut frozen = env.frozen().await;
    let first = backend_pid(frozen.raw()).await;
    let mut second = env.raw().await;
    let start = Instant::now();
    frozen
        .raw()
        .send_query("copy (select repeat('x',1000) from generate_series(1,200000)) to stdout")
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let other = tokio::time::timeout(LIMIT + SLACK, backend_pid(&mut second))
        .await
        .expect("the connection of a client that does not read must be given up");
    assert!(
        start.elapsed() >= LIMIT,
        "the first client was not holding the connection"
    );
    assert_ne!(first, other);
    assert!(frozen.freeze(Duration::ZERO).await.closed);
}

/// The bound is on the wait for the client, not on the whole reply: a client that reads slowly keeps its result.
#[tokio::test]
async fn slow_reader_gets_its_whole_result() {
    let Some(env) = setup("slow_reader", "client_write_timeout = \"1s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    let start = Instant::now();
    c.send_query("select repeat('x',1000) from generate_series(1,60000)")
        .await;
    let mut rows = 0;
    loop {
        let m = c.recv().await;
        match m.tag {
            b'D' => rows += 1,
            b'Z' => break,
            b'E' => panic!("the result was cut: {m:?}"),
            _ => {}
        }
        if rows % 6000 == 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    assert_eq!(rows, 60_000);
    assert!(start.elapsed() > 2 * LIMIT);
}

#[tokio::test]
async fn idle_in_transaction_is_closed() {
    let Some(env) = setup("in_tx", "idle_in_transaction_timeout = \"1s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    let mut second = env.raw().await;
    assert_eq!(tags(&c.query("BEGIN").await), "CZ");
    let since = Instant::now();
    c.query("insert into t (who, n) values ('lost', -1)").await;
    assert_closed(&mut c, since, LIMIT, "25P03", IN_TRANSACTION).await;
    let r = tokio::time::timeout(
        SLACK,
        second.query("select count(*) from t where who = 'lost'"),
    )
    .await
    .expect("the second client gets the connection");
    assert_eq!(values(&r), ["0"], "the transaction was rolled back");
    env.until_no_backend("state like 'idle in transaction%'")
        .await;
}

/// A batch sent with Flush and no Sync leaves the connection held although no transaction block is open.
#[tokio::test]
async fn silence_after_flush_without_sync_is_closed() {
    let Some(env) = setup("no_sync", "idle_in_transaction_timeout = \"1s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    let mut second = env.raw().await;
    let since = Instant::now();
    c.send_all(&[parse("s", "select 1", &[]), flush()]).await;
    assert_eq!(c.recv().await.tag, b'1');
    assert_closed(&mut c, since, LIMIT, "25P03", IN_TRANSACTION).await;
    let r = tokio::time::timeout(SLACK, second.query("select 1"))
        .await
        .expect("the second client gets the connection");
    assert_eq!(tags(&r), "TDCZ");
}

#[tokio::test]
async fn idle_in_transaction_off_keeps_the_transaction() {
    let Some(env) = setup("in_tx_off", "idle_in_transaction_timeout = \"0\"").await else {
        return;
    };
    let mut c = env.raw().await;
    c.query("BEGIN").await;
    c.query("insert into t (who, n) values ('kept', -1)").await;
    tokio::time::sleep(LIMIT + SLACK).await;
    assert_eq!(tags(&c.query("COMMIT").await), "CZ");
    let r = c.query("select count(*) from t where who = 'kept'").await;
    assert_eq!(values(&r), ["1"]);
}

/// The time a statement runs, or waits for a connection, is not silence of the client.
#[tokio::test]
async fn server_time_and_queue_time_are_not_client_silence() {
    let Some(env) = setup("server_time", "idle_in_transaction_timeout = \"1s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    let mut queued = env.raw().await;
    c.query("BEGIN").await;
    c.send_query("select pg_sleep(2.5)").await;
    queued.send_query("select 1").await;
    assert_eq!(tags(&c.until_ready().await), "TDCZ");
    assert_eq!(tags(&c.query("COMMIT").await), "CZ");
    assert_eq!(tags(&queued.until_ready().await), "TDCZ");
}

#[tokio::test]
async fn copy_in_silence_is_closed() {
    let Some(env) = setup("copy_in", "idle_in_transaction_timeout = \"1s\"").await else {
        return;
    };
    let copy = "copy t (who, n) from stdin";
    let mut second = env.raw().await;
    for extended in [false, true] {
        let mut c = env.raw().await;
        if extended {
            let bind = bind("", "", &[]);
            c.send_all(&[parse("", copy, &[]), bind, execute("", 0), flush()])
                .await;
            assert_eq!(c.recv().await.tag, b'1');
            assert_eq!(c.recv().await.tag, b'2');
        } else {
            c.send_query(copy).await;
        }
        assert_eq!(c.recv().await.tag, b'G');
        // Data that keeps coming, for longer in all than the limit, is not silence.
        let mut since = Instant::now();
        for _ in 0..4 {
            tokio::time::sleep(LIMIT / 2).await;
            since = Instant::now();
            c.send(b'd', b"copied\t-1\n").await;
        }
        assert_closed(&mut c, since, LIMIT, "25P03", IN_TRANSACTION).await;
        let r = tokio::time::timeout(
            SLACK,
            second.query("select count(*) from t where who = 'copied'"),
        )
        .await
        .expect("the second client gets a connection");
        assert_eq!(values(&r), ["0"], "the COPY was not completed");
    }
}

#[tokio::test]
async fn idle_session_is_closed() {
    let node = "client_idle_timeout = \"10s\"\nmax_clients = 1";
    let Some(env) = setup("idle", node).await else {
        return;
    };
    let mut c = env.raw().await;
    let since = Instant::now();
    c.query("select 1").await;
    let refused = RawClient::connect(env.proxy.port, &env.name, &env.name, &env.pw).await;
    assert_eq!(refused.err().expect("the only slot is taken").0, "53300");
    assert_closed(&mut c, since, IDLE_LIMIT, "57P05", IDLE_SESSION).await;
    let mut next = env.raw().await;
    assert_eq!(tags(&next.query("select 1").await), "TDCZ");
}

#[tokio::test]
async fn idle_clients_within_the_limit_are_kept() {
    let Some(env) = setup("idle_kept", "client_idle_timeout = \"10s\"").await else {
        return;
    };
    let mut clients = Vec::new();
    for _ in 0..50 {
        clients.push(env.raw().await);
    }
    tokio::time::sleep(IDLE_LIMIT / 2).await;
    for c in &mut clients {
        assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    }
}

#[tokio::test]
async fn activity_restarts_the_idle_clock() {
    let Some(env) = setup("activity", "client_idle_timeout = \"10s\"").await else {
        return;
    };
    let mut c = env.raw().await;
    let mut since = Instant::now();
    for _ in 0..2 {
        tokio::time::sleep(IDLE_LIMIT * 6 / 10).await;
        since = Instant::now();
        assert_eq!(tags(&c.exchange(&[sync()]).await), "Z");
    }
    assert_closed(&mut c, since, IDLE_LIMIT, "57P05", IDLE_SESSION).await;
}

/// Keep-alive runs on the sockets to servers and never on those to clients: a suspended sandbox cannot answer probes.
/// Linux shows the timer of each socket: 02 is keep-alive.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn keep_alive_is_on_server_sockets_only() {
    let Some(env) = setup("keepalive", "").await else {
        return;
    };
    let mut c = env.raw().await;
    c.query("BEGIN").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut inodes = std::collections::HashSet::new();
    for fd in std::fs::read_dir(format!("/proc/{}/fd", env.proxy.pid())).unwrap() {
        let Ok(link) = std::fs::read_link(fd.unwrap().path()) else {
            continue;
        };
        if let Some(i) = link
            .to_str()
            .and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']'))
        {
            inodes.insert(i.to_string());
        }
    }
    let port = format!(":{:04X}", env.proxy.port);
    let (mut servers, mut clients) = (0, 0);
    let sockets = ["/proc/net/tcp", "/proc/net/tcp6"]
        .map(|p| std::fs::read_to_string(p).unwrap_or_default())
        .concat();
    for line in sockets.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Established sockets of the proxy; f[1] is the local address, f[5] the timer, f[9] the inode.
        if f[3] != "01" || !inodes.contains(f[9]) {
            continue;
        }
        let keep_alive = f[5].starts_with("02:");
        if f[1].ends_with(&port) {
            clients += 1;
            assert!(!keep_alive, "keep-alive on a client socket: {line}");
        } else {
            servers += 1;
            assert!(keep_alive, "no keep-alive on a server socket: {line}");
        }
    }
    assert_eq!((servers, clients), (1, 1));
}
