//! What the proxy does when server connections die, cannot be opened or are all taken, through the real binary: what its
//! clients are told, what an operator sees, and that it then serves again with nothing leaked. The tests on a
//! real server need the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, SemaphorePermit, mpsc};
use tokio::task::JoinSet;
use tokio_postgres::Client;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;

use arco_proxy_core::protocol::{Message, read_message, write_message};
use test_support::http::get;
use test_support::raw::{
    RawClient, bind, describe, error_fields, execute, parse, query, sync, tags, values,
};
use test_support::relay::Relay;
use test_support::{
    TestPg, TestProxy, UpstreamTls, admin_client, assert_upstream_encryption, create_tenant,
    free_port, plain_pg, skipped, spawn_proxy, superuser_password, test_pg, test_pg_tls,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
/// "At once", with room for a busy machine.
const SOON: Duration = Duration::from_secs(5);

/// `upstream_restart_recovers` takes every permit: no other test may use the server while it restarts.
const PERMITS: u32 = 6;
static GATE: Semaphore = Semaphore::const_new(PERMITS as usize);

/// A configuration with one pool of size 1 for the role and database `name`.
fn config(node: &str, pg: &TestPg, name: &str, pw: &str) -> String {
    format!(
        "[node]\n{node}\n{}\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 1\n",
        pg.upstream("main", 1)
    )
}

async fn backend_pid(c: &mut RawClient) -> String {
    let r = c.query("select pg_backend_pid()").await;
    assert_eq!(tags(&r), "TDCZ", "{r:?}");
    values(&r).remove(0)
}

#[tokio::test]
async fn backend_killed_while_idle_costs_no_client_error() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let _permit = GATE.acquire().await.unwrap();
    let name = "fa_killed";
    let pw = create_tenant(&pg, name).await;
    let proxy = spawn_proxy(Path::new(BIN), &config("", &pg, name, &pw)).await;
    let mut c = RawClient::connect(proxy.port, name, name, &pw)
        .await
        .expect("log in through the proxy");
    let first = backend_pid(&mut c).await;
    assert_eq!(backend_pid(&mut c).await, first, "pooled and reused");

    let admin = admin_client(&pg, "postgres").await;
    let killed: bool = admin
        .query_one(
            "select pg_terminate_backend($1)",
            &[&first.parse::<i32>().unwrap()],
        )
        .await
        .unwrap()
        .get(0);
    assert!(killed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_ne!(backend_pid(&mut c).await, first);
}

/// Restarts the container of the server, so it runs only when asked to, where the `docker` command works and nothing
/// else uses that server.
#[tokio::test]
async fn upstream_restart_recovers() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    if std::env::var("ARCO_TEST_CAN_RESTART").as_deref() != Ok("1") {
        skipped("ARCO_TEST_CAN_RESTART is not 1");
        return;
    }
    let _all = GATE.acquire_many(PERMITS).await.unwrap();
    let name = "fa_restart";
    let pw = create_tenant(&pg, name).await;
    let proxy = spawn_proxy(Path::new(BIN), &config("", &pg, name, &pw)).await;
    let mut c = RawClient::connect(proxy.port, name, name, &pw)
        .await
        .expect("log in through the proxy");
    backend_pid(&mut c).await;

    let status = std::process::Command::new("docker")
        .args(["restart", &pg.host])
        .status()
        .expect("run docker");
    assert!(status.success(), "docker restart: {status}");
    until_ready(&pg).await;
    // The client that was connected all along gets no error.
    backend_pid(&mut c).await;
}

/// Waits until the server lets a client in.
async fn until_ready(pg: &TestPg) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(&pg.host)
        .port(pg.port)
        .user("postgres")
        .password(superuser_password())
        .dbname("postgres");
    while cfg.connect(tokio_postgres::NoTls).await.is_err() {
        assert!(Instant::now() < deadline, "the server did not come back");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A scripted PostgreSQL: trust login, every query succeeds. Sends everything it got after the startup packet once
/// the client has closed the connection.
async fn scripted<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    received: mpsc::UnboundedSender<Vec<u8>>,
) {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize - 4];
    s.read_exact(&mut body).await.unwrap();
    let mut out = BytesMut::new();
    write_message(&mut out, b'R', &0i32.to_be_bytes());
    write_message(&mut out, b'S', b"server_version\x0016.0\0");
    write_message(&mut out, b'K', &[0, 0, 0, 1, 7, 7, 7, 7]);
    write_message(&mut out, b'Z', b"I");
    s.write_all(&out).await.unwrap();
    s.flush().await.unwrap();
    let (mut all, mut buf) = (BytesMut::new(), BytesMut::new());
    while let Ok(m) = read_message(&mut s, &mut buf).await {
        write_message(&mut all, m.tag, &m.payload);
        if m.tag == b'Q' {
            let mut out = BytesMut::new();
            write_message(&mut out, b'C', b"SELECT 0\0");
            write_message(&mut out, b'Z', b"I");
            s.write_all(&out).await.unwrap();
            s.flush().await.unwrap();
        }
    }
    let _ = received.send(all.to_vec());
}

/// Accepts connections for [`scripted`], behind TLS if `tls`. Returns the port and what each connection received.
async fn scripted_server(tls: bool) -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    let acceptor = tls.then(|| {
        let c = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(c.key_pair.serialize_der());
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![c.cert.der().clone()], key.into())
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    });
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (tx, acceptor) = (tx.clone(), acceptor.clone());
            tokio::spawn(async move {
                let Some(acceptor) = acceptor else {
                    return scripted(s, tx).await;
                };
                let mut ssl_request = [0u8; 8];
                s.read_exact(&mut ssl_request).await.unwrap();
                s.write_all(b"S").await.unwrap();
                scripted(acceptor.accept(s).await.unwrap(), tx).await;
            });
        }
    });
    (port, rx)
}

/// PostgreSQL logs nothing that SQL could show for an idle connection that just ends, so a scripted server looks at
/// the bytes themselves.
#[tokio::test]
async fn closed_connection_sends_terminate() {
    for tls in [false, true] {
        let (port, mut received) = scripted_server(tls).await;
        let tls_mode = if tls {
            UpstreamTls::Require
        } else {
            UpstreamTls::Disable
        };
        // An address, not a name: `dns_change_is_followed` rewrites `/etc/hosts` meanwhile.
        let pg = TestPg::new("127.0.0.1", port, tls_mode);
        let node = "server_idle_timeout = \"1s\"";
        let proxy = spawn_proxy(Path::new(BIN), &config(node, &pg, "d", "pw")).await;
        let mut c = RawClient::connect(proxy.port, "d", "d", "pw")
            .await
            .expect("log in through the proxy");
        for _ in 0..2 {
            assert_eq!(tags(&c.query("select 1").await), "CZ");
        }
        let got = tokio::time::timeout(Duration::from_secs(5), received.recv())
            .await
            .expect("closed after the idle timeout")
            .unwrap();
        assert!(got.ends_with(b"X\0\0\0\x04"), "tls {tls}: {got:?}");
        let queries = got.windows(8).filter(|w| w == b"select 1").count();
        assert_eq!(queries, 2, "both queries ran on this connection");
    }
}

/// A tenant, a proxy with one pool for it, and the numbers the proxy shows an operator.
struct Env {
    proxy: TestProxy,
    http: u16,
    /// A superuser connection straight to PostgreSQL.
    admin: Client,
    name: String,
    pw: String,
    _permit: SemaphorePermit<'static>,
}

/// Creates the tenant `fa_<test>` in `pg` and starts a proxy that connects to `through`, with the `[node]` settings
/// `node` and a pool of `size` connections, as many as the upstream may have.
async fn setup(test: &str, node: &str, size: usize, pg: &TestPg, through: &TestPg) -> Env {
    let permit = GATE.acquire().await.unwrap();
    let name = format!("fa_{test}");
    let pw = create_tenant(pg, &name).await;
    let http = free_port();
    let toml = sized(node, size, http, through, &name, &pw);
    Env {
        proxy: spawn_proxy(Path::new(BIN), &toml).await,
        http,
        admin: admin_client(pg, "postgres").await,
        name,
        pw,
        _permit: permit,
    }
}

/// [`config`] with a pool of `size` connections and the HTTP listener on `http`.
fn sized(node: &str, size: usize, http: u16, pg: &TestPg, name: &str, pw: &str) -> String {
    config(node, pg, name, pw)
        .replace("upstream_max = 1\n", "upstream_max = 10\n")
        .replace("pool_size = 1\n", &format!("pool_size = {size}\n"))
        + &format!("\n[http]\nlisten = \"127.0.0.1:{http}\"\n")
}

impl Env {
    async fn login(&self) -> RawClient {
        let c = RawClient::connect(self.proxy.port, &self.name, &self.name, &self.pw).await;
        c.expect("log in through the proxy")
    }

    /// `/status`: the pool, and how many connections the upstream's budget counts.
    async fn numbers(&self) -> (Value, u64) {
        let response = get(self.http, "/status", "").await;
        let mut all: Value = serde_json::from_str(&response.body).expect("JSON");
        let used = all["node"]["upstreams"][0]["servers"].as_u64();
        (all["pools"][0].take(), used.expect("a number"))
    }

    /// Waits until nobody uses or waits for a connection and the budget counts exactly the idle ones: none has leaked.
    /// Returns the pool's numbers.
    async fn at_rest(&self) -> Value {
        let deadline = Instant::now() + SOON;
        loop {
            let (pool, used) = self.numbers().await;
            let idle = pool["servers_idle"].as_u64().unwrap();
            if pool["servers_active"] == 0 && pool["clients_waiting"] == 0 && used == idle {
                return pool;
            }
            assert!(Instant::now() < deadline, "{used} in the budget: {pool}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Ends the server process of the tenant that is in `state`, once there is one, and waits until it is gone.
    async fn kill(&self, state: &str) {
        let deadline = Instant::now() + SOON;
        let sql = "select pg_terminate_backend(pid, 5000) from pg_stat_activity where usename = $1 and state = $2";
        loop {
            let killed = self.admin.query(sql, &[&self.name, &state]).await.unwrap();
            if !killed.is_empty() {
                assert!(killed.iter().all(|r| r.get::<_, bool>(0)));
                return;
            }
            assert!(Instant::now() < deadline, "no process is {state}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until the server process `pid` is gone, and with it whatever it had still to run.
    async fn ended(&self, pid: &str) {
        let deadline = Instant::now() + SOON;
        let sql = "select 1 from pg_stat_activity where pid = $1";
        let pid: i32 = pid.parse().unwrap();
        while !self.admin.query(sql, &[&pid]).await.unwrap().is_empty() {
            assert!(Instant::now() < deadline, "process {pid} is still there");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The line `server_lost` of the pool, and nothing else that counts as one.
    async fn expect_lost(&self) {
        self.expect_lost_for("connection_failed").await;
    }

    async fn expect_lost_for(&self, reason: &str) {
        let who = format!("\"database\":\"{0}\",\"user\":\"{0}\"", self.name);
        let reason = format!("\"reason\":\"{reason}\"");
        self.proxy
            .expect_log(&["\"server_lost\"", &who, &reason])
            .await;
    }
}

/// Everything up to the end of the connection.
async fn until_closed(c: &mut RawClient) -> Vec<Message> {
    let all = async {
        let mut all = Vec::new();
        while let Some(m) = c.try_recv().await {
            all.push(m);
        }
        all
    };
    tokio::time::timeout(SOON, all).await.expect("closed")
}

/// SQLSTATE of the last of `messages`, which must be an error that ends the session.
fn end_of(messages: &[Message]) -> String {
    let last = messages.last().expect("something before the close");
    assert!(last.payload.starts_with(b"SFATAL\0"), "{last:?}");
    error_fields(last).0
}

#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let env = setup("encrypted", "", 1, &pg, &pg).await;
    backend_pid(&mut env.login().await).await;
    assert_upstream_encryption(&pg, &env.name).await;
}

#[tokio::test]
async fn backend_killed_mid_query() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let env = setup("mid_query", "", 1, &pg, &pg).await;
    let mut c = env.login().await;
    let mut other = env.login().await;
    let before = env.at_rest().await;
    assert_eq!(before["server_lost_total"], 0);

    c.send_query("select pg_sleep(30)").await;
    env.kill("active").await;
    assert_eq!(end_of(&until_closed(&mut c).await), "08006");
    env.expect_lost().await;
    // Another client of the pool, logged in all along, is served; so is a new one.
    backend_pid(&mut other).await;
    backend_pid(&mut env.login().await).await;
    let after = env.at_rest().await;
    assert_eq!(after["server_lost_total"], 1);
    assert_eq!(after["server_connect_errors_total"], 0);
    assert_eq!(after["servers_idle"], 1);
}

#[tokio::test]
async fn backend_killed_mid_transaction_between_statements() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let env = setup("mid_tx", "", 1, &pg, &pg).await;
    let mut c = env.login().await;
    assert_eq!(tags(&c.query("begin").await), "CZ");
    c.query("insert into t (who, n) values ('lost', -1)").await;
    env.kill("idle in transaction").await;
    // The next statement must not run on another connection as if the transaction were still there.
    c.send_query("insert into t (who, n) values ('alone', -1)")
        .await;
    assert_eq!(end_of(&until_closed(&mut c).await), "08006");
    env.expect_lost().await;
    let mut c = env.login().await;
    let left = c.query("select count(*) from t where n = -1").await;
    assert_eq!(values(&left), ["0"]);
    let after = env.at_rest().await;
    assert_eq!(after["server_lost_total"], 1);
    assert_eq!(after["servers_idle"], 1);
}

/// The stream from the server just ends in the middle of a reply, on TLS without the `close_notify` that would say that
/// it is complete. The client must not take what it got for the whole.
#[tokio::test]
async fn connection_cut_mid_result_is_a_lost_server() {
    for pg in [plain_pg(), test_pg_tls()] {
        let Some(pg) = pg else {
            skipped("ARCO_TEST_PG or ARCO_TEST_PG_TLS is not set");
            continue;
        };
        let relay = Relay::start(&pg).await;
        let env = setup("cut", "", 1, &pg, &relay.pg()).await;
        let rows = "select repeat('x', 1000) from generate_series(1, 20000)";
        let copy = format!("copy ({rows}) to stdout");
        for (n, sql, row) in [(1, rows, b'D'), (2, &copy, b'd')] {
            let mut c = env.login().await;
            backend_pid(&mut c).await;
            relay.cut_after(1_000_000);
            c.send_query(sql).await;
            let got = until_closed(&mut c).await;
            assert_eq!(end_of(&got), "08006", "{:?}", pg.tls);
            let rows = got.iter().filter(|m| m.tag == row).count();
            assert!(rows > 100 && rows < 1000, "{rows}");
            assert!(!got.iter().any(|m| b"CcZ".contains(&m.tag)));
            env.expect_lost().await;
            relay.mend();
            backend_pid(&mut env.login().await).await;
            assert_eq!(env.at_rest().await["server_lost_total"], n);
        }
    }
}

/// A row of 16 MiB is passed on as it comes, so half of it is with the client when the server is lost. Anything the proxy
/// said now would be read as more of the row: the connection just ends.
#[tokio::test]
async fn backend_killed_mid_row() {
    const VALUE: usize = 16 * 1024 * 1024;
    for pg in [plain_pg(), test_pg_tls()] {
        let Some(pg) = pg else {
            skipped("ARCO_TEST_PG or ARCO_TEST_PG_TLS is not set");
            continue;
        };
        let relay = Relay::start(&pg).await;
        let env = setup("mid_row", "", 1, &pg, &relay.pg()).await;
        let mut other = env.login().await;
        let sql = format!("select repeat('x', {VALUE})");
        let described = [
            parse("", &sql, &[]),
            bind("", "", &[]),
            describe(b'P', ""),
            execute("", 0),
            sync(),
        ];
        for (n, frames, before) in [(1, &[query(&sql)][..], "T"), (2, &described, "12T")] {
            let mut c = env.login().await;
            backend_pid(&mut c).await;
            relay.cut_after(1_000_000);
            c.send_all(frames).await;
            for tag in before.bytes() {
                assert_eq!(c.recv().await.tag, tag);
            }
            let rest = tokio::time::timeout(SOON, c.rest()).await;
            let (got, end) = rest.expect("closed");
            assert!(end.is_ok(), "{end:?}");
            let mut start = vec![b'D'];
            start.extend_from_slice(&(VALUE as u32 + 10).to_be_bytes());
            start.extend_from_slice(&1u16.to_be_bytes());
            start.extend_from_slice(&(VALUE as u32).to_be_bytes());
            assert!(got.starts_with(&start), "the header of the row");
            assert!(got.len() > 500_000 && got.len() < 1_000_000);
            assert!(got[start.len()..].iter().all(|&b| b == b'x'));
            env.expect_lost().await;
            relay.mend();
            backend_pid(&mut other).await;
            let after = env.at_rest().await;
            assert_eq!(after["server_lost_total"], n);
            assert_eq!(after["servers_idle"], 1);
        }
    }
}

/// A message of a reply that announces more than `max_server_message` is never held: its server connection is closed and
/// the client told why, whatever kind of message it is and wherever it comes. One of just that length passes.
#[tokio::test]
async fn a_reply_over_max_server_message_is_a_lost_server() {
    const TOLD: &str = "the server connection was closed: a message of the reply exceeds max_server_message, or 1 MiB \
         if it is the report of a parameter or the end of a statement";
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let env = setup("reply", "max_server_message = \"64KiB\"", 1, &pg, &pg).await;
    let mut other = env.login().await;
    let row = |n: usize| format!("select repeat('x', {n})");
    let copy = |n: usize| format!("copy (select repeat('x', {n})) to stdout");
    // The length word, the number of columns and the length of the value; the length word and the line end.
    let (longest_row, longest_line) = (65_536 - 10, 65_536 - 5);
    let batch = [
        parse("", "insert into t (who, n) values ('batch', -1)", &[]),
        bind("", "", &[]),
        execute("", 0),
        parse("", &row(longest_row + 1), &[]),
        bind("", "", &[]),
        execute("", 0),
        parse("", "insert into t (who, n) values ('batch', -1)", &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
    ];
    let raise = |level: &str| format!("do $$ begin raise {level} '%', repeat('x', 70000); end $$");
    let over = [
        vec![query(&row(longest_row + 1))],
        vec![query(&copy(longest_line + 1))],
        vec![query(&raise("exception"))],
        vec![query(&raise("notice"))],
        batch.to_vec(),
    ];
    let mut lost = 0;
    for in_transaction in [false, true] {
        for sent in &over {
            let mut c = env.login().await;
            let pid = backend_pid(&mut c).await;
            let passed = c.query(&row(longest_row)).await;
            assert_eq!(values(&passed)[0].len(), longest_row);
            assert_eq!(tags(&c.query(&copy(longest_line)).await), "HdcCZ");
            if in_transaction {
                c.query("begin").await;
                c.query("insert into t (who, n) values ('lost', -1)").await;
            }
            c.send_all(sent).await;
            let got = until_closed(&mut c).await;
            assert_eq!(end_of(&got), "08006");
            assert_eq!(error_fields(got.last().unwrap()).1, TOLD);
            assert!(got.iter().all(|m| m.payload.len() < 1000), "{got:?}");
            env.expect_lost_for("reply_too_large").await;
            lost += 1;
            // The place in the pool, which has one, is free again. An open transaction is rolled back; one that ends with
            // the batch may have been committed before the connection was closed.
            let left = other.query("select count(*) from t where n = -1").await;
            if in_transaction {
                assert_eq!(values(&left), ["0"]);
            }
            // The server has the whole batch, and runs it to its end although the connection is closed. The proxy waits a
            // second for that and no longer: what is committed later would be counted for the next case.
            env.ended(&pid).await;
            other.query("delete from t where n = -1").await;
            let after = env.at_rest().await;
            assert_eq!(after["server_lost_total"], lost);
            assert_eq!(after["servers_idle"], 1);
            assert_eq!(after["pool_memory_bytes"], 0);
        }
    }
}

#[tokio::test]
async fn upstream_refuses_connections_then_returns() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let mut relay = Relay::start(&pg).await;
    let node = "query_wait_timeout = \"2s\"";
    let env = setup("refused", node, 2, &pg, &relay.pg()).await;
    let mut clients = Vec::new();
    for _ in 0..10 {
        let mut c = env.login().await;
        backend_pid(&mut c).await;
        clients.push(c);
    }
    assert_eq!(env.at_rest().await["server_connect_errors_total"], 0);

    relay.refuse().await;
    relay.cut();
    let mut asking = JoinSet::new();
    for mut c in clients {
        asking.spawn(async move {
            c.send_query("select 1").await;
            let mut code = String::new();
            // An error that ends the session, or one after which it goes on.
            while let Some(m) = c.try_recv().await {
                match m.tag {
                    b'E' => code = error_fields(&m).0,
                    b'Z' => return (code, Some(c)),
                    _ => {}
                }
            }
            (code, None)
        });
    }
    let mut kept = Vec::new();
    while let Some(done) = asking.join_next().await {
        let (code, client) = done.unwrap();
        assert!(["08006", "53300"].contains(&code.as_str()), "{code:?}");
        kept.extend(client);
    }
    env.proxy
        .expect_log(&[
            "\"server_connect_failed\"",
            "\"upstream\":\"main\",\"reason\":\"io\"",
            "\"kind\":\"ConnectionRefused\"",
        ])
        .await;
    let down = env.at_rest().await;
    assert!(down["server_connect_errors_total"].as_u64().unwrap() > 0);
    assert_eq!(down["servers_idle"], 0);
    // Connections that broke while nobody used them are not lost ones.
    assert_eq!(down["server_lost_total"], 0);

    relay.accept().await;
    kept.push(env.login().await);
    kept.push(env.login().await);
    for c in &mut kept {
        backend_pid(c).await;
    }
    let after = env.at_rest().await;
    assert_eq!(
        after["server_connect_errors_total"],
        down["server_connect_errors_total"]
    );
}

/// All of `clients` send a query and read its reply: how many were served and how many got `53300`.
async fn ask_all(clients: &mut [RawClient]) -> (usize, usize) {
    for c in clients.iter_mut() {
        c.send_query("select pg_sleep(0.01)").await;
    }
    let (mut served, mut timed_out) = (0, 0);
    for c in clients {
        let reply = tokio::time::timeout(Duration::from_secs(20), c.until_ready()).await;
        let reply = reply.expect("a reply");
        match reply.iter().find(|m| m.tag == b'E') {
            None => served += 1,
            Some(e) if error_fields(e).0 == "53300" => timed_out += 1,
            Some(e) => panic!("{:?}", error_fields(e)),
        }
    }
    (served, timed_out)
}

/// 50 clients queue while reloads change `pool_size` under them. Errors: exactly the timeouts, where the pool stays full.
#[tokio::test]
async fn pool_saturation_under_reload() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let node = "query_wait_timeout = \"2s\"";
    let env = setup("saturated", node, 2, &pg, &pg).await;
    let mut generation = 1;
    let mut resize = async |size: usize| {
        let toml = sized(node, size, env.http, &pg, &env.name, &env.pw);
        env.proxy.rewrite_config(&toml);
        env.proxy.signal("HUP");
        generation += 1;
        let number = format!("\"generation\":{generation},");
        env.proxy.expect_log(&["\"config_loaded\"", &number]).await;
    };
    let mut clients = Vec::new();
    for _ in 0..50 {
        clients.push(env.login().await);
    }
    let mut holders = [env.login().await, env.login().await];
    for h in &mut holders {
        assert_eq!(tags(&h.query("begin").await), "CZ");
    }
    let settle = || tokio::time::sleep(Duration::from_millis(300));

    // Larger: the queue is served although the first connections stay taken.
    let grown = async {
        settle().await;
        assert_eq!(env.numbers().await.0["clients_waiting"], 50);
        resize(5).await;
    };
    let (all, ()) = tokio::join!(ask_all(&mut clients), grown);
    assert_eq!(all, (50, 0));

    // Smaller than what is taken: nobody is served before both transactions end, and then through one connection.
    resize(1).await;
    let released = async {
        settle().await;
        assert_eq!(env.numbers().await.0["clients_waiting"], 50);
        for h in &mut holders {
            assert_eq!(tags(&h.query("commit").await), "CZ");
        }
    };
    let (all, ()) = tokio::join!(ask_all(&mut clients), released);
    assert_eq!(all, (50, 0));
    let calm = env.at_rest().await;
    assert_eq!(calm["wait_timeouts_total"], 0);
    assert_eq!(calm["servers_idle"], 1);

    // Full all along: each gets the timeout, however often the size changes to one that has no room either.
    resize(2).await;
    for h in &mut holders {
        assert_eq!(tags(&h.query("begin").await), "CZ");
    }
    let shrunk = async {
        settle().await;
        resize(1).await;
        settle().await;
        resize(2).await;
    };
    let (all, ()) = tokio::join!(ask_all(&mut clients), shrunk);
    assert_eq!(all, (0, 50));
    env.proxy.expect_log(&["\"query_wait_timeout\""]).await;
    for h in &mut holders {
        assert_eq!(tags(&h.query("commit").await), "CZ");
    }
    assert_eq!(ask_all(&mut clients).await, (50, 0));
    let after = env.at_rest().await;
    assert_eq!(after["wait_timeouts_total"], 50);
    assert_eq!(after["server_lost_total"], 0);
    assert_eq!(after["server_connect_errors_total"], 0);
    assert!(after["servers_idle"].as_u64().unwrap() <= 2);
}

/// The certificate is good, but for another name than the one that is configured.
#[tokio::test]
async fn certificate_of_another_host_is_refused_until_corrected() {
    let Some(pg) = test_pg_tls() else {
        return skipped("ARCO_TEST_PG_TLS is not set");
    };
    let env = setup("wrong_host", "", 1, &pg, &pg).await;
    let mut address = tokio::net::lookup_host((pg.host.as_str(), pg.port))
        .await
        .unwrap();
    let address = address.next().unwrap().ip().to_string();
    let wrong = TestPg::new(&address, pg.port, pg.tls);
    let mut c = env.login().await;
    backend_pid(&mut c).await;

    let reload = async |pg: &TestPg, generation: u32| {
        let toml = sized("", 1, env.http, pg, &env.name, &env.pw);
        env.proxy.rewrite_config(&toml);
        env.proxy.signal("HUP");
        let number = format!("\"generation\":{generation},");
        env.proxy.expect_log(&["\"config_loaded\"", &number]).await;
    };
    reload(&wrong, 2).await;
    c.send_query("select 1").await;
    let told = until_closed(&mut c).await;
    assert_eq!(end_of(&told), "08006");
    let text = error_fields(told.last().unwrap()).1;
    assert_eq!(text, "could not open a server connection");
    env.proxy
        .expect_log(&[
            "\"server_connect_failed\"",
            "\"reason\":\"tls_name_mismatch\"",
        ])
        .await;
    // Nor can anyone log in: the pool knows nothing of this server.
    let refused = RawClient::connect(env.proxy.port, &env.name, &env.name, &env.pw).await;
    assert_eq!(refused.err().expect("refused").0, "08006");
    let down = env.at_rest().await;
    assert_eq!(down["server_connect_errors_total"], 2);
    assert_eq!(down["servers_idle"], 0);

    reload(&pg, 3).await;
    backend_pid(&mut env.login().await).await;
    let after = env.at_rest().await;
    assert_eq!(after["server_connect_errors_total"], 2);
    assert_eq!(after["servers_idle"], 1);
}

/// `/etc/hosts` of the container the tests run in, put back on drop.
struct Hosts(String);

impl Hosts {
    const PATH: &str = "/etc/hosts";

    /// `None` outside a container, where the file is not the tests' to change, or if it cannot be written.
    fn take() -> Option<Self> {
        if !Path::new("/.dockerenv").exists() {
            return None;
        }
        let old = std::fs::read_to_string(Self::PATH).ok()?;
        std::fs::write(Self::PATH, &old).ok()?;
        Some(Self(old))
    }

    fn point(&self, name: &str, to: IpAddr) {
        // In place: the file is a mount.
        std::fs::write(Self::PATH, format!("{}\n{to} {name}\n", self.0)).unwrap();
    }
}

impl Drop for Hosts {
    fn drop(&mut self) {
        let _ = std::fs::write(Self::PATH, &self.0);
    }
}

/// As at a failover of RDS or Aurora: the name gets another address, and later the old one stops answering.
#[tokio::test]
async fn dns_change_is_followed() {
    let Some(pg) = test_pg() else {
        return skipped("ARCO_TEST_PG is not set");
    };
    let Some(hosts) = Hosts::take() else {
        return skipped("not in a container whose /etc/hosts can be written");
    };
    const NAME: &str = "arco-dns-test";
    let port = free_port();
    let at = |last| IpAddr::from([127, 0, 0, last]);
    let mut old = Relay::start_at((at(2), port).into(), &pg).await;
    let new = Relay::start_at((at(3), port).into(), &pg).await;
    hosts.point(NAME, at(2));
    let through = TestPg::new(NAME, port, old.pg().tls);
    let env = setup("dns", "", 2, &pg, &through).await;
    let (mut a, mut b) = (env.login().await, env.login().await);
    a.query("begin").await;
    assert_eq!((old.starts().len(), new.starts().len()), (1, 0));

    // A new connection goes to the new address; the open transaction stays where it is.
    hosts.point(NAME, at(3));
    backend_pid(&mut b).await;
    assert_eq!((old.starts().len(), new.starts().len()), (1, 1));
    assert_eq!(tags(&a.query("commit").await), "CZ");

    // The old address goes away. What was idle there costs nobody an error.
    old.refuse().await;
    old.cut();
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.query("begin").await;
    backend_pid(&mut b).await;
    assert_eq!(tags(&a.query("commit").await), "CZ");
    assert_eq!((old.starts().len(), new.starts().len()), (1, 2));
    let after = env.at_rest().await;
    assert_eq!(after["server_lost_total"], 0);
    assert_eq!(after["server_connect_errors_total"], 0);
}
