//! Limits on connections, through the real binary: sockets that have not logged in have their own cap
//! (`max_unauthenticated`) and time bound (`startup_timeout`), apart from the authenticated clients (`max_clients`).
//! They need the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset, except
//! `twenty_large_rows_at_once_stay_small`, whose server is a scripted one.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, Semaphore, SemaphorePermit};
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use arco_proxy_core::protocol::{MAX_MESSAGE_LEN, Message, read_message, write_message};
use bytes::BytesMut;
use test_support::http::get;
use test_support::raw::{
    Frame, RawClient, bind, close, error_fields, execute, parse, query, sync, tags, values,
};
use test_support::{
    TempDir, TestPg, TestProxy, UpstreamTls, admin_client, assert_upstream_encryption,
    create_tenant, free_port, parse_log_line, skipped, spawn_proxy_with_env, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
/// How late after its bound a socket may be closed.
const SLACK: Duration = Duration::from_secs(1);
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F];
const CANCEL_REQUEST: u32 = 80_877_102;

/// The proxy's threads, fixed because the allocator keeps free memory for each: what a test measures of the process would
/// follow from the number of processors of the machine.
const THREADS: usize = 8;

/// These tests measure time while others burst logins, so few run at once.
static GATE: Semaphore = Semaphore::const_new(3);

struct Env {
    proxy: TestProxy,
    /// The role and the database share the name.
    name: String,
    pw: String,
    /// The second pool, of [`setup_two`], and its password.
    other: Option<(String, String)>,
    _permit: SemaphorePermit<'static>,
    _certs: TempDir,
}

impl Env {
    async fn login(&self) -> Result<RawClient, (String, String)> {
        RawClient::connect(self.proxy.port, &self.name, &self.name, &self.pw).await
    }

    async fn client(&self) -> RawClient {
        self.login().await.expect("log in through the proxy")
    }

    /// A client of the second pool.
    async fn other(&self) -> RawClient {
        let (name, pw) = self.other.as_ref().expect("a second pool");
        let login = RawClient::connect(self.proxy.port, name, name, pw).await;
        login.expect("log in through the proxy")
    }

    async fn socket(&self) -> TcpStream {
        TcpStream::connect(("127.0.0.1", self.proxy.port))
            .await
            .expect("tcp connect")
    }

    /// `n` connections that send nothing.
    async fn silent(&self, n: usize) -> Vec<TcpStream> {
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(self.socket().await);
        }
        out
    }
}

/// Creates tenant `li_<test>` and starts a proxy with the `[node]` settings `node`, with client TLS if
/// `client_tls`, and one pool of size 1 for it.
async fn setup(test: &str, node: &str, client_tls: bool) -> Option<Env> {
    setup_pools(test, node, client_tls, false).await
}

/// [`setup`] with a second tenant and its pool.
async fn setup_two(test: &str, node: &str) -> Option<Env> {
    setup_pools(test, node, false, true).await
}

async fn setup_pools(test: &str, node: &str, client_tls: bool, two: bool) -> Option<Env> {
    setup_sized(test, node, client_tls, two, 1).await
}

/// [`setup_pools`] with pools of `size` connections.
async fn setup_sized(
    test: &str,
    node: &str,
    client_tls: bool,
    two: bool,
    size: usize,
) -> Option<Env> {
    setup_with(test, node, client_tls, two, &format!("pool_size = {size}")).await
}

/// [`setup_pools`] with the settings `each` in every pool.
async fn setup_with(
    test: &str,
    node: &str,
    client_tls: bool,
    two: bool,
    each: &str,
) -> Option<Env> {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let name = format!("li_{test}");
    let pw = create_tenant(&pg, &name).await;
    let certs = TempDir::new("arco-proxy-limits");
    let tls = if client_tls {
        tls(certs.path())
    } else {
        String::new()
    };
    let upstream = pg.upstream("main", 10);
    let pool = |name: &str, pw: &str| {
        format!(
            "[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\n\
             password = {{ value = \"{pw}\" }}\n{each}\n"
        )
    };
    let mut pools = pool(&name, &pw);
    let mut other = None;
    if two {
        let name = format!("{name}_b");
        let pw = create_tenant(&pg, &name).await;
        pools += &pool(&name, &pw);
        other = Some((name, pw));
    }
    let toml = format!("[node]\n{node}\n{tls}\n{upstream}\n{pools}");
    let proxy = start(&toml).await;
    Some(Env {
        proxy,
        name,
        pw,
        other,
        _permit: permit,
        _certs: certs,
    })
}

async fn start(toml: &str) -> TestProxy {
    let threads = THREADS.to_string();
    spawn_proxy_with_env(Path::new(BIN), toml, &[("TOKIO_WORKER_THREADS", &threads)]).await
}

/// A `[node.tls]` table with a self-signed certificate written to `dir`.
fn tls(dir: &Path) -> String {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, c.cert.pem()).unwrap();
    std::fs::write(&key, c.key_pair.serialize_pem()).unwrap();
    format!(
        "[node.tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\n",
        cert.display(),
        key.display()
    )
}

/// Waits at most `limit` for the proxy to close `s`, which must not have been sent a byte.
async fn assert_closed_unanswered(s: &mut TcpStream, limit: Duration) {
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(limit, s.read(&mut byte))
        .await
        .expect("the proxy must close the socket");
    // A close with unread data in the proxy's socket buffer arrives as a reset.
    assert!(matches!(read, Ok(0) | Err(_)), "got a byte: {byte:?}");
}

/// The proxy keeps `s` open and has sent nothing on it.
fn assert_held(s: &TcpStream) {
    let e = s.try_read(&mut [0u8; 1]).expect_err("closed or answered");
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(env) = setup("encrypted", "", false).await else {
        return;
    };
    env.client().await.query("select 1").await;
    let pg = test_pg().expect("set up");
    assert_upstream_encryption(&pg, &env.name).await;
}

#[tokio::test]
async fn silent_sockets_are_closed_at_startup_timeout() {
    let Some(env) = setup("silent", "startup_timeout = \"2s\"", false).await else {
        return;
    };
    let limit = Duration::from_secs(2);
    let start = Instant::now();
    let mut sockets = env.silent(100).await;
    let opened = Instant::now();
    tokio::time::sleep((limit / 2).saturating_sub(start.elapsed())).await;
    sockets.iter().for_each(assert_held);
    for s in &mut sockets {
        let left = (limit + SLACK).saturating_sub(opened.elapsed());
        assert_closed_unanswered(s, left).await;
        assert!(start.elapsed() >= limit, "closed before the timeout");
    }
}

/// One clock runs from accept to the end of authentication: neither a byte now and then nor a finished step
/// restarts it.
#[tokio::test]
async fn startup_timeout_covers_every_step() {
    let Some(env) = setup("steps", "startup_timeout = \"2s\"", true).await else {
        return;
    };
    let limit = Duration::from_secs(2);
    let start = Instant::now();
    let mut handshake = env.socket().await;
    let mut dripping = env.socket().await;
    let mut in_scram = env.socket().await;

    tokio::time::sleep(limit / 2).await;
    handshake.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(handshake.read_u8().await.unwrap(), b'S');
    dripping.write_all(&[0, 0]).await.unwrap();
    let mut packet = 196_608u32.to_be_bytes().to_vec();
    packet.extend_from_slice(format!("user\0{}\0\0", env.name).as_bytes());
    let mut framed = ((packet.len() + 4) as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&packet);
    in_scram.write_all(&framed).await.unwrap();
    // AuthenticationSASL: tag, length 23, code 10, "SCRAM-SHA-256", two NULs.
    let mut sasl = [0u8; 24];
    in_scram.read_exact(&mut sasl).await.unwrap();
    assert_eq!(sasl[0], b'R');

    for s in [&mut handshake, &mut dripping, &mut in_scram] {
        let left = (limit + SLACK).saturating_sub(start.elapsed());
        assert_closed_unanswered(s, left).await;
        assert!(start.elapsed() >= limit, "closed before the timeout");
    }
}

#[tokio::test]
async fn unauthenticated_cap_refuses_at_accept() {
    let node = "max_unauthenticated = 20\nmax_clients = 100\nstartup_timeout = \"60s\"";
    let Some(env) = setup("cap", node, false).await else {
        return;
    };
    let mut client = env.client().await;
    let mut held = env.silent(20).await;
    let mut extra = env.socket().await;
    assert_closed_unanswered(&mut extra, SLACK).await;
    held.iter().for_each(assert_held);
    assert_eq!(tags(&client.query("select 1").await), "TDCZ");

    // One socket that goes away makes room for one login.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut next = env.client().await;
    assert_eq!(tags(&next.query("select 1").await), "TDCZ");
}

#[tokio::test]
async fn authenticated_clients_do_not_count() {
    let Some(env) = setup("apart", "max_unauthenticated = 20", false).await else {
        return;
    };
    let mut clients = Vec::new();
    for _ in 0..50 {
        clients.push(env.client().await);
    }
    let mut next = env.client().await;
    assert_eq!(tags(&next.query("select 1").await), "TDCZ");
    assert_eq!(tags(&clients[0].query("select 1").await), "TDCZ");
}

/// Sockets in the startup phase take no place of `max_clients`.
#[tokio::test]
async fn silent_sockets_do_not_lock_out_clients() {
    let Some(env) = setup("lockout", "max_clients = 2", false).await else {
        return;
    };
    let held = env.silent(50).await;
    let mut a = env.client().await;
    let _b = env.client().await;
    assert_eq!(tags(&a.query("select 1").await), "TDCZ");
    let refused = env.login().await.err().expect("two clients are logged in");
    assert_eq!(refused, ("53300".into(), "too many clients".into()));
    held.iter().for_each(assert_held);
}

#[tokio::test]
async fn cap_is_checked_before_tls() {
    let node = "max_unauthenticated = 20\nstartup_timeout = \"60s\"";
    let Some(env) = setup("before_tls", node, true).await else {
        return;
    };
    let mut held = env.silent(20).await;
    let mut extra = env.socket().await;
    let _ = extra.write_all(&SSL_REQUEST).await;
    assert_closed_unanswered(&mut extra, SLACK).await;

    // The same request is answered once there is room.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut next = env.socket().await;
    next.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(next.read_u8().await.unwrap(), b'S');
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn caps_hold_under_a_burst() {
    // The test's own SCRAM work for 500 clients must not run into the timeout.
    let node = "max_clients = 50\nstartup_timeout = \"60s\"";
    let Some(env) = setup("burst", node, false).await else {
        return;
    };
    let logins: Vec<_> = (0..500)
        .map(|_| {
            let (port, name, pw) = (env.proxy.port, env.name.clone(), env.pw.clone());
            tokio::spawn(async move { RawClient::connect(port, &name, &name, &pw).await })
        })
        .collect();
    // Every client that got in stays, so their number is how many were authenticated at once.
    let mut clients = Vec::new();
    for login in logins {
        match login.await.unwrap() {
            Ok(c) => clients.push(c),
            Err(e) => assert_eq!(e, ("53300".into(), "too many clients".into())),
        }
    }
    assert_eq!(clients.len(), 50);
    for c in &mut clients {
        assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    }
    // The refused ones gave back what they held.
    drop(clients.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    env.client().await;
}

const POOL_FULL: &str = "too many clients for this pool (max_clients)";

fn pool_full() -> (String, String) {
    ("53300".into(), POOL_FULL.into())
}

/// Logs in once there is a place: a client that left gives its own back when the proxy has noticed.
async fn login_when_there_is_room(env: &Env) -> RawClient {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match env.login().await {
            Ok(c) => return c,
            Err(e) => assert_eq!(e, pool_full()),
        }
        assert!(Instant::now() < deadline, "the place never came back");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_pool_at_its_limit_refuses_only_its_own() {
    let each = "pool_size = 1\nmax_clients = 2";
    let Some(env) = setup_with("own_limit", "max_clients = 5", false, true, each).await else {
        return;
    };
    let (mut a, b) = (env.client().await, env.client().await);
    for _ in 0..3 {
        assert_eq!(env.login().await.err(), Some(pool_full()));
    }
    // Each pool has a count of its own, and the refused logins left the places of the node to it.
    let (mut other, _second) = (env.other().await, env.other().await);
    assert_eq!(tags(&other.query("select 1").await), "TDCZ");
    assert_eq!(tags(&a.query("select 1").await), "TDCZ");
    let who = format!("\"database\":\"{0}\",\"user\":\"{0}\"", env.name);
    let reason = "\"reason\":\"pool_max_clients\"";
    let line = ["\"client_refused\"", &who, reason, "\"peer\":"];
    env.proxy.expect_log(&line).await;
    assert!(!env.proxy.stdout_lines().join("\n").contains(&env.pw));

    drop(b);
    let mut next = login_when_there_is_room(&env).await;
    assert_eq!(tags(&next.query("select 1").await), "TDCZ");
    assert_eq!(env.login().await.err(), Some(pool_full()));
}

/// Whoever does not know the password learns nothing of the limit.
#[tokio::test]
async fn a_wrong_password_at_the_limit_says_so() {
    let each = "pool_size = 1\nmax_clients = 1";
    let Some(env) = setup_with("limit_wrong", "", false, false, each).await else {
        return;
    };
    let _only = env.client().await;
    let wrong = RawClient::connect(env.proxy.port, &env.name, &env.name, "wrong").await;
    assert_eq!(wrong.err().expect("refused").0, "28P01");
    assert_eq!(env.login().await.err(), Some(pool_full()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_stays_within_the_limit_of_the_pool() {
    let each = "pool_size = 1\nmax_clients = 10";
    let node = "startup_timeout = \"60s\"";
    let Some(env) = setup_with("own_burst", node, false, false, each).await else {
        return;
    };
    let logins: Vec<_> = (0..100)
        .map(|_| {
            let (port, name, pw) = (env.proxy.port, env.name.clone(), env.pw.clone());
            tokio::spawn(async move { RawClient::connect(port, &name, &name, &pw).await })
        })
        .collect();
    // Every client that got in stays, so their number is how many there were at once.
    let mut clients = Vec::new();
    for login in logins {
        match login.await.unwrap() {
            Ok(c) => clients.push(c),
            Err(e) => assert_eq!(e, pool_full()),
        }
    }
    assert_eq!(clients.len(), 10);

    // Every refusal is counted, in a few lines: the first at once, the others when the window of each has ended.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let log = env.proxy.stdout_lines();
        let mut counts = Vec::new();
        for line in log.iter().filter(|l| l.contains("pool_max_clients")) {
            let fields = parse_log_line(line).expect("a log line");
            let field = |name| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v);
            assert_eq!(field("event").unwrap(), "client_refused");
            assert_eq!(field("database"), Some(&env.name));
            assert_eq!(field("user"), Some(&env.name));
            counts.push(field("count").unwrap().parse::<u32>().unwrap());
        }
        if counts.iter().sum::<u32>() == 90 {
            assert!(counts.len() < 10, "{log:#?}");
            break;
        }
        assert!(Instant::now() < deadline, "{log:#?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    drop(clients.pop());
    login_when_there_is_room(&env).await;
}

/// The wait for a connection to replay the startup parameters on comes after authentication.
#[tokio::test]
async fn login_time_replay_is_not_bounded_by_startup_timeout() {
    let Some(env) = setup("replay", "startup_timeout = \"1s\"", false).await else {
        return;
    };
    let mut holder = env.client().await;
    holder.query("BEGIN").await;
    let params = [
        ("user", env.name.as_str()),
        ("database", env.name.as_str()),
        ("application_name", "waits"),
    ];
    let login = RawClient::connect_with(env.proxy.port, 196_608, &params, &env.pw);
    let release = async {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        holder.query("COMMIT").await;
    };
    let start = Instant::now();
    let (login, ()) = tokio::join!(login, release);
    let mut c = login.expect("the login waits for the connection");
    assert!(start.elapsed() >= Duration::from_millis(2500));
    assert_eq!(tags(&c.query("select 1").await), "TDCZ");
}

#[tokio::test]
async fn cancel_works_when_clients_are_at_their_limit() {
    let Some(env) = setup("cancel", "max_clients = 1", false).await else {
        return;
    };
    let mut c = env.client().await;
    c.send_query("select pg_sleep(20)").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (pid, key) = c.backend_key.clone();
    let mut packet = ((12 + key.len()) as u32).to_be_bytes().to_vec();
    packet.extend_from_slice(&CANCEL_REQUEST.to_be_bytes());
    packet.extend_from_slice(&pid.to_be_bytes());
    packet.extend_from_slice(&key);
    let mut s = env.socket().await;
    s.write_all(&packet).await.unwrap();
    assert_closed_unanswered(&mut s, SLACK).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), c.until_ready())
        .await
        .expect("cancelled");
    let error = reply.iter().find(|m| m.tag == b'E').expect("an error");
    assert_eq!(error_fields(error).0, "57014");
}

#[tokio::test]
async fn shutdown_waits_for_sockets_in_startup() {
    let Some(mut env) = setup("shutdown", "startup_timeout = \"3s\"", false).await else {
        return;
    };
    let mut silent = env.socket().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("kill -TERM {}", env.proxy.pid()))
        .status()
        .unwrap();
    assert!(status.success());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!env.proxy.has_exited(), "a socket is still in startup");
    assert_held(&silent);
    assert_closed_unanswered(&mut silent, Duration::from_secs(3)).await;
    let deadline = Instant::now() + SLACK;
    while !env.proxy.has_exited() {
        assert!(Instant::now() < deadline, "the proxy did not exit");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

const MIB: usize = 1024 * 1024;
const OUT_OF_MEMORY: &str = "out of memory: the proxy's memory_limit is reached";

/// An unsynced batch or a statement of `mib` MiB: one `Parse` of a query that is mostly a comment.
fn big_parse(name: &str, mib: usize) -> Frame {
    parse(
        name,
        &format!("select 1 /*{}*/", "x".repeat(mib * MIB)),
        &[],
    )
}

/// The tags of `reply`, and what an error in it says.
fn told(reply: &[Message]) -> String {
    let errors = reply.iter().filter(|m| m.tag == b'E').map(error_fields);
    format!("{} {:?}", tags(reply), errors.collect::<Vec<_>>())
}

fn refusal(m: &Message) {
    assert_eq!(m.tag, b'E', "{m:?}");
    assert_eq!(error_fields(m), ("53200".into(), OUT_OF_MEMORY.into()));
}

/// Four clients each buffer 20 MiB without a Sync under a limit whose half, their pool's share, is 64 MiB: exactly one is refused, the others
/// complete, and everything is given back (one batch of 60 MiB fits afterwards).
#[tokio::test]
async fn memory_limit_refuses_with_53200() {
    let Some(env) = setup("memory", "memory_limit = \"128MiB\"", false).await else {
        return;
    };
    let frame = [big_parse("", 20)];
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut c = env.client().await;
        c.send_all(&frame).await;
        clients.push(c);
    }
    // Nothing is sent to a client whose batch is still open: only the refused one hears from the proxy, and by then
    // the other three batches are held.
    let start = Instant::now();
    let refused = 'found: loop {
        assert!(start.elapsed() < Duration::from_secs(30), "no refusal");
        for (i, c) in clients.iter_mut().enumerate() {
            if let Ok(m) = tokio::time::timeout(Duration::from_millis(100), c.recv()).await {
                refusal(&m);
                break 'found i;
            }
        }
    };
    for (i, c) in clients.iter_mut().enumerate() {
        let expected = if i == refused { "Z" } else { "1Z" };
        assert_eq!(tags(&c.exchange(&[sync()]).await), expected);
    }
    let c = &mut clients[refused];
    assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    let reply = c.exchange(&[big_parse("", 60), sync()]).await;
    assert_eq!(tags(&reply), "1Z");
    env.proxy
        .expect_log(&[
            "\"event\":\"memory_limit\"",
            &format!("\"database\":\"{0}\",\"user\":\"{0}\"", env.name),
            "\"full\":\"pool\",\"count\":1",
        ])
        .await;
}

/// While it is planned a statement is counted once, not in its batch and again in the store.
#[tokio::test]
async fn a_statement_of_most_of_the_share_is_accepted() {
    let Some(env) = setup("onestatement", "memory_limit = \"128MiB\"", false).await else {
        return;
    };
    let mut c = env.client().await;
    assert_eq!(tags(&c.exchange(&[big_parse("s", 32), sync()]).await), "1Z");
    assert_eq!(tags(&c.exchange(&[close(b'S', "s"), sync()]).await), "3Z");
    assert_eq!(tags(&c.exchange(&[big_parse("s", 60), sync()]).await), "1Z");
}

/// A line `name:   123 kB` of the proxy's `/proc/<pid>/status`, in bytes.
fn proxy_memory(proxy: &TestProxy, name: &str) -> usize {
    let path = format!("/proc/{}/status", proxy.id());
    let status = std::fs::read_to_string(path).expect("the status of the proxy");
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .expect(name);
    let kb = line.trim_start_matches(':').trim().strip_suffix(" kB");
    kb.expect("kB").parse::<usize>().expect("a number") * 1024
}

async fn memory_used(http: u16) -> usize {
    let metrics = get(http, "/metrics", "").await.body;
    let line = metrics
        .lines()
        .find_map(|l| l.strip_prefix("arco_proxy_memory_used "));
    line.expect("the metric").parse().expect("a number")
}

/// What `memory_limit` is for: whatever 50 clients of one pool send at once, the process grows by no more than the pool's
/// share, half the limit, and a little for each. Those that do not fit are told so and go on.
async fn crowd(test: &str, frames: Vec<Frame>, expected: &str) {
    const CLIENTS: usize = 50;
    const SHARE: usize = 64 * MIB;
    /// For the clients' small buffers, one reply buffer each, and what the allocator does not give back at once.
    const MARGIN: usize = 32 * MIB;
    if !Path::new("/proc/self/status").exists() {
        return skipped("no /proc");
    }
    let http = free_port();
    let node = format!(
        "memory_limit = \"128MiB\"\nquery_wait_timeout = \"5m\"\n[http]\nlisten = \"127.0.0.1:{http}\""
    );
    let Some(env) = setup(test, &node, false).await else {
        return;
    };
    let mut clients = Vec::new();
    for _ in 0..CLIENTS {
        let mut c = env.client().await;
        assert_eq!(tags(&c.query("select 1").await), "TDCZ");
        clients.push(c);
    }
    let before = proxy_memory(&env.proxy, "VmHWM");
    let mut sent = BytesMut::new();
    for (tag, payload) in frames {
        write_message(&mut sent, tag, &payload);
    }
    let sent = sent.freeze();
    let mut tasks = tokio::task::JoinSet::new();
    for mut c in clients {
        let sent = sent.clone();
        tasks.spawn(async move {
            c.send_raw(&sent).await;
            let reply = c.until_ready().await;
            // Admitted or not, the client goes on.
            assert_eq!(told(&c.query("select 1").await), "TDCZ []");
            (reply, c)
        });
    }
    let (mut admitted, mut refused, mut open) = (0, 0, Vec::new());
    while let Some(done) = tasks.join_next().await {
        let (reply, c) = done.expect("a client");
        open.push(c);
        if tags(&reply) == expected {
            assert!(values(&reply).iter().all(|v| v == "1"), "{reply:?}");
            admitted += 1;
        } else {
            assert_eq!(tags(&reply), "EZ", "{}", told(&reply));
            refusal(&reply[0]);
            refused += 1;
        }
    }
    let grown = proxy_memory(&env.proxy, "VmHWM") - before;
    println!(
        "{test}: {admitted} admitted, {refused} refused, grown by {} KiB",
        grown / 1024
    );
    assert!(admitted > 0 && refused > 0, "{admitted} and {refused}");
    assert_eq!(memory_used(http).await, 0);
    assert!(grown <= SHARE + MARGIN, "grown by {grown} bytes");
}

#[tokio::test]
async fn a_crowd_of_large_queries_stays_within_the_limit() {
    let sql = format!("select 1 /*{}*/", "x".repeat(16 * MIB));
    crowd("crowdquery", vec![query(&sql)], "TDCZ").await;
}

#[tokio::test]
async fn a_crowd_of_large_statements_stays_within_the_limit() {
    let frames = vec![big_parse("", 16), bind("", "", &[]), execute("", 0), sync()];
    crowd("crowdparse", frames, "12DCZ").await;
}

/// The most of a reply that is held for each server connection.
const REPLY: usize = 256 * 1024;

/// Rows of 1 MiB, one after another, and one over `max_server_message`: they are passed on in parts, so the process does
/// not grow with their length, and the refusal of the last costs nothing either.
#[tokio::test]
async fn a_crowd_of_large_replies_stays_within_the_limit() {
    const CONNECTIONS: usize = 8;
    /// For what is not reply data: the buffers of the TLS library toward the server, if it has TLS, and mostly what glibc's
    /// allocator keeps free for each thread. Measured in all, with [`THREADS`] threads and a debug build: grown by 1.7 to
    /// 2.4 MiB without TLS and by 2.6 to 3.5 MiB with it, of which 1.0 to 1.6 MiB are left if the allocator has one arena.
    const MARGIN: usize = 2 * MIB;
    if !Path::new("/proc/self/status").exists() {
        return skipped("no /proc");
    }
    let node = "max_server_message = \"1MiB\"";
    let Some(env) = setup_sized("crowdreply", node, false, false, CONNECTIONS).await else {
        return;
    };
    let mut clients = Vec::new();
    for _ in 0..CONNECTIONS {
        let mut c = env.client().await;
        // Holds its server connection, so that all are open.
        assert_eq!(tags(&c.query("begin").await), "CZ");
        clients.push(c);
    }
    let before = proxy_memory(&env.proxy, "VmHWM");
    let mut tasks = tokio::task::JoinSet::new();
    for mut c in clients {
        tasks.spawn(async move {
            // Rows that fit, and one that does not.
            let rows = "select repeat('x', case when i = 30 then 16 else 1 end * 1024 * 1024 - 10) \
                        from generate_series(1, 30) i";
            c.send_query(rows).await;
            let mut got = 0;
            loop {
                let m = c.recv().await;
                match m.tag {
                    b'T' => {}
                    b'D' => got += 1,
                    _ => {
                        assert_eq!(error_fields(&m).0, "08006");
                        break;
                    }
                }
            }
            got
        });
    }
    let got = tasks.join_all().await;
    let grown = proxy_memory(&env.proxy, "VmHWM") - before;
    println!("grown by {} KiB", grown / 1024);
    assert_eq!(got, [29; CONNECTIONS]);
    assert!(
        grown <= CONNECTIONS * REPLY + MARGIN,
        "grown by {grown} bytes"
    );
    assert_eq!(tags(&env.client().await.query("select 1").await), "TDCZ");
}

/// Accepts connections for [`serve_rows`], behind TLS if `tls`. Returns the port.
async fn row_server(tls: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = listener.local_addr().unwrap().port();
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
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Some(acceptor) = acceptor else {
                    return serve_rows(s).await;
                };
                let mut ssl_request = [0u8; 8];
                s.read_exact(&mut ssl_request).await.unwrap();
                s.write_all(b"S").await.unwrap();
                serve_rows(acceptor.accept(s).await.unwrap()).await;
            });
        }
    });
    port
}

/// A PostgreSQL that lets anyone in. `begin` opens a transaction, and the query `select <n>` gets one row whose message
/// announces `n` bytes. All rows are written from one block, so they take no memory however long they are.
async fn serve_rows(mut s: impl AsyncRead + AsyncWrite + Unpin) {
    static BLOCK: [u8; 64 * 1024] = [b'x'; 64 * 1024];
    let len = s.read_u32().await.unwrap() as usize;
    s.read_exact(&mut vec![0; len - 4]).await.unwrap();
    let mut out = BytesMut::new();
    write_message(&mut out, b'R', &0i32.to_be_bytes());
    write_message(&mut out, b'S', b"server_version\x0016.0\0");
    write_message(&mut out, b'K', &[0, 0, 0, 1, 7, 7, 7, 7]);
    write_message(&mut out, b'Z', b"I");
    s.write_all(&out).await.unwrap();
    s.flush().await.unwrap();
    let mut buf = BytesMut::new();
    while let Ok(m) = read_message(&mut s, &mut buf).await {
        if m.tag != b'Q' {
            return;
        }
        let sql = std::str::from_utf8(&m.payload).unwrap();
        let mut end = BytesMut::new();
        if let Some(n) = sql.trim_end_matches('\0').strip_prefix("select ") {
            let n: usize = n.parse().expect("a length");
            // The length word, the number of columns, and the length of the only value.
            let mut left = n - 4 - 2 - 4;
            let start = [
                &b"D"[..],
                &(n as u32).to_be_bytes(),
                &1u16.to_be_bytes(),
                &(left as u32).to_be_bytes(),
            ];
            s.write_all(&start.concat()).await.unwrap();
            while left > 0 {
                let part = left.min(BLOCK.len());
                s.write_all(&BLOCK[..part]).await.unwrap();
                left -= part;
            }
            write_message(&mut end, b'C', b"SELECT 1\0");
        } else {
            write_message(&mut end, b'C', b"BEGIN\0");
        }
        write_message(&mut end, b'Z', b"T");
        s.write_all(&end).await.unwrap();
        s.flush().await.unwrap();
    }
}

/// A connection to the proxy at `port`, over TLS if the certificate to trust is given.
async fn connect(port: u16, cert: Option<&CertificateDer<'static>>) -> RawClient {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let params = [("user", "d"), ("database", "d")];
    let login = if let Some(cert) = cert {
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tcp.write_all(&SSL_REQUEST).await.unwrap();
        assert_eq!(tcp.read_u8().await.unwrap(), b'S');
        let name = ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(Arc::new(tls)).connect(name, tcp).await;
        RawClient::connect_over(Box::new(tls.expect("TLS")), 196_608, &params, "pw").await
    } else {
        RawClient::connect_over(Box::new(tcp), 196_608, &params, "pw").await
    };
    login.expect("log in through the proxy")
}

/// Every client asks for a row whose message announces `len` bytes, all at once. None reads more than half of its row
/// before all have got there, so that all are under way together.
async fn rows_at_once(clients: &mut Vec<RawClient>, len: usize) {
    let halfway = Arc::new(Barrier::new(clients.len()));
    let mut tasks = tokio::task::JoinSet::new();
    for mut c in clients.drain(..) {
        let halfway = halfway.clone();
        tasks.spawn(async move {
            c.send_query(&format!("select {len}")).await;
            let half = len / 2;
            c.discard(half).await;
            halfway.wait().await;
            c.discard(1 + len - half).await;
            // Not a byte more or less than the row: the end is where it should be.
            assert_eq!(tags(&c.until_ready().await), "CZ");
            c
        });
    }
    clients.extend(tasks.join_all().await);
}

/// What large replies cost: for each server connection no more than [`REPLY`] of the rows, whatever a tenant selects. The
/// server is a scripted one, so this needs no PostgreSQL.
#[tokio::test]
async fn twenty_large_rows_at_once_stay_small() {
    const CONNECTIONS: usize = 20;
    /// What 20 rows of 100 bytes at once made the process grow by, at most, in ten measurements of this test (188 to 412 KiB,
    /// a debug build with glibc). A constant, since it varies so much from run to run.
    const ALLOWANCE: usize = 412 * 1024;
    /// With TLS on both sides, for each connection: the limits of rustls for what it holds. That is 64 KiB of records toward the
    /// client, and from the server one record as it arrives (18 KiB) and the text of one or two (16 KiB each); rounded up.
    const TLS: usize = 128 * 1024;
    if !Path::new("/proc/self/status").exists() {
        return skipped("no /proc");
    }
    let _permit = GATE.acquire().await.unwrap();
    let mut results = Vec::new();
    for encrypted in [false, true] {
        let certs = TempDir::new("arco-proxy-limits");
        let (client_tls, server_tls) = match encrypted {
            true => (tls(certs.path()), UpstreamTls::Require),
            false => (String::new(), UpstreamTls::Disable),
        };
        let cert = encrypted
            .then(|| CertificateDer::from_pem_file(certs.path().join("cert.pem")).unwrap());
        let server = TestPg::new("127.0.0.1", row_server(encrypted).await, server_tls);
        // The wait at half of the row is no fault of the client's, and the machine may be busy.
        let toml = format!(
            "[node]\nclient_write_timeout = \"5m\"\n{client_tls}\n{}\n\
             [[pools]]\nupstream = \"main\"\ndatabase = \"d\"\nuser = \"d\"\n\
             password = {{ value = \"pw\" }}\npool_size = {CONNECTIONS}\n",
            server.upstream("main", CONNECTIONS)
        );
        let proxy = start(&toml).await;
        let mut clients = Vec::new();
        for _ in 0..CONNECTIONS {
            let mut c = connect(proxy.port, cert.as_ref()).await;
            // Holds its server connection, so that all are open.
            assert_eq!(tags(&c.query("begin").await), "CZ");
            clients.push(c);
        }
        let opened = proxy_memory(&proxy, "VmHWM");
        rows_at_once(&mut clients, 100).await;
        let (before, resident) = (proxy_memory(&proxy, "VmHWM"), proxy_memory(&proxy, "VmRSS"));
        let start = Instant::now();
        rows_at_once(&mut clients, MAX_MESSAGE_LEN).await;
        let grown = proxy_memory(&proxy, "VmHWM") - before;
        println!(
            "TLS {encrypted}: with small rows {} KiB more, then peak {} KiB, resident {} KiB; grown by {} KiB in {:?}",
            (before - opened) / 1024,
            before / 1024,
            resident / 1024,
            grown / 1024,
            start.elapsed()
        );
        let each = if encrypted { REPLY + TLS } else { REPLY };
        results.push((encrypted, grown, CONNECTIONS * each + ALLOWANCE));
    }
    for (encrypted, grown, limit) in results {
        assert!(
            grown <= limit,
            "TLS {encrypted}: grown by {grown} bytes, more than {limit}"
        );
    }
}

/// A batch of many small messages costs the proxy far more than their bytes, and that is counted.
#[tokio::test]
async fn a_crowd_of_small_messages_stays_within_the_limit() {
    let mut frames = vec![parse("", "select 1 where false", &[]), bind("", "", &[])];
    frames.extend((0..20_000).map(|_| execute("", 0)));
    frames.push(sync());
    let expected = format!("12{}Z", "C".repeat(20_000));
    crowd("crowdsmall", frames, &expected).await;
}

/// What the proxy keeps of a batch while its first statement runs stays counted: the errors it will not come to as well,
/// of which each shows the start of a name.
#[tokio::test]
async fn a_batch_that_waits_for_its_first_statement_stays_counted() {
    const PARSES: usize = 20_000;
    let http = free_port();
    let node = format!("memory_limit = \"256MiB\"\n[http]\nlisten = \"127.0.0.1:{http}\"");
    let Some(env) = setup("waits", &node, false).await else {
        return;
    };
    // The first statement waits for this lock, so it runs until the test has seen enough, however slow the machine is.
    let pg = test_pg().expect("a server, as `setup` found one");
    let holder = admin_client(&pg, &env.name).await;
    let lock = holder.execute("select pg_advisory_lock(1)", &[]).await;
    lock.expect("nobody else holds it");
    let mut c = env.client().await;
    let long = [&[0xFF; 1024][..], b"\0select 1\0\0\0"].concat();
    let mut frames = vec![
        (b'P', long.clone()),
        parse("", "select pg_advisory_xact_lock(1)::text", &[]),
        bind("", "", &[]),
        execute("", 0),
    ];
    frames.extend((0..PARSES).map(|_| (b'P', long.clone())));
    frames.push(sync());
    let sent = tokio::time::timeout(Duration::from_secs(60), c.send_all(&frames)).await;
    sent.expect("the proxy takes the batch");
    // Written, so that nothing but what waits is left: the bytes of the names alone are 20 MB.
    let least = PARSES * 300;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut most = 0;
    let used = loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let used = memory_used(http).await;
        most = most.max(used);
        if used < most / 2 || Instant::now() > deadline {
            break used;
        }
    };
    println!("{most} bytes counted, {used} once written");
    assert!(used < most / 2, "never written");
    assert!(used >= least, "only {used} bytes are counted");
    drop(holder);
    let reply = c.until_ready().await;
    let name = "?".repeat(63);
    let error = format!("prepared statement \"{name}\" already exists");
    assert_eq!(told(&reply), format!("112DCEZ {:?}", [("42P05", error)]));
    // The first one is stored.
    assert!((1024..2048).contains(&memory_used(http).await));
    let unknown = (b'B', [&b"\0"[..], &[0xFF; 80], &[0; 7]].concat());
    let reply = c.exchange(&[unknown, sync()]).await;
    let error = format!("prepared statement \"{name}\" does not exist");
    assert_eq!(told(&reply), format!("EZ {:?}", [("26000", error)]));
}

/// What the proxy keeps of a named `SET` counts besides its text: a batch whose messages fit may not fit with it.
#[tokio::test]
async fn what_is_kept_of_a_set_counts() {
    let http = free_port();
    let node = format!("memory_limit = \"64MiB\"\n[http]\nlisten = \"127.0.0.1:{http}\"");
    let Some(env) = setup("keptsets", &node, false).await else {
        return;
    };
    // Kept as `a, a, ..`, 60,000 bytes.
    let list = "a,".repeat(20_000);
    let batch = |start: &str| {
        let sql = format!("{start} a.b = {list}a");
        let mut frames: Vec<_> = (0..400)
            .map(|i| parse(&format!("s{i}"), &sql, &[]))
            .collect();
        frames.push(sync());
        frames
    };
    let mut c = env.client().await;
    // As long, but no SET: it fits, and the server finds the error in it.
    let reply = c.exchange(&batch("sat")).await;
    assert_eq!(error_fields(&reply[0]).0, "42601");
    let reply = c.exchange(&batch("set")).await;
    assert_eq!(tags(&reply), "EZ");
    refusal(&reply[0]);
    assert_eq!(memory_used(http).await, 0);
}

/// COPY data goes on to the server as it comes, however long the client's messages are.
#[tokio::test]
async fn copy_data_is_not_held() {
    let Some(env) = setup("copydata", "memory_limit = \"64MiB\"", false).await else {
        return;
    };
    let mut c = env.client().await;
    c.query("create table copied (v text)").await;
    let before = proxy_memory(&env.proxy, "VmHWM");
    c.send_query("copy copied from stdin").await;
    assert_eq!(c.recv().await.tag, b'G');
    let mut data = "x".repeat(60 * MIB).into_bytes();
    data.push(b'\n');
    c.send(b'd', &data).await;
    c.send(b'd', b"last\n").await;
    c.send(b'c', b"").await;
    assert_eq!(told(&c.until_ready().await), "CZ []");
    let grown = proxy_memory(&env.proxy, "VmHWM") - before;
    println!("grown by {} KiB", grown / 1024);
    let lengths = "select string_agg(length(v)::text, ',' order by length(v)) from copied";
    let length = values(&c.query(lengths).await);
    assert_eq!(length, [format!("4,{}", 60 * MIB)]);
    assert!(grown <= 4 * MIB, "grown by {grown} bytes");
}

#[tokio::test]
async fn stored_statements_count_toward_the_limit() {
    let Some(env) = setup("stored", "memory_limit = \"128MiB\"", false).await else {
        return;
    };
    let frames = [big_parse("s", 20), sync()];
    let mut holders = Vec::new();
    for _ in 0..3 {
        let mut holder = env.client().await;
        assert_eq!(tags(&holder.exchange(&frames).await), "1Z");
        holders.push(holder);
    }
    // 60 MiB are stored: a fourth statement does not fit.
    let mut c = env.client().await;
    let reply = c.exchange(&frames).await;
    assert_eq!(tags(&reply), "EZ");
    refusal(&reply[0]);
    assert_eq!(tags(&c.query("select 1").await), "TDCZ");
    // A closed statement and a client that leaves give their bytes back.
    let (mut a, b) = (holders.remove(0), holders.remove(0));
    assert_eq!(tags(&a.exchange(&[close(b'S', "s"), sync()]).await), "3Z");
    assert_eq!(tags(&c.exchange(&frames).await), "1Z");
    assert_eq!(tags(&a.exchange(&frames).await), "EZ");
    drop(b);
    // The proxy notices in its own time.
    let deadline = Instant::now() + Duration::from_secs(10);
    while tags(&a.exchange(&frames).await) != "1Z" {
        assert!(Instant::now() < deadline, "the bytes never came back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The tag and the length word of a message of 60 MiB, and nothing of its body.
fn announcement(tag: u8) -> Vec<u8> {
    [&[tag][..], &(60 * MIB as u32).to_be_bytes()].concat()
}

/// Whatever the clients of one pool announce, send or store, those of another pool get their queries, batches and large
/// messages through.
#[tokio::test]
async fn one_pool_cannot_take_the_memory_of_the_others() {
    let http = free_port();
    let node = format!("memory_limit = \"256MiB\"\n[http]\nlisten = \"127.0.0.1:{http}\"");
    let Some(env) = setup_two("share", &node).await else {
        return;
    };
    let (mut a, mut b) = (env.client().await, env.other().await);
    // The first two say they will send 60 MiB each, so they take their pool's share; the others are refused.
    let mut silent = Vec::new();
    for tag in *b"QPBQ" {
        let mut c = env.client().await;
        c.send_raw(&announcement(tag)).await;
        silent.push(c);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while memory_used(http).await < 64 * MIB {
        assert!(Instant::now() < deadline, "nothing was announced");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let batch = [
        parse("", "select 1", &[]),
        bind("", "", &[]),
        execute("", 0),
        sync(),
    ];
    let large = [big_parse("s", 60), sync(), close(b'S', "s"), sync()];
    let long_query = format!("select 1 /*{}*/", "x".repeat(60 * MIB));
    assert_eq!(told(&b.exchange(&batch).await), "12DCZ []");
    assert_eq!(told(&b.exchange(&large[..2]).await), "1Z []");
    assert_eq!(told(&b.exchange(&large[2..]).await), "3Z []");
    assert_eq!(told(&b.query(&long_query).await), "TDCZ []");
    // The pool that has its share is refused what the others get.
    let reply = a.exchange(&large[..2]).await;
    assert_eq!(tags(&reply), "EZ");
    refusal(&reply[0]);
    drop(silent);
    let deadline = Instant::now() + Duration::from_secs(10);
    while memory_used(http).await != 0 {
        assert!(Instant::now() < deadline, "the bytes never came back");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Stored statements, which stay for as long as their clients like.
    let mut holders = Vec::new();
    for _ in 0..4 {
        let mut c = env.client().await;
        let reply = c.exchange(&[big_parse("s", 60), sync()]).await;
        holders.push((tags(&reply), c));
    }
    assert_eq!(told(&b.exchange(&batch).await), "12DCZ []");
    assert_eq!(told(&b.exchange(&large[..2]).await), "1Z []");
    let stored = holders
        .iter()
        .map(|(tags, _)| &tags[..])
        .collect::<Vec<_>>();
    assert_eq!(stored, ["1Z", "1Z", "EZ", "EZ"]);
}
