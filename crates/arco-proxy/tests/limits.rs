//! Limits on connections, through the real binary: sockets that have not logged in have their own cap
//! (`max_unauthenticated`) and time bound (`startup_timeout`), apart from the authenticated clients (`max_clients`).
//! They need the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::path::Path;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};

use arco_proxy_core::protocol::Message;
use test_support::raw::{Frame, RawClient, close, error_fields, parse, sync, tags};
use test_support::{
    TempDir, TestProxy, assert_upstream_encryption, create_tenant, skipped, spawn_proxy, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
/// How late after its bound a socket may be closed.
const SLACK: Duration = Duration::from_secs(1);
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F];
const CANCEL_REQUEST: u32 = 80_877_102;

/// These tests measure time while others burst logins, so few run at once.
static GATE: Semaphore = Semaphore::const_new(3);

struct Env {
    proxy: TestProxy,
    /// The role and the database share the name.
    name: String,
    pw: String,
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
    let toml = format!(
        "[node]\n{node}\n{tls}\n{upstream}\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 1\n"
    );
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    Some(Env {
        proxy,
        name,
        pw,
        _permit: permit,
        _certs: certs,
    })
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

fn refusal(m: &Message) {
    assert_eq!(m.tag, b'E', "{m:?}");
    assert_eq!(error_fields(m), ("53200".into(), OUT_OF_MEMORY.into()));
}

/// Four clients each buffer 20 MiB without a Sync under a 64 MiB limit: exactly one is refused, the others
/// complete, and everything is given back (one batch of 60 MiB fits afterwards).
#[tokio::test]
async fn memory_limit_refuses_with_53200() {
    let Some(env) = setup("memory", "memory_limit = \"64MiB\"", false).await else {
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
        .expect_log(&["\"event\":\"memory_limit\"", "\"count\":1"])
        .await;
}

/// While it is planned a statement is counted once, not in its batch and again in the store.
#[tokio::test]
async fn a_statement_of_most_of_the_limit_is_accepted() {
    let Some(env) = setup("onestatement", "memory_limit = \"64MiB\"", false).await else {
        return;
    };
    let mut c = env.client().await;
    assert_eq!(tags(&c.exchange(&[big_parse("s", 32), sync()]).await), "1Z");
    assert_eq!(tags(&c.exchange(&[close(b'S', "s"), sync()]).await), "3Z");
    assert_eq!(tags(&c.exchange(&[big_parse("s", 60), sync()]).await), "1Z");
}

#[tokio::test]
async fn stored_statements_count_toward_the_limit() {
    let Some(env) = setup("stored", "memory_limit = \"64MiB\"", false).await else {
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
