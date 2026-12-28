//! Limits on connections, through the real binary: sockets that have not logged in have their own cap
//! (`max_unauthenticated`) and time bound (`startup_timeout`), apart from the authenticated clients (`max_clients`).
//! They need the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::path::Path;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};

use arco_proxy_core::protocol::{Message, write_message};
use bytes::BytesMut;
use test_support::http::get;
use test_support::raw::{
    Frame, RawClient, bind, close, error_fields, execute, parse, query, sync, tags, values,
};
use test_support::{
    TempDir, TestProxy, assert_upstream_encryption, create_tenant, free_port, skipped, spawn_proxy,
    test_pg,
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
             password = {{ value = \"{pw}\" }}\npool_size = {size}\n"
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
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    Some(Env {
        proxy,
        name,
        pw,
        other,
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
fn proxy_memory(env: &Env, name: &str) -> usize {
    let path = format!("/proc/{}/status", env.proxy.id());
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
    let before = proxy_memory(&env, "VmHWM");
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
    let grown = proxy_memory(&env, "VmHWM") - before;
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

/// What `max_server_message` is for: the longest message of a reply is held twice for each server connection, and no
/// tenant can make that more by what it selects.
#[tokio::test]
async fn a_crowd_of_large_replies_stays_within_the_limit() {
    const CONNECTIONS: usize = 8;
    /// For the buffers of 64 KiB of each connection and client, and what the allocator does not give back at once.
    const MARGIN: usize = 8 * MIB;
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
    let before = proxy_memory(&env, "VmHWM");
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
    let grown = proxy_memory(&env, "VmHWM") - before;
    println!("grown by {} KiB", grown / 1024);
    assert_eq!(got, [29; CONNECTIONS]);
    assert!(
        grown <= CONNECTIONS * 2 * MIB + MARGIN,
        "grown by {grown} bytes"
    );
    assert_eq!(tags(&env.client().await.query("select 1").await), "TDCZ");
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
    let mut c = env.client().await;
    let long = [&[0xFF; 1024][..], b"\0select 1\0\0\0"].concat();
    let mut frames = vec![
        (b'P', long.clone()),
        parse("", "select pg_sleep(4)::text", &[]),
        bind("", "", &[]),
        execute("", 0),
    ];
    frames.extend((0..PARSES).map(|_| (b'P', long.clone())));
    frames.push(sync());
    c.send_all(&frames).await;
    // Written, so that nothing but what waits is left: the bytes of the names alone are 20 MB.
    let least = PARSES * 300;
    let deadline = Instant::now() + Duration::from_secs(3);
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
    let before = proxy_memory(&env, "VmHWM");
    c.send_query("copy copied from stdin").await;
    assert_eq!(c.recv().await.tag, b'G');
    let mut data = "x".repeat(60 * MIB).into_bytes();
    data.push(b'\n');
    c.send(b'd', &data).await;
    c.send(b'd', b"last\n").await;
    c.send(b'c', b"").await;
    assert_eq!(told(&c.until_ready().await), "CZ []");
    let grown = proxy_memory(&env, "VmHWM") - before;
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
