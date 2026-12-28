//! Cancel requests through the real binary: a client's cancel reaches the server connection it holds at that moment
//! and nobody else's. They need the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is
//! unset.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use test_support::raw::{RawClient, error_fields};
use test_support::{
    TempDir, TestPg, TestProxy, UpstreamTls, admin_client, assert_upstream_encryption,
    create_tenant, plain_pg, relay::Relay, skipped, spawn_proxy, test_pg, test_pg_tls,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const PROTOCOL_3_2: u32 = 196_610;
const CANCEL_REQUEST: u32 = 80_877_102;
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F];

/// The test PostgreSQL allows 60 connections; each test uses up to about four, so at most four run at once. The flood
/// test takes all four permits, so that no other test of this binary changes `pg_stat_activity` meanwhile.
const PERMITS: u32 = 4;
static GATE: Semaphore = Semaphore::const_new(PERMITS as usize);

struct Env {
    pg: TestPg,
    proxy: TestProxy,
    /// The role and the database share the name.
    name: String,
    pw: String,
    _permit: SemaphorePermit<'static>,
    _dir: Option<TempDir>,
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

    /// Waits until the tenant runs `pg_sleep` on the server, asking over a new superuser connection.
    async fn wait_sleeping(&self) {
        self.wait_sleeping_on(&admin_client(&self.pg, "postgres").await)
            .await;
    }

    /// Waits until the tenant runs `pg_sleep` on the server, asking over `admin`.
    async fn wait_sleeping_on(&self, admin: &Client) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let n: i64 = admin
                .query_one(
                    "select count(*) from pg_stat_activity \
                     where usename = $1 and state = 'active' and query like '%pg_sleep%'",
                    &[&self.name],
                )
                .await
                .unwrap()
                .get(0);
            if n > 0 {
                return;
            }
            assert!(Instant::now() < deadline, "the query never started");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

struct Setup<'a> {
    pg: Option<TestPg>,
    node: &'a str,
    permits: u32,
    dir: Option<TempDir>,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Self {
            pg: test_pg(),
            node: "",
            permits: 1,
            dir: None,
        }
    }
}

/// Creates tenant `t9_<test>` and starts a proxy with one pool of size 1 for it, so all its clients share one backend.
async fn setup_with(test: &str, s: Setup<'_>) -> Option<Env> {
    let Some(pg) = s.pg else {
        skipped("the test PostgreSQL is not set");
        return None;
    };
    let permit = GATE.acquire_many(s.permits).await.unwrap();
    let name = format!("t9_{test}");
    let pw = create_tenant(&pg, &name).await;
    let toml = format!(
        "[node]\n{}\n{}{}",
        s.node,
        pg.upstream("main", 10),
        pool(&name, &pw)
    );
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    Some(Env {
        pg,
        proxy,
        name,
        pw,
        _permit: permit,
        _dir: s.dir,
    })
}

/// A pool of one connection for the role and database `name`.
fn pool(name: &str, pw: &str) -> String {
    format!(
        "\n[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\npool_size = 1\n"
    )
}

async fn setup(test: &str) -> Option<Env> {
    setup_with(test, Setup::default()).await
}

/// SQLSTATE of a server error, or a description of what else it was.
fn code(e: &tokio_postgres::Error) -> String {
    e.as_db_error()
        .map(|d| d.code().code().to_string())
        .unwrap_or_else(|| format!("<not a server error: {e}>"))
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

fn cancel_packet(pid: i32, key: &[u8]) -> Vec<u8> {
    let mut p = ((12 + key.len()) as u32).to_be_bytes().to_vec();
    p.extend_from_slice(&CANCEL_REQUEST.to_be_bytes());
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(key);
    p
}

/// Writes `packet` and reads until the peer closes; the peer must close within 5 s without answering.
async fn send_and_wait_close<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, packet: &[u8]) {
    s.write_all(packet).await.unwrap();
    s.flush().await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the proxy must close a cancel connection");
    assert!(rest.is_empty(), "a cancel request gets no answer");
}

/// Sends a plaintext CancelRequest to the proxy.
async fn raw_cancel(port: u16, pid: i32, key: &[u8]) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    send_and_wait_close(tcp, &cancel_packet(pid, key)).await;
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
async fn cancel_stops_running_query() {
    let Some(env) = setup("stops").await else {
        return;
    };
    let c = env.client().await;
    let token = c.cancel_token();
    let q = tokio::spawn(async move { c.batch_execute("select pg_sleep(30)").await });
    env.wait_sleeping().await;
    let sent = Instant::now();
    token.cancel_query(NoTls).await.expect("send the cancel");
    let r = tokio::time::timeout(Duration::from_secs(2), q)
        .await
        .expect("the query must end within 2 s of the cancel")
        .unwrap();
    assert_eq!(code(&r.expect_err("cancelled")), "57014");
    assert!(sent.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn cancel_after_release_hits_nobody() {
    let Some(env) = setup("stale").await else {
        return;
    };
    let x = env.client().await;
    let x_token = x.cancel_token();
    let x_backend = first(&x, "select pg_backend_pid()").await;

    // X's transaction is over; Y gets the same (only) backend.
    let y = env.client().await;
    let q = tokio::spawn(async move {
        let mut backend = None;
        for m in y
            .simple_query("select pg_backend_pid(), pg_sleep(2)")
            .await?
        {
            if let SimpleQueryMessage::Row(r) = m {
                backend = r.get(0).map(str::to_string);
            }
        }
        Ok::<_, tokio_postgres::Error>(backend)
    });
    env.wait_sleeping().await;
    x_token.cancel_query(NoTls).await.expect("send the cancel");
    let y_backend = tokio::time::timeout(Duration::from_secs(10), q)
        .await
        .expect("Y finishes")
        .unwrap()
        .expect("X's stale cancel must not touch Y's query");
    assert_eq!(
        y_backend.as_deref(),
        Some(x_backend.as_str()),
        "same backend"
    );
    // X itself still works.
    assert_eq!(first(&x, "select 1").await, "1");
}

#[tokio::test]
async fn cancel_in_extended_protocol() {
    let Some(env) = setup("extended").await else {
        return;
    };
    let c = env.client().await;
    let token = c.cancel_token();
    let stmt = c.prepare("select pg_sleep(30)").await.unwrap();
    let c = Arc::new(c);
    let q = {
        let c = c.clone();
        tokio::spawn(async move { c.query(&stmt, &[]).await })
    };
    env.wait_sleeping().await;
    token.cancel_query(NoTls).await.expect("send the cancel");
    let r = tokio::time::timeout(Duration::from_secs(2), q)
        .await
        .expect("the query must end within 2 s of the cancel")
        .unwrap();
    assert_eq!(code(&r.expect_err("cancelled")), "57014");
    assert_eq!(first(&c, "select 1").await, "1");
}

#[tokio::test]
async fn cancel_inside_transaction_keeps_session_usable() {
    let Some(env) = setup("in_tx").await else {
        return;
    };
    let c = Arc::new(env.client().await);
    let token = c.cancel_token();
    c.batch_execute("begin").await.unwrap();
    c.batch_execute("create temp table k (n int)")
        .await
        .unwrap();
    for _ in 0..2 {
        let q = {
            let c = c.clone();
            tokio::spawn(async move { c.batch_execute("select pg_sleep(30)").await })
        };
        env.wait_sleeping().await;
        token.cancel_query(NoTls).await.expect("send the cancel");
        let r = tokio::time::timeout(Duration::from_secs(2), q)
            .await
            .expect("the query must end within 2 s of the cancel")
            .unwrap();
        assert_eq!(code(&r.expect_err("cancelled")), "57014");
        // The transaction failed; the client rolls it back and goes on on the same proxy session.
        let e = c.batch_execute("select 1").await.expect_err("aborted");
        assert_eq!(code(&e), "25P02");
        c.batch_execute("rollback").await.unwrap();
        assert_eq!(first(&c, "select 1").await, "1");
        c.batch_execute("begin").await.unwrap();
    }
    c.batch_execute("rollback").await.unwrap();
}

/// A flood of cancel requests with wrong keys opens no pooled connection and cancels nothing. PostgreSQL's own
/// cancel-request processes never show in `pg_stat_activity` as client backends, so this cannot see the bound on
/// cancel connections in progress (the unit test `cancels_in_progress_are_bounded` covers it); what it shows is that
/// no bogus cancel makes the proxy open a server connection through a pool.
#[tokio::test]
async fn cancel_flood_opens_no_pooled_connection() {
    let Some(env) = setup_with(
        "flood",
        Setup {
            permits: PERMITS,
            ..Setup::default()
        },
    )
    .await
    else {
        return;
    };
    // One superuser connection for every count and wait: one that came and went would change the count.
    let admin = admin_client(&env.pg, "postgres").await;
    let count = || async {
        admin
            .query_one(
                "select count(*) from pg_stat_activity where backend_type = 'client backend'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    let c = Arc::new(env.client().await);
    assert_eq!(first(&c, "select 1").await, "1");

    // A normal query runs while the flood goes on; half the flood guesses keys for its client's pid.
    let mut raw = RawClient::connect(env.proxy.port, &env.name, &env.name, &env.pw)
        .await
        .unwrap();
    let pid = raw.backend_key.0;
    raw.send_query("select pg_sleep(2)").await;
    env.wait_sleeping_on(&admin).await;
    let before = count().await;
    let port = env.proxy.port;
    let flood: Vec<_> = (0..200)
        .map(|i: i32| {
            tokio::spawn(async move {
                let key = (i as u32).wrapping_mul(2_654_435_761).to_be_bytes();
                let target = if i % 2 == 0 { pid } else { i + 1 };
                raw_cancel(port, target, &key).await;
            })
        })
        .collect();
    let mut peak = before;
    for f in flood {
        f.await.unwrap();
        peak = peak.max(count().await);
    }
    assert!(
        peak <= before,
        "bogus cancels must open no pooled connection: {before} before, up to {peak} during"
    );
    let replies = tokio::time::timeout(Duration::from_secs(10), raw.until_ready())
        .await
        .expect("the normal query finishes");
    assert!(
        replies.iter().all(|m| m.tag != b'E'),
        "a bogus cancel must not cancel anything"
    );
    assert_eq!(first(&c, "select 1").await, "1");
    assert_eq!(first(&env.client().await, "select 2").await, "2");
    assert!(count().await <= before);
}

#[tokio::test]
async fn cancel_with_a_protocol_3_2_key() {
    let Some(env) = setup("v32").await else {
        return;
    };
    let mut c = RawClient::connect_with(
        env.proxy.port,
        PROTOCOL_3_2,
        &[("user", &env.name), ("database", &env.name)],
        &env.pw,
    )
    .await
    .unwrap();
    let (pid, key) = c.backend_key.clone();
    assert_eq!(key.len(), 32);
    c.send_query("select pg_sleep(30)").await;
    env.wait_sleeping().await;
    // Only part of the key, or the right length with one bit wrong, does nothing.
    raw_cancel(env.proxy.port, pid, &key[..4]).await;
    let mut wrong = key.clone();
    wrong[31] ^= 1;
    raw_cancel(env.proxy.port, pid, &wrong).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    raw_cancel(env.proxy.port, pid, &key).await;
    let replies = tokio::time::timeout(Duration::from_secs(2), c.until_ready())
        .await
        .expect("the query must end within 2 s of the cancel");
    let err = replies.iter().find(|m| m.tag == b'E').expect("an error");
    assert_eq!(error_fields(err).0, "57014");
    assert_eq!(c.query("select 1").await.last().unwrap().tag, b'Z');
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

#[tokio::test]
async fn cancel_after_ssl_request() {
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    if test_pg().is_none() {
        skipped("ARCO_TEST_PG is not set");
        return;
    }
    let dir = TempDir::new("arco-proxy-tls");
    let ca = make_certs(dir.path());
    let node = format!(
        "[node.tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\nrequired = false\n",
        dir.path().join("cert.pem").display(),
        dir.path().join("key.pem").display()
    );
    let Some(env) = setup_with(
        "ssl",
        Setup {
            node: &node,
            dir: Some(dir),
            ..Setup::default()
        },
    )
    .await
    else {
        return;
    };
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca)).unwrap();
    let tls = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    // The query runs on a plaintext session; its cancel comes over TLS.
    let mut raw = RawClient::connect(env.proxy.port, &env.name, &env.name, &env.pw)
        .await
        .unwrap();
    let (pid, key) = raw.backend_key.clone();
    raw.send_query("select pg_sleep(30)").await;
    env.wait_sleeping().await;

    let mut tcp = TcpStream::connect(("127.0.0.1", env.proxy.port))
        .await
        .unwrap();
    tcp.write_all(&SSL_REQUEST).await.unwrap();
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[0], b'S');
    let stream = TlsConnector::from(tls)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("TLS handshake with the proxy");
    send_and_wait_close(stream, &cancel_packet(pid, &key)).await;

    let replies = tokio::time::timeout(Duration::from_secs(2), raw.until_ready())
        .await
        .expect("the query must end within 2 s of the cancel");
    let err = replies.iter().find(|m| m.tag == b'E').expect("an error");
    assert_eq!(error_fields(err).0, "57014");
}

#[tokio::test]
async fn cancel_reaches_a_tls_upstream() {
    let Some(pg) = test_pg_tls() else {
        skipped("ARCO_TEST_PG_TLS is not set");
        return;
    };
    let Some(env) = setup_with(
        "tls_up",
        Setup {
            pg: Some(pg),
            ..Setup::default()
        },
    )
    .await
    else {
        return;
    };
    let c = env.client().await;
    let token = c.cancel_token();
    let q = tokio::spawn(async move { c.batch_execute("select pg_sleep(30)").await });
    env.wait_sleeping().await;
    token.cancel_query(NoTls).await.expect("send the cancel");
    let r = tokio::time::timeout(Duration::from_secs(2), q)
        .await
        .expect("the query must end within 2 s of the cancel")
        .unwrap();
    assert_eq!(code(&r.expect_err("cancelled")), "57014");
}

/// The connection of a cancel is encrypted if the one it is for is: the key it carries is a secret.
#[tokio::test]
async fn a_cancel_is_encrypted_as_its_connection() {
    for pg in [plain_pg(), test_pg_tls()] {
        let Some(pg) = pg else {
            skipped("ARCO_TEST_PG or ARCO_TEST_PG_TLS is not set");
            continue;
        };
        let relay = Relay::start(&pg).await;
        let permit = GATE.acquire().await.unwrap();
        let name = "t13_cancel_relay";
        let pw = create_tenant(&pg, name).await;
        let toml = relay.pg().upstream("main", 1) + &pool(name, &pw);
        let env = Env {
            proxy: spawn_proxy(Path::new(BIN), &toml).await,
            pg,
            name: name.into(),
            pw,
            _permit: permit,
            _dir: None,
        };
        let mut c = RawClient::connect(env.proxy.port, name, name, &env.pw)
            .await
            .unwrap();
        c.send_query("select pg_sleep(30)").await;
        env.wait_sleeping().await;
        assert_eq!(relay.starts().len(), 1);
        let (pid, key) = c.backend_key.clone();
        raw_cancel(env.proxy.port, pid, &key).await;
        let replies = tokio::time::timeout(Duration::from_secs(5), c.until_ready()).await;
        let replies = replies.expect("cancelled");
        let error = replies.iter().find(|m| m.tag == b'E').expect("an error");
        assert_eq!(error_fields(error).0, "57014");

        let starts = relay.starts();
        assert_eq!(starts.len(), 2, "the query and its cancel");
        for start in &starts {
            // The request for TLS, and then a TLS handshake record.
            let encrypted = start[..8] == SSL_REQUEST && start[8] == 0x16;
            assert_eq!(encrypted, env.pg.tls != UpstreamTls::Disable, "{start:?}");
        }
    }
}

/// A scripted PostgreSQL for the release-ordering tests: trust login; `BEGIN`, `ROLLBACK` and any other query answer
/// at once, except `HOLD`, which answers `57014` once a CancelRequest has arrived. A CancelRequest connection is kept
/// open for [`CANCEL_HOLD`] before the server closes it, as a slow server would while it processes the request. Every
/// event is recorded in order, as `cancel open`, `cancel closed` or `<connection number>: <query>`.
mod fake {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    use arco_proxy_core::protocol::{read_message, write_message};

    pub const CANCEL_HOLD: Duration = Duration::from_millis(700);
    const CANCEL_REQUEST: u32 = 80_877_102;

    #[derive(Clone, Default)]
    pub struct Events(Arc<Mutex<Vec<String>>>);

    impl Events {
        fn push(&self, e: String) {
            self.0.lock().unwrap().push(e);
        }

        pub fn all(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }

        /// Index of the first event that ends with `suffix`, waiting up to 10 s for it.
        pub async fn wait_for(&self, suffix: &str) -> usize {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(i) = self.all().iter().position(|e| e.ends_with(suffix)) {
                    return i;
                }
                assert!(
                    Instant::now() < deadline,
                    "no event {suffix:?}: {:?}",
                    self.all()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// Starts the server on a free port of 127.0.0.1; returns the port and the event log.
    pub async fn start() -> (u16, Events) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let events = Events::default();
        let cancelled = Arc::new(Notify::new());
        let log = events.clone();
        tokio::spawn(async move {
            let mut n = 0;
            while let Ok((s, _)) = listener.accept().await {
                n += 1;
                tokio::spawn(serve(s, n, log.clone(), cancelled.clone()));
            }
        });
        (port, events)
    }

    fn frame(out: &mut BytesMut, tag: u8, payload: &[u8]) {
        write_message(out, tag, payload);
    }

    fn cstr(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    async fn serve(mut s: TcpStream, n: i32, events: Events, cancelled: Arc<Notify>) {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize - 4];
        s.read_exact(&mut body).await.unwrap();
        if u32::from_be_bytes(body[..4].try_into().unwrap()) == CANCEL_REQUEST {
            events.push("cancel open".into());
            cancelled.notify_one();
            tokio::time::sleep(CANCEL_HOLD).await;
            events.push("cancel closed".into());
            return;
        }
        let mut out = BytesMut::new();
        frame(&mut out, b'R', &0i32.to_be_bytes());
        for (k, v) in [
            ("server_version", "16.0"),
            ("client_encoding", "UTF8"),
            ("standard_conforming_strings", "on"),
        ] {
            let mut p = cstr(k);
            p.extend_from_slice(&cstr(v));
            frame(&mut out, b'S', &p);
        }
        let mut key = n.to_be_bytes().to_vec();
        key.extend_from_slice(&[7; 4]);
        frame(&mut out, b'K', &key);
        frame(&mut out, b'Z', b"I");
        s.write_all(&out).await.unwrap();

        let mut status = b'I';
        let mut buf = BytesMut::new();
        while let Ok(m) = read_message(&mut s, &mut buf).await {
            if m.tag != b'Q' {
                if m.tag == b'X' {
                    break;
                }
                continue;
            }
            let sql = String::from_utf8_lossy(&m.payload[..m.payload.len() - 1]).into_owned();
            events.push(format!("{n}: {sql}"));
            let mut out = BytesMut::new();
            match sql.as_str() {
                "BEGIN" => {
                    status = b'T';
                    frame(&mut out, b'C', &cstr("BEGIN"));
                }
                "ROLLBACK" => {
                    status = b'I';
                    frame(&mut out, b'C', &cstr("ROLLBACK"));
                }
                "HOLD" => {
                    cancelled.notified().await;
                    let mut p = Vec::new();
                    for f in [
                        "SERROR",
                        "VERROR",
                        "C57014",
                        "Mcanceling statement due to user request",
                    ] {
                        p.extend_from_slice(&cstr(f));
                    }
                    p.push(0);
                    frame(&mut out, b'E', &p);
                    if status == b'T' {
                        status = b'E';
                    }
                }
                _ => frame(&mut out, b'C', &cstr("SELECT 0")),
            }
            frame(&mut out, b'Z', &[status]);
            if s.write_all(&out).await.is_err() {
                break;
            }
        }
    }
}

/// Starts a proxy with one pool of size 1 on the scripted server; returns it and the event log.
async fn fake_setup() -> (TestProxy, fake::Events) {
    let (port, events) = fake::start().await;
    let toml = format!(
        "{}\n[[pools]]\nupstream = \"main\"\ndatabase = \"d\"\nuser = \"u\"\npassword = {{ value = \"pw\" }}\npool_size = 1\n",
        TestPg::new("127.0.0.1", port, UpstreamTls::Disable).upstream("main", 2)
    );
    (spawn_proxy(Path::new(BIN), &toml).await, events)
}

/// Sends `c`'s own cancel through the proxy in the background (the proxy keeps the cancel socket until the server
/// has closed its side).
fn cancel_in_background(port: u16, c: &RawClient) -> tokio::task::JoinHandle<()> {
    let (pid, key) = c.backend_key.clone();
    tokio::spawn(async move { raw_cancel(port, pid, &key).await })
}

/// At the end of a transaction the connection goes back to the pool only once the client's cancel in flight has been
/// processed by the server; the next client, already waiting, gets it after that, not before.
#[tokio::test]
async fn release_waits_for_cancels_in_flight() {
    let (proxy, events) = fake_setup().await;
    let mut a = RawClient::connect(proxy.port, "u", "d", "pw")
        .await
        .unwrap();
    let mut b = RawClient::connect(proxy.port, "u", "d", "pw")
        .await
        .unwrap();
    a.send_query("HOLD").await;
    events.wait_for(": HOLD").await;
    // B queues for the only server connection, which A holds.
    b.send_query("select b").await;
    let cancel = cancel_in_background(proxy.port, &a);
    let replies = a.until_ready().await;
    assert_eq!(
        error_fields(replies.iter().find(|m| m.tag == b'E').unwrap()).0,
        "57014"
    );
    assert_eq!(&replies.last().unwrap().payload[..], b"I");

    let replies = tokio::time::timeout(Duration::from_secs(10), b.until_ready())
        .await
        .expect("B gets the connection");
    assert!(replies.iter().all(|m| m.tag != b'E'), "{replies:?}");
    let closed = events.wait_for("cancel closed").await;
    let b_query = events.wait_for(": select b").await;
    let all = events.all();
    assert!(
        closed < b_query,
        "released before the cancel settled: {all:?}"
    );
    assert_eq!(
        all[b_query].split(':').next(),
        all[events.wait_for(": HOLD").await].split(':').next(),
        "the same server connection, put back rather than closed: {all:?}"
    );
    cancel.await.unwrap();
}

/// A client that leaves inside a transaction with a cancel in flight: the ROLLBACK and the hand-over to the next
/// client both wait until the server has processed the cancel.
#[tokio::test]
async fn end_waits_for_cancels_in_flight() {
    let (proxy, events) = fake_setup().await;
    let mut a = RawClient::connect(proxy.port, "u", "d", "pw")
        .await
        .unwrap();
    let mut b = RawClient::connect(proxy.port, "u", "d", "pw")
        .await
        .unwrap();
    assert_eq!(&a.query("BEGIN").await.last().unwrap().payload[..], b"T");
    a.send_query("HOLD").await;
    events.wait_for(": HOLD").await;
    let cancel = cancel_in_background(proxy.port, &a);
    let replies = a.until_ready().await;
    assert_eq!(
        error_fields(replies.iter().find(|m| m.tag == b'E').unwrap()).0,
        "57014"
    );
    assert_eq!(&replies.last().unwrap().payload[..], b"E");
    b.send_query("select b").await;
    // A leaves while the server still works on its cancel.
    a.send(b'X', &[]).await;
    drop(a);

    let replies = tokio::time::timeout(Duration::from_secs(10), b.until_ready())
        .await
        .expect("B gets the connection");
    assert!(replies.iter().all(|m| m.tag != b'E'), "{replies:?}");
    let closed = events.wait_for("cancel closed").await;
    let rollback = events.wait_for(": ROLLBACK").await;
    let b_query = events.wait_for(": select b").await;
    let all = events.all();
    assert!(
        closed < rollback && rollback < b_query,
        "the connection was used before the cancel settled: {all:?}"
    );
    cancel.await.unwrap();
}
