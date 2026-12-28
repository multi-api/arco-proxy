//! What the proxy does when a pooled server connection dies or is closed, through the real binary. The tests on a
//! real server need the throwaway PostgreSQL (`scripts/test-pg.sh up`) and skip when `ARCO_TEST_PG` is unset.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;

use arco_proxy_core::protocol::{read_message, write_message};
use test_support::raw::{RawClient, tags, values};
use test_support::{TestPg, admin_client, create_tenant, spawn_proxy, superuser_password, test_pg};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");

/// `upstream_restart_recovers` takes every permit: no other test may use the server while it restarts.
const PERMITS: u32 = 6;
static GATE: Semaphore = Semaphore::const_new(PERMITS as usize);

/// A configuration with one pool of size 1 for the role and database `name`.
fn config(node: &str, port: u16, host: &str, tls: &str, name: &str, pw: &str) -> String {
    format!(
        "[node]\n{node}\n\n[upstreams.main]\nhost = \"{host}\"\nport = {port}\nupstream_max = 1\ntls = \"{tls}\"\n\n\
         [[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{pw}\" }}\n\
         pool_size = 1\n"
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
        println!("skipped: ARCO_TEST_PG is not set");
        return;
    };
    let _permit = GATE.acquire().await.unwrap();
    let name = "fa_killed";
    let pw = create_tenant(&pg, name).await;
    let proxy = spawn_proxy(
        Path::new(BIN),
        &config("", pg.port, &pg.host, "disable", name, &pw),
    )
    .await;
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

/// Restarts the container `arco-test-pg`, so it runs only when asked to, where the `docker` command works and nothing
/// else uses that server.
#[tokio::test]
async fn upstream_restart_recovers() {
    let Some(pg) = test_pg() else {
        println!("skipped: ARCO_TEST_PG is not set");
        return;
    };
    if std::env::var("ARCO_TEST_CAN_RESTART").as_deref() != Ok("1") {
        println!("skipped: ARCO_TEST_CAN_RESTART is not 1");
        return;
    }
    let _all = GATE.acquire_many(PERMITS).await.unwrap();
    let name = "fa_restart";
    let pw = create_tenant(&pg, name).await;
    let proxy = spawn_proxy(
        Path::new(BIN),
        &config("", pg.port, &pg.host, "disable", name, &pw),
    )
    .await;
    let mut c = RawClient::connect(proxy.port, name, name, &pw)
        .await
        .expect("log in through the proxy");
    backend_pid(&mut c).await;

    let status = std::process::Command::new("docker")
        .args(["restart", "arco-test-pg"])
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
        let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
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
        let mode = if tls { "require" } else { "disable" };
        let node = "server_idle_timeout = \"1s\"";
        let proxy = spawn_proxy(
            Path::new(BIN),
            &config(node, port, "localhost", mode, "d", "pw"),
        )
        .await;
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
