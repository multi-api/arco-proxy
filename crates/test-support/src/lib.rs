//! Helpers shared by the integration tests: locate the throwaway PostgreSQL, create tenants in it and run the proxy
//! binary.
#![forbid(unsafe_code)]

pub mod raw;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rand::Rng;
use tokio_postgres::{Client, NoTls};

pub use raw::FrozenClient;

const SUPERUSER: &str = "postgres";
const SUPERUSER_PASSWORD: &str = "adminpw";

/// Address of the throwaway PostgreSQL started by `scripts/test-pg.sh`.
#[derive(Debug, Clone)]
pub struct TestPg {
    pub host: String,
    pub port: u16,
}

fn from_env(var: &str) -> Option<TestPg> {
    let value = std::env::var(var).ok()?;
    let (host, port) = value.rsplit_once(':')?;
    Some(TestPg {
        host: host.to_string(),
        port: port.parse().ok()?,
    })
}

/// The plain (no TLS) test PostgreSQL, from `ARCO_TEST_PG` (`host:port`). `None` when unset.
pub fn test_pg() -> Option<TestPg> {
    from_env("ARCO_TEST_PG")
}

/// The test PostgreSQL that has TLS enabled with a private CA, from `ARCO_TEST_PG_TLS` (`host:port`).
pub fn test_pg_tls() -> Option<TestPg> {
    from_env("ARCO_TEST_PG_TLS")
}

/// Superuser password of the test PostgreSQL servers.
pub fn superuser_password() -> &'static str {
    SUPERUSER_PASSWORD
}

/// A superuser connection straight to the test PostgreSQL (not through the proxy), on database `dbname`.
pub async fn admin_client(pg: &TestPg, dbname: &str) -> Client {
    admin(pg, dbname).await
}

async fn admin(pg: &TestPg, dbname: &str) -> Client {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(&pg.host)
        .port(pg.port)
        .user(SUPERUSER)
        .password(SUPERUSER_PASSWORD)
        .dbname(dbname);
    let (client, conn) = cfg.connect(NoTls).await.expect("connect as superuser");
    tokio::spawn(conn);
    client
}

/// Creates role and database `name` (dropping any earlier ones, so it can run again), table
/// `t(id serial, who text, n int)` with 1000 rows `who = name`, revokes CONNECT from public. Returns the password.
pub async fn create_tenant(pg: &TestPg, name: &str) -> String {
    create(pg, name, false).await
}

/// Like [`create_tenant`] but the role's password is stored as an MD5 hash, so the server asks for MD5 authentication.
pub async fn create_tenant_md5(pg: &TestPg, name: &str) -> String {
    create(pg, name, true).await
}

async fn create(pg: &TestPg, name: &str, md5: bool) -> String {
    assert!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "tenant name must match [a-z0-9_]+"
    );
    let password: String = rand::rng()
        .sample_iter(rand::distr::Alphanumeric)
        .take(24)
        .map(char::from)
        .collect();
    let db = admin(pg, "postgres").await;
    let encryption = if md5 { "md5" } else { "scram-sha-256" };
    for sql in [
        format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
        format!("DROP ROLE IF EXISTS {name}"),
        format!("SET password_encryption = '{encryption}'"),
        format!("CREATE ROLE {name} LOGIN PASSWORD '{password}'"),
        format!("CREATE DATABASE {name} OWNER {name}"),
        format!("REVOKE CONNECT ON DATABASE {name} FROM PUBLIC"),
    ] {
        db.batch_execute(&sql)
            .await
            .expect("create role and database");
    }
    let tenant = admin(pg, name).await;
    tenant
        .batch_execute(&format!(
            "CREATE TABLE t (id serial, who text, n int);
             INSERT INTO t (who, n) SELECT '{name}', g FROM generate_series(1, 1000) g;
             ALTER TABLE t OWNER TO {name};"
        ))
        .await
        .expect("create table");
    password
}

/// A directory under the system temp dir, removed with its contents on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let suffix: String = rand::rng()
            .sample_iter(rand::distr::Alphanumeric)
            .take(12)
            .map(char::from)
            .collect();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{suffix}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A running proxy process. Killed on drop.
pub struct TestProxy {
    pub port: u16,
    child: Child,
    _dir: TempDir,
}

impl TestProxy {
    /// Process id of the proxy, to send it signals.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether the process has exited.
    pub fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }
}

impl Drop for TestProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the proxy binary `bin` (pass `env!("CARGO_BIN_EXE_arco-proxy")`) with `toml` as its configuration, on a free
/// port of 127.0.0.1 (`node.listen` is set here; `toml` must not set it), and waits until the proxy reports that it
/// listens. Readiness is read from its stderr rather than probed with a connection, so no extra client ever counts
/// against `max_clients`. Set `ARCO_TEST_PROXY_LOG=1` to see the proxy's output.
pub async fn spawn_proxy(bin: &Path, toml: &str) -> TestProxy {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("pick a free port")
        .port();
    let listen = format!("listen = \"127.0.0.1:{port}\"\n");
    let toml = if toml.contains("[node]\n") {
        toml.replacen("[node]\n", &format!("[node]\n{listen}"), 1)
    } else {
        format!("[node]\n{listen}\n{toml}")
    };
    let dir = TempDir::new("arco-proxy-test");
    let config = dir.path().join("arco-proxy.toml");
    std::fs::write(&config, toml).expect("write config");

    let log = std::env::var_os("ARCO_TEST_PROXY_LOG").is_some();
    let mut child = Command::new(bin)
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(if log { Stdio::inherit() } else { Stdio::null() })
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the proxy binary");

    // Drains stderr for the life of the process (a full pipe would block the proxy) and reports the listen line.
    let stderr = child.stderr.take().expect("piped stderr");
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if line.contains("listening on") {
                let _ = ready_tx.send(());
            }
            if log {
                eprintln!("{line}");
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if ready_rx.try_recv().is_ok() {
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("the proxy exited before listening: {status}");
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the proxy did not listen on port {port} within 20 s");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    TestProxy {
        port,
        child,
        _dir: dir,
    }
}
