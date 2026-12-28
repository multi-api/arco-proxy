//! Helpers shared by the integration tests: locate the throwaway PostgreSQL, create tenants in it and run the proxy
//! binary.
#![forbid(unsafe_code)]

pub mod http;
pub mod raw;
pub mod relay;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rand::Rng;
use tokio_postgres::{Client, NoTls};

pub use raw::FrozenClient;

const SUPERUSER: &str = "postgres";
const SUPERUSER_PASSWORD: &str = "adminpw";

/// How the proxy connects to a [`TestPg`]: the setting `tls` of an upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamTls {
    Disable,
    /// Encrypted, without a look at the certificate.
    Require,
    /// `verify-full`, with [`TEST_CA`] as `ca_file`.
    VerifyFull,
}

/// The certificate of the CA that `scripts/test-pg.sh up` makes for the server with TLS.
pub const TEST_CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.test-certs/ca.crt");

/// A PostgreSQL, throwaway (`scripts/test-pg.sh`) or not there at all, and how the proxy is to connect to it. The tests'
/// own connections to it are never encrypted.
#[derive(Debug, Clone)]
pub struct TestPg {
    pub host: String,
    pub port: u16,
    pub tls: UpstreamTls,
    /// See [`other_pg`].
    aside: bool,
}

impl TestPg {
    pub fn new(host: &str, port: u16, tls: UpstreamTls) -> Self {
        Self {
            host: host.into(),
            port,
            tls,
            aside: false,
        }
    }

    /// An address where nothing listens.
    pub fn nowhere() -> Self {
        Self::new("127.0.0.1", 1, UpstreamTls::Disable)
    }

    /// The section `[upstreams.<name>]` of a proxy configuration. Every suite takes it from here: that is what
    /// `ARCO_TEST_UPSTREAM_TLS` relies on.
    pub fn upstream(&self, name: &str, upstream_max: usize) -> String {
        self.upstream_with_ca(name, upstream_max, Path::new(TEST_CA))
    }

    /// [`Self::upstream`] with another `ca_file`, which only `verify-full` has.
    pub fn upstream_with_ca(&self, name: &str, upstream_max: usize, ca: &Path) -> String {
        let tls = match self.tls {
            UpstreamTls::Disable => "tls = \"disable\"".to_string(),
            UpstreamTls::Require => "tls = \"require\"".to_string(),
            UpstreamTls::VerifyFull => {
                format!("tls = \"verify-full\"\nca_file = \"{}\"", ca.display())
            }
        };
        let aside = if self.aside { ASIDE } else { "" };
        format!(
            "\n[upstreams.{name}]\n{aside}host = \"{}\"\nport = {}\nupstream_max = {upstream_max}\n{tls}\n",
            self.host, self.port
        )
    }
}

/// Marks the section of an upstream that is deliberately not the one [`test_pg`] chose.
const ASIDE: &str = "# on purpose not the server of ARCO_TEST_UPSTREAM_TLS\n";

/// Every suite learns here whether it has a server, and skips itself without one: where `ARCO_TEST_REQUIRED` is 1, as in
/// the CI jobs that start one, that is a failure.
fn from_env(var: &str, tls: UpstreamTls) -> Option<TestPg> {
    let address = |value: String| {
        let (host, port) = value.rsplit_once(':')?;
        Some(TestPg::new(host, port.parse().ok()?, tls))
    };
    let pg = std::env::var(var).ok().and_then(address);
    assert!(
        pg.is_some() || !is_one("ARCO_TEST_REQUIRED"),
        "ARCO_TEST_REQUIRED is 1, but {var} is not the host:port of a server"
    );
    pg
}

/// Whether the variable is `1`; it may also be `0`, empty or not set.
fn is_one(var: &str) -> bool {
    match std::env::var(var).as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("" | "0") => false,
        Ok("1") => true,
        _ => panic!("{var} must be 0 or 1"),
    }
}

/// Whether `ARCO_TEST_UPSTREAM_TLS` is `1`: the suites are to run with the proxy connected over TLS.
pub fn upstream_tls_wanted() -> bool {
    is_one("ARCO_TEST_UPSTREAM_TLS")
}

/// The PostgreSQL for the proxy under test: [`test_pg_tls`] if [`upstream_tls_wanted`], which must be there then, else
/// [`plain_pg`]. `None`: there is none, and the test is to be [`skipped`].
pub fn test_pg() -> Option<TestPg> {
    if upstream_tls_wanted() {
        let pg = test_pg_tls();
        return Some(pg.expect("ARCO_TEST_UPSTREAM_TLS=1 needs ARCO_TEST_PG_TLS"));
    }
    plain_pg()
}

/// The test PostgreSQL without TLS, from `ARCO_TEST_PG` (`host:port`), whatever `ARCO_TEST_UPSTREAM_TLS` says.
pub fn plain_pg() -> Option<TestPg> {
    from_env("ARCO_TEST_PG", UpstreamTls::Disable)
}

/// The test PostgreSQL that has TLS enabled with a private CA, from `ARCO_TEST_PG_TLS` (`host:port`).
pub fn test_pg_tls() -> Option<TestPg> {
    from_env("ARCO_TEST_PG_TLS", UpstreamTls::VerifyFull)
}

/// The one that [`test_pg`] is not, for tests that need two servers.
pub fn other_pg() -> Option<TestPg> {
    let other = if upstream_tls_wanted() {
        plain_pg()
    } else {
        test_pg_tls()
    };
    other.map(|pg| TestPg { aside: true, ..pg })
}

/// Fails if `toml` goes past `ARCO_TEST_UPSTREAM_TLS=1`: a suite that kept its own way of writing an upstream would
/// pass without having tested TLS.
fn check_upstreams(toml: &str) {
    if !upstream_tls_wanted() {
        return;
    }
    let is_at = |section: &str, pg: Option<TestPg>| {
        pg.is_some_and(|pg| section.contains(&format!("host = \"{}\"", pg.host)))
    };
    let sections = toml.split("\n[").map(|s| s.trim_start_matches('['));
    for section in sections.filter(|s| s.starts_with("upstreams.")) {
        assert!(
            !is_at(section, plain_pg()) || section.contains(ASIDE),
            "ARCO_TEST_UPSTREAM_TLS=1, but an upstream is the server without TLS:\n[{section}"
        );
        assert!(
            !is_at(section, test_pg_tls()) || !section.contains("tls = \"disable\""),
            "ARCO_TEST_UPSTREAM_TLS=1, but an upstream has TLS disabled:\n[{section}"
        );
    }
}

/// Checks on the server that the connections of `role`, of which there must be one, are encrypted if
/// `ARCO_TEST_UPSTREAM_TLS` is 1 and are not if it is not. `role` is to have none but the proxy's.
pub async fn assert_upstream_encryption(pg: &TestPg, role: &str) {
    let sql =
        "select s.ssl from pg_stat_ssl s join pg_stat_activity a using (pid) where a.usename = $1";
    let rows = admin(pg, "postgres").await.query(sql, &[&role]).await;
    let encrypted: Vec<bool> = rows
        .expect("pg_stat_ssl")
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(!encrypted.is_empty(), "{role} has no connection");
    assert!(
        encrypted.iter().all(|&ssl| ssl == upstream_tls_wanted()),
        "encrypted: {encrypted:?}, ARCO_TEST_UPSTREAM_TLS: {}",
        upstream_tls_wanted()
    );
}

/// Says that the running test skips itself, and why, in the output of the test run even though the test passes: the
/// harness shows what a test writes with `println!` only if it fails.
pub fn skipped(why: &str) {
    use std::io::Write;
    let thread = std::thread::current();
    let test = thread.name().unwrap_or("a test");
    let _ = writeln!(std::io::stderr(), "skipped: {test}: {why}");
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
    stdout: Lines,
    stderr: Lines,
    dir: TempDir,
}

/// The lines of one output of the proxy, collected by a thread of its own for as long as the pipe is open.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Captured>>);

#[derive(Default)]
struct Captured {
    lines: Vec<String>,
    closed: bool,
}

impl Lines {
    fn read(pipe: impl std::io::Read + Send + 'static, echo: bool) -> Self {
        let lines = Self::default();
        let out = lines.clone();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                if echo {
                    eprintln!("{line}");
                }
                out.lock().lines.push(line);
            }
            out.lock().closed = true;
        });
        lines
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Captured> {
        self.0.lock().expect("capture lock")
    }
}

impl TestProxy {
    /// The process id.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// The lines the proxy has printed on stdout (its log) so far.
    pub fn stdout_lines(&self) -> Vec<String> {
        self.stdout.lock().lines.clone()
    }

    /// Waits up to 5 s for a log line that contains every one of `parts`; panics, showing the log, if none comes.
    pub async fn expect_log(&self, parts: &[&str]) -> String {
        self.expect_log_after(0, parts, Duration::from_secs(5))
            .await
    }

    /// [`Self::expect_log`] without the first `seen` lines, and waiting up to `limit`.
    pub async fn expect_log_after(&self, seen: usize, parts: &[&str], limit: Duration) -> String {
        let deadline = Instant::now() + limit;
        loop {
            let lines = self.stdout_lines();
            let mut new = lines.iter().skip(seen);
            if let Some(line) = new.find(|l| parts.iter().all(|p| l.contains(p))) {
                return line.clone();
            }
            assert!(
                Instant::now() < deadline,
                "no line with {parts:?} in {lines:#?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits until the log says that the proxy listens.
    pub async fn until_listening(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut seen = 0;
        loop {
            {
                let captured = self.stdout.lock();
                if captured.lines[seen..]
                    .iter()
                    .any(|l| l.contains("\"event\":\"listening\""))
                {
                    return;
                }
                seen = captured.lines.len();
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "the proxy exited before listening: {status}; stderr: {:?}",
                    self.stderr_lines()
                );
            }
            assert!(
                Instant::now() < deadline,
                "the proxy did not listen on port {} within 20 s",
                self.port
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The lines the proxy has printed on stderr so far.
    pub fn stderr_lines(&self) -> Vec<String> {
        self.stderr.lock().lines.clone()
    }

    /// Waits up to `limit` for the process to exit and for both outputs to be read to their end.
    pub async fn wait_exit(&mut self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if self.has_exited() && self.stdout.lock().closed && self.stderr.lock().closed {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The configuration file the proxy was started with.
    pub fn config_path(&self) -> PathBuf {
        config_path(&self.dir)
    }

    /// Replaces the configuration file by rename. As in [`spawn_proxy`], `toml` must not set `node.listen`: it stays.
    pub fn rewrite_config(&self, toml: &str) {
        let new = self.dir.path().join("new.toml");
        std::fs::write(&new, with_listen(toml, self.port)).expect("write config");
        std::fs::rename(&new, self.config_path()).expect("replace config");
    }

    /// Sends the signal `name` (`HUP`, `TERM`...) to the proxy.
    pub fn signal(&self, name: &str) {
        let sent = Command::new("kill")
            .args(["-s", name, &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(sent.success(), "kill -s {name}");
    }

    /// The exit code of the process: `None` while it runs, or if a signal ended it.
    pub fn exit_code(&mut self) -> Option<i32> {
        self.child.try_wait().ok().flatten()?.code()
    }

    /// Process id of the proxy.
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

fn config_path(dir: &TempDir) -> PathBuf {
    dir.path().join("arco-proxy.toml")
}

/// `toml` with `node.listen` set to `port` of 127.0.0.1.
fn with_listen(toml: &str, port: u16) -> String {
    check_upstreams(toml);
    let listen = format!("listen = \"127.0.0.1:{port}\"\n");
    if toml.contains("[node]\n") {
        toml.replacen("[node]\n", &format!("[node]\n{listen}"), 1)
    } else {
        format!("[node]\n{listen}\n{toml}")
    }
}

/// A port of 127.0.0.1 that nothing listens on, never the same twice in one process. It is below the range from which
/// the system takes the ports of outgoing connections (32768 and up on Linux): otherwise one of those, or another test,
/// could take it before whoever is to listen there does.
pub fn free_port() -> u16 {
    static NEXT: OnceLock<AtomicU16> = OnceLock::new();
    let next = NEXT.get_or_init(|| AtomicU16::new(rand::rng().random_range(0..FREE_PORTS)));
    for _ in 0..FREE_PORTS {
        let port = 12_000 + next.fetch_add(1, Ordering::Relaxed) % FREE_PORTS;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port");
}

/// How many ports [`free_port`] chooses from. 65,536 is a multiple of it, so that the counter can wrap.
const FREE_PORTS: u16 = 16_384;

/// Starts the proxy binary `bin` (pass `env!("CARGO_BIN_EXE_arco-proxy")`) with `toml` as its configuration, on a free
/// port of 127.0.0.1 (`node.listen` is set here; `toml` must not set it), and waits until the proxy logs the event
/// `listening`. Readiness is read from its log rather than probed with a connection, so no extra client ever counts
/// against `max_clients`. Set `ARCO_TEST_PROXY_LOG=1` to see the proxy's output.
pub async fn spawn_proxy(bin: &Path, toml: &str) -> TestProxy {
    spawn_proxy_with_env(bin, toml, &[]).await
}

/// [`spawn_proxy`] with `env` added to the proxy's environment.
pub async fn spawn_proxy_with_env(bin: &Path, toml: &str, env: &[(&str, &str)]) -> TestProxy {
    let mut proxy = launch_proxy(bin, toml, env);
    proxy.until_listening().await;
    proxy
}

/// [`spawn_proxy_with_env`] without waiting for the proxy to listen, for a start that is held up or fails.
pub fn launch_proxy(bin: &Path, toml: &str, env: &[(&str, &str)]) -> TestProxy {
    let port = free_port();
    let dir = TempDir::new("arco-proxy-test");
    let config = config_path(&dir);
    std::fs::write(&config, with_listen(toml, port)).expect("write config");

    let echo = std::env::var_os("ARCO_TEST_PROXY_LOG").is_some();
    let mut child = Command::new(bin)
        .arg("--config")
        .arg(&config)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the proxy binary");

    // Both pipes are drained for the life of the process: a full one would stall its writer.
    let stdout = Lines::read(child.stdout.take().expect("piped stdout"), echo);
    let stderr = Lines::read(child.stderr.take().expect("piped stderr"), echo);
    TestProxy {
        port,
        child,
        stdout,
        stderr,
        dir,
    }
}

/// Strictly parses one log line: a flat JSON object whose values are strings, integers or booleans. Returns the
/// members in order, strings unescaped and the other values as written; `None` if the line is anything else.
pub fn parse_log_line(line: &str) -> Option<Vec<(String, String)>> {
    fn string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
        if chars.next()? != '"' {
            return None;
        }
        let mut s = String::new();
        loop {
            match chars.next()? {
                '"' => return Some(s),
                '\\' => match chars.next()? {
                    c @ ('"' | '\\' | '/') => s.push(c),
                    'n' => s.push('\n'),
                    'r' => s.push('\r'),
                    't' => s.push('\t'),
                    'u' => {
                        let hex: String = (0..4).map(|_| chars.next()).collect::<Option<_>>()?;
                        s.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                    }
                    _ => return None,
                },
                c if c < ' ' => return None,
                c => s.push(c),
            }
        }
    }
    let mut chars = line.chars().peekable();
    let mut members = Vec::new();
    if chars.next()? != '{' {
        return None;
    }
    loop {
        let key = string(&mut chars)?;
        if chars.next()? != ':' {
            return None;
        }
        let value = if chars.peek() == Some(&'"') {
            string(&mut chars)?
        } else {
            let mut raw = String::new();
            while let Some(c) = chars.next_if(|c| !matches!(c, ',' | '}')) {
                raw.push(c);
            }
            if !(raw == "true" || raw == "false" || raw.parse::<i128>().is_ok()) {
                return None;
            }
            raw
        };
        members.push((key, value));
        match chars.next()? {
            ',' => {}
            '}' => return chars.next().is_none().then_some(members),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs itself again for each setting: the environment of this process is shared by all its tests.
    #[test]
    fn a_missing_server_fails_where_it_is_required() {
        const AGAIN: &str = "ARCO_TEST_REQUIRED_AGAIN";
        match std::env::var(AGAIN).as_deref() {
            Ok("plain") => return assert!(plain_pg().is_none()),
            Ok("tls") => return assert!(test_pg_tls().is_none()),
            _ => {}
        }
        for server in ["plain", "tls"] {
            for (address, required, passes) in [
                (None, None, true),
                (None, Some("0"), true),
                (None, Some("1"), false),
                // Not an address, so no server either.
                (Some("arco-test-pg"), Some("1"), false),
            ] {
                let mut test = Command::new(std::env::current_exe().unwrap());
                test.args(["tests::a_missing_server_fails_where_it_is_required"])
                    .args(["--exact", "--nocapture"])
                    .env(AGAIN, server);
                let set = [
                    ("ARCO_TEST_PG", address),
                    ("ARCO_TEST_PG_TLS", address),
                    ("ARCO_TEST_REQUIRED", required),
                ];
                for (name, value) in set {
                    match value {
                        Some(value) => test.env(name, value),
                        None => test.env_remove(name),
                    };
                }
                let out = test.output().unwrap();
                let err = String::from_utf8_lossy(&out.stderr);
                let case = format!("{server}, {address:?}, required {required:?}: {err}");
                assert_eq!(out.status.success(), passes, "{case}");
                assert_eq!(err.contains("ARCO_TEST_REQUIRED is 1"), !passes, "{case}");
            }
        }
    }
}
