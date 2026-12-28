//! Reload on SIGHUP and the drain on SIGTERM, through the real binary and a real PostgreSQL. Skips when `ARCO_TEST_PG`
//! is unset (`scripts/test-pg.sh up`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, SemaphorePermit, watch};
use tokio_postgres::Client;

use test_support::raw::{Frame, RawClient, error_fields, query, tags, values};
use test_support::{
    TEST_CA, TempDir, TestPg, TestProxy, admin_client, assert_upstream_encryption, create_tenant,
    launch_proxy, other_pg, skipped, spawn_proxy, test_pg, test_pg_tls,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const SHUTTING_DOWN: &str = "terminating connection because the proxy is shutting down";
const POOL_REMOVED: &str =
    "terminating connection because the proxy no longer serves this database";
/// "At once", with room for a busy machine; far below every timeout that could end the same wait.
const SOON: Duration = Duration::from_secs(5);
/// For a reload, which may have many passwords to derive.
const RELOADED: Duration = Duration::from_secs(15);

/// The test PostgreSQL allows 60 connections: at most four tests at once.
static GATE: Semaphore = Semaphore::const_new(4);

/// A role and database of the same name, and the pool for it.
#[derive(Clone)]
struct Tenant {
    name: String,
    pw: String,
    size: usize,
    /// `max_clients` of the pool.
    clients: Option<usize>,
    upstream: &'static str,
}

impl Tenant {
    fn limited(&self, clients: usize) -> Self {
        Self {
            clients: Some(clients),
            ..self.clone()
        }
    }

    fn sized(&self, size: usize) -> Self {
        Self {
            size,
            ..self.clone()
        }
    }
}

struct Env {
    pg: TestPg,
    /// A superuser connection straight to PostgreSQL.
    admin: Client,
    _permit: SemaphorePermit<'static>,
}

async fn env() -> Option<Env> {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return None;
    };
    let permit = GATE.acquire().await.unwrap();
    let admin = admin_client(&pg, "postgres").await;
    Some(Env {
        pg,
        admin,
        _permit: permit,
    })
}

fn pools(tenants: &[&Tenant]) -> String {
    let pool = |t: &&Tenant| {
        let clients = t.clients.map(|n| format!("max_clients = {n}\n"));
        format!(
            "\n[[pools]]\nupstream = \"{}\"\ndatabase = \"{}\"\nuser = \"{}\"\npassword = {{ value = \"{}\" }}\npool_size = {}\n{}",
            t.upstream,
            t.name,
            t.name,
            t.pw,
            t.size,
            clients.unwrap_or_default()
        )
    };
    tenants.iter().map(pool).collect()
}

impl Env {
    async fn tenant(&self, name: &str) -> Tenant {
        let name = format!("rl_{name}");
        let pw = create_tenant(&self.pg, &name).await;
        Tenant {
            name,
            pw,
            size: 2,
            clients: None,
            upstream: "main",
        }
    }

    /// A configuration with the `[node]` settings `node` and a pool for each tenant.
    fn toml(&self, node: &str, tenants: &[&Tenant]) -> String {
        format!(
            "[node]\n{node}\n{}{}",
            self.pg.upstream("main", 10),
            pools(tenants)
        )
    }

    async fn proxy(&self, node: &str, tenants: &[&Tenant]) -> TestProxy {
        spawn_proxy(Path::new(BIN), &self.toml(node, tenants)).await
    }

    /// Server processes of the tenant.
    async fn backends(&self, t: &Tenant) -> i64 {
        let sql = "select count(*) from pg_stat_activity where usename = $1";
        let row = self.admin.query_one(sql, &[&t.name]).await.unwrap();
        row.get(0)
    }

    async fn until_no_backend(&self, t: &Tenant) {
        let deadline = Instant::now() + SOON;
        while self.backends(t).await > 0 {
            assert!(Instant::now() < deadline, "{} has a backend", t.name);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Rows of `t` whose `n` is `n`, read past the proxy.
    async fn rows(&self, t: &Tenant, n: i32) -> i64 {
        let db = admin_client(&self.pg, &t.name).await;
        let row = db
            .query_one("select count(*) from t where n = $1", &[&n])
            .await
            .unwrap();
        row.get(0)
    }
}

/// Sends SIGHUP and returns the line that says what came of it.
async fn hangup(proxy: &TestProxy) -> String {
    let seen = proxy.stdout_lines().len();
    proxy.signal("HUP");
    let line = &["\"event\":\"config_"];
    proxy.expect_log_after(seen, line, RELOADED).await
}

async fn reload(proxy: &TestProxy, toml: &str) -> String {
    proxy.rewrite_config(toml);
    hangup(proxy).await
}

fn loaded(line: &str, generation: u64) {
    let parts = [
        "\"event\":\"config_loaded\"".to_string(),
        format!("\"generation\":{generation}"),
    ];
    for part in &parts {
        assert!(line.contains(part), "no {part} in {line}");
    }
}

fn has(line: &str, parts: &[&str]) {
    for part in parts {
        assert!(line.contains(part), "no {part} in {line}");
    }
}

async fn try_login(proxy: &TestProxy, t: &Tenant) -> Result<RawClient, String> {
    RawClient::connect(proxy.port, &t.name, &t.name, &t.pw)
        .await
        .map_err(|(sqlstate, _)| sqlstate)
}

async fn login(proxy: &TestProxy, t: &Tenant) -> RawClient {
    try_login(proxy, t).await.expect("log in")
}

/// The first column of the rows of `sql`, which must succeed.
async fn ask(c: &mut RawClient, sql: &str) -> Vec<String> {
    let reply = c.query(sql).await;
    assert!(!tags(&reply).contains('E'), "{sql}: {reply:?}");
    values(&reply)
}

/// The next message is `FATAL 57P01 message`, then the end of the stream.
async fn expect_goodbye(c: &mut RawClient, message: &str) {
    let m = tokio::time::timeout(SOON, c.recv())
        .await
        .expect("told in time");
    assert!(m.payload.starts_with(b"SFATAL\0"), "{m:?}");
    assert_eq!(error_fields(&m), ("57P01".into(), message.into()));
    let end = tokio::time::timeout(SOON, c.try_recv()).await;
    assert!(end.expect("closed in time").is_none());
}

/// Waits for the exit, which must be with code 0. Returns the last line of the log.
async fn exits(mut proxy: TestProxy, limit: Duration) -> String {
    assert!(proxy.wait_exit(limit).await, "still running");
    assert_eq!(proxy.exit_code(), Some(0));
    assert_eq!(proxy.stderr_lines(), Vec::<String>::new());
    proxy.stdout_lines().pop().expect("a log")
}

/// A client of `t` that queries without a pause until the returned function is called, which gives how many queries
/// there were. Any error panics there.
async fn busy_client(proxy: &TestProxy, t: &Tenant) -> impl AsyncFnOnce() -> u32 + use<> {
    let mut c = login(proxy, t).await;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let task = tokio::spawn(async move {
        let mut n = 0;
        while !stopped.load(Ordering::SeqCst) {
            assert_eq!(ask(&mut c, "select 7").await, ["7"]);
            n += 1;
        }
        n
    });
    async move || {
        stop.store(true, Ordering::SeqCst);
        task.await.expect("no error")
    }
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(env) = env().await else { return };
    let a = env.tenant("encrypted").await;
    let proxy = env.proxy("", &[&a]).await;
    ask(&mut login(&proxy, &a).await, "select 1").await;
    assert_upstream_encryption(&env.pg, &a.name).await;
    // Written anew by a reload it is the same.
    let line = reload(&proxy, &env.toml("", &[&a.sized(1)])).await;
    loaded(&line, 2);
    ask(&mut login(&proxy, &a).await, "select 1").await;
    assert_upstream_encryption(&env.pg, &a.name).await;
}

#[tokio::test]
async fn added_pool_accepts_logins() {
    let Some(env) = env().await else { return };
    let (a, b) = (env.tenant("add_a").await, env.tenant("add_b").await);
    let proxy = env.proxy("", &[&a]).await;
    let first = proxy.expect_log(&["\"event\":\"config_loaded\""]).await;
    loaded(&first, 1);
    let mut before = login(&proxy, &a).await;
    assert_eq!(try_login(&proxy, &b).await.err().unwrap(), "28P01");

    let line = reload(&proxy, &env.toml("", &[&a, &b])).await;
    loaded(&line, 2);
    has(&line, &["\"added\":1", "\"removed\":0", "\"changed\":0"]);
    let mut c = login(&proxy, &b).await;
    assert_eq!(ask(&mut c, "select current_user").await, [b.name.as_str()]);
    assert_eq!(
        ask(&mut before, "select current_user").await,
        [a.name.as_str()]
    );
}

/// The old password has no period of grace.
#[tokio::test]
async fn changed_password_is_required_at_once() {
    let Some(env) = env().await else { return };
    let old = env.tenant("password").await;
    let new = Tenant {
        pw: "anotherpw".into(),
        ..old.clone()
    };
    let proxy = env.proxy("", &[&old]).await;
    let mut idle = login(&proxy, &old).await;
    ask(&mut idle, "select 1").await;
    let mut busy = login(&proxy, &old).await;
    ask(&mut busy, "begin").await;
    let pid = ask(&mut busy, "select pg_backend_pid()").await;

    let sql = format!("alter role {} password '{}'", new.name, new.pw);
    env.admin.batch_execute(&sql).await.unwrap();
    let line = reload(&proxy, &env.toml("", &[&new])).await;
    loaded(&line, 2);
    has(&line, &["\"changed\":1"]);
    assert_eq!(try_login(&proxy, &old).await.err().unwrap(), "28P01");
    let mut c = login(&proxy, &new).await;
    ask(&mut c, "select 1").await;

    // Those already logged in go on, one of them in the transaction it had.
    ask(&mut idle, "select 1").await;
    assert_eq!(ask(&mut busy, "select pg_backend_pid()").await, pid);
    ask(&mut busy, "commit").await;
    assert_ne!(ask(&mut busy, "select pg_backend_pid()").await, pid);
    let log = proxy.stdout_lines().join("\n");
    assert!(!log.contains(&old.pw) && !log.contains(&new.pw), "{log}");
}

#[tokio::test]
async fn removed_pool_drains() {
    let Some(env) = env().await else { return };
    let (gone, stays) = (env.tenant("gone").await, env.tenant("stays").await);
    let proxy = env.proxy("", &[&gone, &stays]).await;
    let mut idle = login(&proxy, &gone).await;
    let mut busy = login(&proxy, &gone).await;
    ask(&mut busy, "begin").await;
    ask(&mut busy, "insert into t (n) values (-1)").await;
    let other = busy_client(&proxy, &stays).await;

    let line = reload(&proxy, &env.toml("", &[&stays])).await;
    loaded(&line, 2);
    has(&line, &["\"added\":0", "\"removed\":1", "\"changed\":0"]);
    // An idle client is told at once, without asking.
    expect_goodbye(&mut idle, POOL_REMOVED).await;
    assert_eq!(try_login(&proxy, &gone).await.err().unwrap(), "28P01");
    ask(&mut busy, "insert into t (n) values (-1)").await;
    assert_eq!(tags(&busy.query("commit").await), "CZ");
    expect_goodbye(&mut busy, POOL_REMOVED).await;
    env.until_no_backend(&gone).await;
    assert_eq!(env.rows(&gone, -1).await, 2);
    assert!(other().await > 0);
}

#[tokio::test]
async fn invalid_reload_changes_nothing() {
    let Some(env) = env().await else { return };
    let (a, b) = (env.tenant("inv_a").await, env.tenant("inv_b").await);
    let c = env.tenant("inv_c").await;
    let proxy = env.proxy("", &[&a, &b]).await;
    let (mut ca, mut cb) = (login(&proxy, &a).await, login(&proxy, &b).await);

    // Pool c is added and b is removed in the same file: neither happens.
    let line = reload(&proxy, &env.toml("", &[&a, &c, &a])).await;
    has(
        &line,
        &[
            "\"event\":\"config_rejected\"",
            "\"level\":\"error\"",
            "\"reason\":\"duplicate_pool\"",
            "\"field\":\"pools\"",
            &format!("\"database\":\"{}\"", a.name),
        ],
    );
    let line = reload(&proxy, &env.toml("startup_timeout = \"7ms\"", &[&a])).await;
    has(
        &line,
        &["\"reason\":\"too_small\"", "\"field\":\"startup_timeout\""],
    );
    assert!(!line.contains("7ms"), "{line}");
    ask(&mut ca, "select 1").await;
    ask(&mut cb, "select 1").await;
    login(&proxy, &a).await;
    login(&proxy, &b).await;
    assert_eq!(try_login(&proxy, &c).await.err().unwrap(), "28P01");

    let line = reload(&proxy, &env.toml("", &[&a, &b, &c])).await;
    loaded(&line, 2);
    login(&proxy, &c).await;
    ask(&mut ca, "select 1").await;
    let log = proxy.stdout_lines().join("\n");
    for t in [&a, &b, &c] {
        assert!(!log.contains(&t.pw), "{log}");
    }
}

/// What a reader finds while someone writes the file in place: nothing, or its first part. A reload can never take away
/// every pool, whatever is left of the file.
#[tokio::test]
async fn half_written_file_changes_nothing() {
    let Some(env) = env().await else { return };
    let (a, b) = (env.tenant("half_a").await, env.tenant("half_b").await);
    let proxy = env.proxy("", &[&a, &b]).await;
    let mut c = login(&proxy, &b).await;
    let whole = std::fs::read_to_string(proxy.config_path()).unwrap();

    let node = &whole[..whole.find("\n[upstreams").unwrap()];
    let no_pools = &whole[..whole.find("\n[[pools").unwrap()];
    for (part, reason) in [
        ("", "no_pools"),
        ("# Pools of the shop\n", "no_pools"),
        (node, "no_pools"),
        (no_pools, "no_pools"),
        (&whole[..whole.len() - 15], "syntax"),
    ] {
        std::fs::write(proxy.config_path(), part).unwrap();
        let line = hangup(&proxy).await;
        let reason = format!("\"reason\":\"{reason}\"");
        has(&line, &["\"event\":\"config_rejected\"", &reason]);
        assert!(!line.contains(&b.pw), "{line}");
        ask(&mut c, "select 1").await;
        login(&proxy, &a).await;
    }
    std::fs::write(proxy.config_path(), &whole).unwrap();
    loaded(&hangup(&proxy).await, 2);
}

/// The CA is only used when a connection is opened, so nothing but the check at the reload keeps a bad one out.
#[tokio::test]
async fn broken_ca_file_changes_nothing() {
    // Always the server with TLS, whatever ARCO_TEST_UPSTREAM_TLS says.
    let Some(pg) = test_pg_tls() else {
        skipped("ARCO_TEST_PG_TLS is not set");
        return;
    };
    let _permit = GATE.acquire().await.unwrap();
    let name = "rl_ca";
    let a = Tenant {
        name: name.into(),
        pw: create_tenant(&pg, name).await,
        size: 2,
        clients: None,
        upstream: "main",
    };
    let whole = std::fs::read(TEST_CA).expect("scripts/test-pg.sh up makes it");
    let dir = TempDir::new("arco-proxy-ca");
    let file = dir.path().join("ca.crt");
    std::fs::write(&file, &whole).unwrap();
    let toml = pg.upstream_with_ca("main", 10, &file) + &pools(&[&a]);
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    let mut c = login(&proxy, &a).await;
    let pid = ask(&mut c, "select pg_backend_pid()").await;

    let key = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    for broken in [&b""[..], b"not PEM", &whole[..whole.len() / 2], key] {
        std::fs::write(&file, broken).unwrap();
        let line = hangup(&proxy).await;
        has(
            &line,
            &[
                "\"event\":\"config_rejected\"",
                "\"reason\":\"invalid_setting\"",
                "\"field\":\"upstreams.main.ca_file\"",
            ],
        );
        assert_eq!(ask(&mut c, "select pg_backend_pid()").await, pid);
    }
    // The proxy does not start with it either.
    let mut refused = launch_proxy(Path::new(BIN), &toml, &[]);
    assert!(refused.wait_exit(SOON).await);
    assert_eq!(refused.exit_code(), Some(1));
    let said = refused.stderr_lines().join("\n");
    has(&said, &["upstreams.main.ca_file"]);

    std::fs::write(&file, &whole).unwrap();
    loaded(&hangup(&proxy).await, 2);
}

#[tokio::test]
async fn empty_password_file_changes_nothing() {
    let Some(env) = env().await else { return };
    let a = env.tenant("empty_pw").await;
    let dir = TempDir::new("arco-proxy-pw");
    let file = dir.path().join("password");
    std::fs::write(&file, &a.pw).unwrap();
    let toml = env.toml("", &[&a]).replace(
        &format!("value = \"{}\"", a.pw),
        &format!("file = \"{}\"", file.display()),
    );
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;
    let mut c = login(&proxy, &a).await;
    let pid = ask(&mut c, "select pg_backend_pid()").await;
    for empty in ["", "\n"] {
        std::fs::write(&file, empty).unwrap();
        let line = hangup(&proxy).await;
        has(
            &line,
            &[
                "\"event\":\"config_rejected\"",
                "\"reason\":\"password\"",
                "\"field\":\"pools[0].password\"",
            ],
        );
        assert_eq!(ask(&mut c, "select pg_backend_pid()").await, pid);
        login(&proxy, &a).await;
    }
}

/// A password written where the name of its variable or file belongs is shown nowhere.
#[tokio::test]
async fn a_misplaced_password_is_not_shown() {
    let marker = "marker-hunter2";
    let toml = |key: &str| {
        format!(
            "[upstreams.main]\nhost = \"127.0.0.1\"\nupstream_max = 1\n\n[[pools]]\nupstream = \"main\"\n\
             database = \"d\"\nuser = \"u\"\npool_size = 1\npassword = {{ {key} = \"{marker}\" }}\n"
        )
    };
    let proxy = spawn_proxy(Path::new(BIN), &toml("value")).await;
    for key in ["env", "file"] {
        let line = reload(&proxy, &toml(key)).await;
        has(
            &line,
            &["config_rejected", "\"field\":\"pools[0].password\""],
        );

        let mut refused = launch_proxy(Path::new(BIN), &toml(key), &[]);
        assert!(refused.wait_exit(SOON).await);
        assert_eq!(refused.exit_code(), Some(1));
        let said = refused.stderr_lines().join("\n");
        has(&said, &["pools[0].password"]);
        assert!(!said.contains(marker), "{said}");
    }
    let log = proxy.stdout_lines().join("\n");
    assert!(!log.contains(marker), "{log}");
}

/// A named pipe in place of a password file: whoever reads it waits until something is written.
struct Pipe {
    dir: TempDir,
}

impl Pipe {
    fn new() -> Self {
        let dir = TempDir::new("arco-proxy-pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path().join("password"))
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        Self { dir }
    }

    /// A configuration whose only pool has its password there.
    fn toml(&self) -> String {
        format!(
            "[upstreams.main]\nhost = \"127.0.0.1\"\nupstream_max = 1\n\n[[pools]]\nupstream = \"main\"\n\
             database = \"d\"\nuser = \"u\"\npool_size = 1\npassword = {{ file = \"{}\" }}\n",
            self.dir.path().join("password").display()
        )
    }

    /// Waits until the proxy is reading it. Until the returned file is written to and closed, it stays so.
    async fn being_read(&self) -> std::fs::File {
        let path = self.dir.path().join("password");
        let open =
            tokio::task::spawn_blocking(move || std::fs::OpenOptions::new().write(true).open(path));
        let file = tokio::time::timeout(SOON, open).await;
        file.expect("read in time").unwrap().unwrap()
    }

    /// Puts an ordinary file in its place. Who reads the pipe goes on doing so.
    fn replace(&self) {
        let new = self.dir.path().join("new");
        std::fs::write(&new, "pw").unwrap();
        std::fs::rename(new, self.dir.path().join("password")).unwrap();
    }
}

#[tokio::test]
async fn sighup_while_starting_is_ignored() {
    let pipe = Pipe::new();
    let mut proxy = launch_proxy(Path::new(BIN), &pipe.toml(), &[]);
    let mut file = pipe.being_read().await;
    proxy.signal("HUP");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!proxy.has_exited(), "SIGHUP ended the process");
    pipe.replace();
    std::io::Write::write_all(&mut file, b"pw").unwrap();
    drop(file);
    proxy.until_listening().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let log = proxy.stdout_lines();
    let loads = log.iter().filter(|l| l.contains("\"config_")).count();
    assert_eq!(loads, 1, "{log:#?}");
    loaded(&hangup(&proxy).await, 2);
}

#[tokio::test]
async fn sigterm_while_starting_exits_cleanly() {
    for signal in ["TERM", "INT"] {
        let pipe = Pipe::new();
        let proxy = launch_proxy(Path::new(BIN), &pipe.toml(), &[]);
        let _file = pipe.being_read().await;
        proxy.signal(signal);
        let last = exits(proxy, SOON).await;
        has(&last, &["\"event\":\"shutdown\"", "\"cut\":0"]);
    }
}

#[tokio::test]
async fn unreadable_file_changes_nothing() {
    let Some(env) = env().await else { return };
    let a = env.tenant("unreadable").await;
    let proxy = env.proxy("", &[&a]).await;
    let mut c = login(&proxy, &a).await;
    std::fs::remove_file(proxy.config_path()).unwrap();
    let line = hangup(&proxy).await;
    has(
        &line,
        &[
            "\"event\":\"config_rejected\"",
            "\"reason\":\"unreadable\"",
            "\"kind\":\"NotFound\"",
            "\"errno\":2",
        ],
    );
    assert!(!line.contains("toml"), "{line}");
    ask(&mut c, "select 1").await;
    login(&proxy, &a).await;
    loaded(&reload(&proxy, &env.toml("", &[&a])).await, 2);
}

#[tokio::test]
async fn changed_limits_apply_to_new_checkouts() {
    let Some(env) = env().await else { return };
    let a = env.tenant("limits").await.sized(1);
    let proxy = env.proxy("query_wait_timeout = \"30s\"", &[&a]).await;
    let mut holder = login(&proxy, &a).await;
    let mut waiter = login(&proxy, &a).await;
    ask(&mut holder, "begin").await;
    let toml = env.toml("query_wait_timeout = \"300ms\"", &[&a]);
    loaded(&reload(&proxy, &toml).await, 2);
    let start = Instant::now();
    let reply = waiter.query("select 1").await;
    let waited = start.elapsed();
    assert_eq!(tags(&reply), "EZ");
    assert_eq!(error_fields(&reply[0]).0, "53300");
    assert!(
        waited >= Duration::from_millis(300) && waited < SOON,
        "{waited:?}"
    );
    ask(&mut holder, "commit").await;
    ask(&mut waiter, "select 1").await;
}

/// Logs in once there is a place: a client that left gives its own back when the proxy has noticed.
async fn login_when_there_is_room(proxy: &TestProxy, t: &Tenant) -> RawClient {
    let deadline = Instant::now() + SOON;
    loop {
        match try_login(proxy, t).await {
            Ok(c) => return c,
            Err(sqlstate) => assert_eq!(sqlstate, "53300"),
        }
        assert!(Instant::now() < deadline, "no place came back");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_lower_limit_cuts_nobody() {
    let Some(env) = env().await else { return };
    let a = env.tenant("lower").await.sized(1);
    let proxy = env.proxy("", &[&a.limited(3)]).await;
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(login(&proxy, &a).await);
    }
    assert_eq!(try_login(&proxy, &a).await.err().unwrap(), "53300");
    ask(&mut clients[0], "begin").await;
    let pid = ask(&mut clients[0], "select pg_backend_pid()").await;

    let line = reload(&proxy, &env.toml("", &[&a.limited(1)])).await;
    loaded(&line, 2);
    has(&line, &["\"added\":0", "\"removed\":0", "\"changed\":1"]);
    proxy
        .expect_log(&[
            "\"event\":\"pool_changed\"",
            "\"size\":false,\"password\":false,\"target\":false,\"clients\":true",
        ])
        .await;
    ask(&mut clients[0], "commit").await;
    // All go on, on the server connection there was.
    for c in &mut clients {
        assert_eq!(ask(c, "select pg_backend_pid()").await, pid);
    }
    while let Some(c) = clients.pop() {
        assert_eq!(try_login(&proxy, &a).await.err().unwrap(), "53300");
        drop(c);
        // Time for the proxy to notice.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _one = login_when_there_is_room(&proxy, &a).await;
    assert_eq!(try_login(&proxy, &a).await.err().unwrap(), "53300");

    // Without a limit there is room again.
    loaded(&reload(&proxy, &env.toml("", &[&a])).await, 3);
    let _two = login(&proxy, &a).await;
    // And whoever came in meanwhile counts when there is one again.
    loaded(&reload(&proxy, &env.toml("", &[&a.limited(2)])).await, 4);
    assert_eq!(try_login(&proxy, &a).await.err().unwrap(), "53300");
}

/// Clients of a pool that was removed count against the limit of the one that takes its name, whatever else is new.
#[tokio::test]
async fn places_survive_a_pool_that_comes_back() {
    let Some(env) = env().await else { return };
    let (a, stays) = (env.tenant("back").await, env.tenant("back_stays").await);
    let a = a.limited(2);
    let proxy = env.proxy("", &[&a, &stays]).await;
    let (mut one, mut two) = (login(&proxy, &a).await, login(&proxy, &a).await);
    ask(&mut one, "begin").await;
    ask(&mut two, "begin").await;

    loaded(&reload(&proxy, &env.toml("", &[&stays])).await, 2);
    assert_eq!(try_login(&proxy, &a).await.err().unwrap(), "28P01");
    let back = Tenant {
        pw: "anotherpw".into(),
        ..a.clone()
    };
    let sql = format!("alter role {} password '{}'", back.name, back.pw);
    env.admin.batch_execute(&sql).await.unwrap();
    // It comes back to another database on the server, too.
    let sql = format!("grant connect on database {} to public", stays.name);
    env.admin.batch_execute(&sql).await.unwrap();
    let elsewhere = format!("upstream_database = \"{}\"\n", stays.name);
    let toml = env.toml("", &[&stays, &back]) + &elsewhere;
    loaded(&reload(&proxy, &toml).await, 3);
    assert_eq!(try_login(&proxy, &back).await.err().unwrap(), "53300");

    ask(&mut one, "commit").await;
    expect_goodbye(&mut one, POOL_REMOVED).await;
    let mut third = login(&proxy, &back).await;
    assert_eq!(try_login(&proxy, &back).await.err().unwrap(), "53300");
    ask(&mut two, "commit").await;
    expect_goodbye(&mut two, POOL_REMOVED).await;
    let mut fourth = login(&proxy, &back).await;
    ask(&mut third, "select 1").await;
    assert_eq!(
        ask(&mut fourth, "select current_database()").await,
        std::slice::from_ref(&stays.name)
    );
    // Each place came back once: the two are the count.
    drop((one, two));
    assert_eq!(try_login(&proxy, &back).await.err().unwrap(), "53300");
}

/// A lower `max_server_message` is in force from the next transaction on, also on the server connections that are open.
#[tokio::test]
async fn max_server_message_applies_from_the_next_transaction() {
    let Some(env) = env().await else { return };
    let a = env.tenant("reply").await.sized(1);
    let proxy = env.proxy("", &[&a]).await;
    let mut c = login(&proxy, &a).await;
    let long = "select repeat('x', 100000)";
    ask(&mut c, "begin").await;
    let pid = ask(&mut c, "select pg_backend_pid()").await;
    let toml = env.toml("max_server_message = \"64KiB\"", &[&a]);
    let line = reload(&proxy, &toml).await;
    loaded(&line, 2);
    assert!(!line.contains("new_connections"), "{line}");
    ask(&mut c, long).await;
    ask(&mut c, "commit").await;
    assert_eq!(ask(&mut c, "select pg_backend_pid()").await, pid);
    c.send_query(long).await;
    assert_eq!(c.recv().await.tag, b'T');
    assert_eq!(error_fields(&c.recv().await).0, "08006");
    // And a higher one.
    loaded(&reload(&proxy, &env.toml("", &[&a])).await, 3);
    ask(&mut login(&proxy, &a).await, long).await;
}

#[tokio::test]
async fn listen_change_is_reported_not_applied() {
    let Some(env) = env().await else { return };
    let (a, b) = (env.tenant("listen_a").await, env.tenant("listen_b").await);
    let proxy = env.proxy("", &[&a]).await;
    let other = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap();
    let moved = |tenants| {
        env.toml("", tenants)
            .replacen("[node]\n", &format!("[node]\nlisten = \"{other}\"\n"), 1)
    };
    // The rest of the file applies; what needs a restart is reported each time.
    for (generation, tenants) in [(2, &[&a, &b][..]), (3, &[&a, &b])] {
        std::fs::write(proxy.config_path(), moved(tenants)).unwrap();
        let line = hangup(&proxy).await;
        loaded(&line, generation);
        has(&line, &["\"restart_required\":\"node.listen\""]);
        assert!(!line.contains(&other.to_string()), "{line}");
        login(&proxy, &b).await;
        assert!(std::net::TcpStream::connect(other).is_err());
    }
    let line = reload(&proxy, &env.toml("", &[&a, &b])).await;
    loaded(&line, 4);
    assert!(!line.contains("restart_required"), "{line}");
}

#[tokio::test]
async fn retarget_moves_new_transactions_to_the_new_upstream() {
    let Some(env) = env().await else { return };
    let Some(second) = other_pg() else {
        skipped("only one of ARCO_TEST_PG and ARCO_TEST_PG_TLS is set");
        return;
    };
    let a = env.tenant("retarget").await;
    create_tenant(&second, &a.name).await;
    let there = admin_client(&second, &a.name).await;
    let sql = format!(
        "alter role {} password '{}'; update t set who = 'second'",
        a.name, a.pw
    );
    there.batch_execute(&sql).await.unwrap();
    let toml = |on: &'static str| {
        let t = Tenant {
            upstream: on,
            ..a.clone()
        };
        let (one, two) = (env.pg.upstream("main", 10), second.upstream("second", 10));
        format!("[node]\n{one}{two}{}", pools(&[&t]))
    };
    const WHERE: &str = "select who from t where n = 1";
    let first = [a.name.as_str()];

    let proxy = spawn_proxy(Path::new(BIN), &toml("main")).await;
    let (mut busy, mut idle) = (login(&proxy, &a).await, login(&proxy, &a).await);
    assert_eq!(ask(&mut idle, WHERE).await, first);
    ask(&mut busy, "begin").await;
    ask(&mut busy, "insert into t (n) values (-1)").await;

    let line = reload(&proxy, &toml("second")).await;
    loaded(&line, 2);
    has(&line, &["\"changed\":1"]);
    assert_eq!(ask(&mut idle, WHERE).await, ["second"]);
    assert_eq!(ask(&mut busy, WHERE).await, first);
    ask(&mut busy, "commit").await;
    assert_eq!(ask(&mut busy, WHERE).await, ["second"]);
    let mut new = login(&proxy, &a).await;
    assert_eq!(ask(&mut new, WHERE).await, ["second"]);
    assert_eq!(env.rows(&a, -1).await, 1);
    env.until_no_backend(&a).await;
}

#[tokio::test]
async fn resized_pool_takes_effect() {
    let Some(env) = env().await else { return };
    let a = env.tenant("resize").await;
    let node = "query_wait_timeout = \"500ms\"";
    let proxy = env.proxy(node, &[&a.sized(1)]).await;
    let mut one = login(&proxy, &a).await;
    let mut two = login(&proxy, &a).await;
    ask(&mut one, "begin").await;
    assert_eq!(tags(&two.query("begin").await), "EZ");

    let line = reload(&proxy, &env.toml(node, &[&a.sized(2)])).await;
    has(&line, &["\"changed\":1"]);
    ask(&mut two, "begin").await;
    assert_eq!(env.backends(&a).await, 2);

    // Smaller again: both transactions finish, and then one connection is left.
    let line = reload(&proxy, &env.toml(node, &[&a.sized(1)])).await;
    loaded(&line, 3);
    ask(&mut one, "commit").await;
    ask(&mut two, "select 1").await;
    assert_eq!(tags(&one.query("begin").await), "EZ");
    ask(&mut two, "commit").await;
    ask(&mut one, "begin").await;
    assert_eq!(env.backends(&a).await, 1);
}

/// Runs transactions of one inserted row until `stop`. `present` says when the pool can be logged in to; `None`: the
/// pool never changes and no error is allowed. Returns how many transactions the client was told are committed.
async fn insert_loop(
    port: u16,
    t: Tenant,
    stop: Arc<AtomicBool>,
    mut present: Option<watch::Receiver<bool>>,
) -> i64 {
    let mut committed = 0;
    let mut client: Option<RawClient> = None;
    while !stop.load(Ordering::SeqCst) {
        let Some(c) = &mut client else {
            if let Some(present) = &mut present {
                present.wait_for(|p| *p).await.unwrap();
            }
            match RawClient::connect(port, &t.name, &t.name, &t.pw).await {
                Ok(c) => client = Some(c),
                // Removed again meanwhile.
                Err((e, _)) if present.is_some() && ["28P01", "57P01"].contains(&e.as_str()) => {}
                Err(e) => panic!("{}: {e:?}", t.name),
            }
            continue;
        };
        c.send_query("begin").await;
        let first = c.recv().await;
        if first.tag == b'E' {
            assert!(present.is_some(), "{}: {first:?}", t.name);
            assert_eq!(
                error_fields(&first),
                ("57P01".to_string(), POOL_REMOVED.to_string())
            );
            assert!(c.try_recv().await.is_none());
            client = None;
            continue;
        }
        // From here on the transaction is open, and nothing may cut it.
        c.until_ready().await;
        ask(c, "insert into t (n) values (-1)").await;
        assert_eq!(tags(&c.query("commit").await), "CZ");
        committed += 1;
    }
    committed
}

#[tokio::test]
async fn reload_under_load_loses_nothing() {
    let Some(env) = env().await else { return };
    let changing = env.tenant("load_a").await;
    let (b, c) = (env.tenant("load_b").await, env.tenant("load_c").await);
    let proxy = env.proxy("", &[&changing, &b, &c]).await;
    let stop = Arc::new(AtomicBool::new(false));
    let (present, is_present) = watch::channel(true);
    let mut clients = Vec::new();
    for t in [&changing, &b, &c] {
        for _ in 0..4 {
            let present = (t.name == changing.name).then(|| is_present.clone());
            let run = insert_loop(proxy.port, t.clone(), stop.clone(), present);
            clients.push((t.clone(), tokio::spawn(run)));
        }
    }
    for i in 0..10u64 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Resized, removed, added again...
        let line = match i % 3 {
            0 => reload(&proxy, &env.toml("", &[&changing.sized(1), &b, &c])).await,
            1 => {
                present.send_replace(false);
                reload(&proxy, &env.toml("", &[&b, &c])).await
            }
            _ => reload(&proxy, &env.toml("", &[&changing.sized(3), &b, &c])).await,
        };
        loaded(&line, i + 2);
        present.send_replace(i % 3 != 1);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop.store(true, Ordering::SeqCst);
    let mut committed = std::collections::BTreeMap::new();
    for (t, task) in clients {
        let n = task.await.expect("only documented errors");
        *committed.entry(t.name).or_insert(0) += n;
    }
    for t in [&changing, &b, &c] {
        let n = committed[&t.name];
        assert!(n > 20, "{}: {n} transactions", t.name);
        assert_eq!(env.rows(t, -1).await, n, "{}", t.name);
    }
    let log = proxy.stdout_lines().join("\n");
    for event in ["server_lost", "server_connect_failed", "query_wait_timeout"] {
        assert!(!log.contains(event), "{log}");
    }
}

#[tokio::test]
async fn two_sighups_in_a_row_apply_the_last_file() {
    let Some(env) = env().await else { return };
    let a = env.tenant("twice_a").await;
    let (b, c) = (env.tenant("twice_b").await, env.tenant("twice_c").await);
    let proxy = env.proxy("", &[&a]).await;
    // The passwords of many new pools take a while to derive: the second signal finds the first reload at work.
    let many: Vec<Tenant> = (0..100)
        .map(|i| Tenant {
            name: format!("rl_none_{i}"),
            ..b.clone()
        })
        .collect();
    let mut tenants = vec![&a, &b];
    tenants.extend(&many);
    proxy.rewrite_config(&env.toml("", &tenants));
    proxy.signal("HUP");
    tokio::time::sleep(Duration::from_millis(50)).await;
    proxy.rewrite_config(&env.toml("", &[&a, &c]));
    proxy.signal("HUP");
    proxy
        .expect_log_after(1, &["\"event\":\"pool_added\"", &c.name], RELOADED)
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    login(&proxy, &a).await;
    login(&proxy, &c).await;
    assert_eq!(try_login(&proxy, &b).await.err().unwrap(), "28P01");
    let log = proxy.stdout_lines();
    let loads: Vec<_> = log.iter().filter(|l| l.contains("config_loaded")).collect();
    assert_eq!(loads.len(), 3, "{log:#?}");
    loaded(loads[2], 3);
    has(loads[2], &["\"added\":1", "\"removed\":101"]);
}

#[tokio::test]
async fn sigterm_closes_idle_clients_and_lets_transactions_finish() {
    let Some(env) = env().await else { return };
    let a = env.tenant("drain").await.sized(1);
    let proxy = env
        .proxy("shutdown_grace = \"20s\"\nstartup_timeout = \"1s\"", &[&a])
        .await;
    let mut idle = login(&proxy, &a).await;
    let mut waiter = login(&proxy, &a).await;
    let mut busy = login(&proxy, &a).await;
    // One that never logs in is waited for no longer than its `startup_timeout`.
    let _silent = tokio::net::TcpStream::connect(("127.0.0.1", proxy.port))
        .await
        .unwrap();
    ask(&mut busy, "begin").await;
    ask(&mut busy, "insert into t (n) values (-1)").await;
    waiter.send_query("select 1").await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let start = Instant::now();
    proxy.signal("TERM");
    expect_goodbye(&mut idle, SHUTTING_DOWN).await;
    expect_goodbye(&mut waiter, SHUTTING_DOWN).await;
    let new = tokio::net::TcpStream::connect(("127.0.0.1", proxy.port)).await;
    assert!(new.is_err(), "the listener is closed");
    // Time enough for a drain that would not wait.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    ask(&mut busy, "insert into t (n) values (-1)").await;
    assert_eq!(tags(&busy.query("commit").await), "CZ");
    expect_goodbye(&mut busy, SHUTTING_DOWN).await;
    let last = exits(proxy, SOON).await;
    assert!(start.elapsed() < Duration::from_secs(15), "not the grace");
    has(&last, &["\"event\":\"shutdown\"", "\"cut\":0"]);
    assert_eq!(env.rows(&a, -1).await, 2);
    env.until_no_backend(&a).await;
}

#[tokio::test]
async fn shutdown_ends_with_the_grace() {
    let Some(env) = env().await else { return };
    let a = env.tenant("grace").await;
    let proxy = env.proxy("shutdown_grace = \"30s\"", &[&a]).await;
    // The value in force at the time of the signal counts.
    let toml = env.toml("shutdown_grace = \"1s\"", &[&a]);
    loaded(&reload(&proxy, &toml).await, 2);
    let mut silent = login(&proxy, &a).await;
    ask(&mut silent, "begin").await;
    ask(&mut silent, "insert into t (n) values (-1)").await;
    let mut running = login(&proxy, &a).await;
    running.send_query("select pg_sleep(60)").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let start = Instant::now();
    proxy.signal("TERM");
    expect_goodbye(&mut silent, SHUTTING_DOWN).await;
    let told = start.elapsed();
    let last = exits(proxy, SOON).await;
    let took = start.elapsed();
    assert!(told >= Duration::from_secs(1), "{told:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
    has(&last, &["\"event\":\"shutdown\"", "\"cut\":2"]);
    assert_eq!(env.rows(&a, -1).await, 0);
}

#[tokio::test]
async fn a_second_signal_ends_the_drain() {
    let Some(env) = env().await else { return };
    let a = env.tenant("second").await;
    let proxy = env.proxy("", &[&a]).await;
    let mut busy = login(&proxy, &a).await;
    ask(&mut busy, "begin").await;
    proxy.signal("TERM");
    proxy.expect_log(&["\"shutdown_started\""]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    ask(&mut busy, "select 1").await;
    let start = Instant::now();
    proxy.signal("INT");
    let last = exits(proxy, SOON).await;
    assert!(start.elapsed() < Duration::from_secs(2));
    has(&last, &["\"event\":\"shutdown\"", "\"cut\":1"]);
}

#[tokio::test]
async fn sighup_during_the_drain_is_ignored() {
    let Some(env) = env().await else { return };
    let a = env.tenant("late_hup").await;
    let proxy = env.proxy("", &[&a]).await;
    let mut busy = login(&proxy, &a).await;
    ask(&mut busy, "begin").await;
    proxy.signal("TERM");
    proxy.expect_log(&["\"shutdown_started\""]).await;
    let seen = proxy.stdout_lines().len();
    proxy.rewrite_config(&env.toml("", &[]));
    proxy.signal("HUP");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(proxy.stdout_lines().len(), seen);
    assert_eq!(tags(&busy.query("commit").await), "CZ");
    expect_goodbye(&mut busy, SHUTTING_DOWN).await;
    exits(proxy, SOON).await;
}

/// A socket closed with unread bytes is reset, and what the client was sent and has not got yet is lost with it.
#[tokio::test]
async fn a_commit_is_answered_though_the_client_goes_on_sending() {
    let Some(env) = env().await else { return };
    let a = env.tenant("pipelined").await;
    let proxy = env.proxy("", &[&a]).await;
    let mut busy = login(&proxy, &a).await;
    ask(&mut busy, "begin").await;
    proxy.signal("TERM");
    proxy.expect_log(&["\"shutdown_started\""]).await;
    // Some megabytes stay in the socket buffers while the client does not read.
    let mut frames: Vec<Frame> = vec![query(
        "insert into t (n) select -1 from generate_series(1, 2500) returning repeat('x', 1000); commit",
    )];
    frames.extend((0..2000).map(|_| query("select 'something that will not run any more'")));
    busy.send_all(&frames).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reply = busy.until_ready().await;
    assert_eq!(values(&reply).len(), 2500);
    assert_eq!(&reply[reply.len() - 2].payload[..], b"COMMIT\0");
    expect_goodbye(&mut busy, SHUTTING_DOWN).await;
    exits(proxy, SOON).await;
}

/// While the reload waits for a file, and while it derives the verifiers of many new pools.
#[tokio::test]
async fn sigterm_during_a_reload_drops_it() {
    let Some(env) = env().await else { return };
    let a = env.tenant("reloading").await;
    let pipe = Pipe::new();
    let from_pipe = pipe.toml();
    let from_pipe = &from_pipe[from_pipe.find("[[pools]]").unwrap()..];
    let many: Vec<Tenant> = (0..200)
        .map(|i| Tenant {
            name: format!("rl_none_{i}"),
            ..a.clone()
        })
        .collect();
    let mut tenants = vec![&a];
    tenants.extend(&many);
    for (new, reads_pipe) in [
        (format!("{}{from_pipe}", env.toml("", &[&a])), true),
        (env.toml("", &tenants), false),
    ] {
        let proxy = env.proxy("", &[&a]).await;
        let mut idle = login(&proxy, &a).await;
        proxy.rewrite_config(&new);
        proxy.signal("HUP");
        let _file = if reads_pipe {
            Some(pipe.being_read().await)
        } else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            None
        };
        proxy.signal("TERM");
        expect_goodbye(&mut idle, SHUTTING_DOWN).await;
        let log = proxy.stdout_lines().join("\n");
        assert!(!log.contains("pool_added"), "{log}");
        assert!(!log.contains("\"generation\":2"), "{log}");
        exits(proxy, SOON).await;
    }
}

/// One in a transaction and one outside, neither of which reads what it asked for.
#[tokio::test]
async fn clients_that_stop_reading_do_not_hold_up_the_exit() {
    let Some(env) = env().await else { return };
    let a = env.tenant("unread").await;
    let proxy = env.proxy("shutdown_grace = \"1s\"", &[&a]).await;
    let mut frozen = [login(&proxy, &a).await, login(&proxy, &a).await];
    ask(&mut frozen[0], "begin").await;
    for c in &mut frozen {
        c.send_query("select repeat('x', 1000) from generate_series(1, 100000)")
            .await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = Instant::now();
    proxy.signal("TERM");
    let last = exits(proxy, SOON).await;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(3), "{took:?}");
    has(&last, &["\"event\":\"shutdown\"", "\"cut\":2"]);
}
