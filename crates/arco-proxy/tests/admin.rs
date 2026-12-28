//! The admin console through the real binary. The tests that need PostgreSQL skip when `ARCO_TEST_PG` is unset.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use test_support::raw::{
    FrozenClient, RawClient, bind, describe, error_fields, execute, parse, query, sync, tags,
    values,
};
use test_support::{
    TempDir, TestPg, TestProxy, assert_upstream_encryption, create_tenant, free_port, launch_proxy,
    skipped, spawn_proxy, spawn_proxy_with_env, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const ADMIN_PW: &str = "marker-admin-pw";
const SHUTTING_DOWN: &str = "terminating connection because the proxy is shutting down";
/// "At once", with room for a busy machine.
const SOON: Duration = Duration::from_secs(5);
/// The port in the name of the socket file, which is how libpq finds it.
const SOCKET_PORT: u16 = 6432;

/// Where the console listens, for the configuration and for clients.
struct Door {
    dir: TempDir,
    port: u16,
}

impl Door {
    fn new() -> Self {
        Self {
            dir: TempDir::new("arco-admin"),
            port: free_port(),
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join(format!(".s.PGSQL.{SOCKET_PORT}"))
    }

    /// `[admin]` on the unix socket, without a password.
    fn unix(&self) -> String {
        format!("\n[admin]\nlisten = \"unix:{}\"\n", self.socket().display())
    }

    /// `[admin]` on a loopback address with the password `pw`.
    fn tcp(&self, pw: &str) -> String {
        format!(
            "\n[admin]\nlisten = \"127.0.0.1:{}\"\npassword = {{ value = \"{pw}\" }}\n",
            self.port
        )
    }

    async fn try_console(&self) -> Result<Client, tokio_postgres::Error> {
        let (client, conn) = tokio_postgres::Config::new()
            .host_path(self.dir.path())
            .port(SOCKET_PORT)
            .user("arco")
            .dbname("arco")
            .connect(NoTls)
            .await?;
        tokio::spawn(conn);
        Ok(client)
    }

    async fn console(&self) -> Client {
        self.try_console().await.expect("connect to the console")
    }

    async fn raw(&self) -> RawClient {
        RawClient::connect(self.port, "arco", "arco", ADMIN_PW)
            .await
            .expect("log in to the console")
    }
}

fn pool(name: &str, password: &str) -> String {
    format!(
        "\n[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{password}\" }}\npool_size = 2\n"
    )
}

fn config(pg: &TestPg, node: &str, pools: &[(&str, &str)]) -> String {
    let mut s = format!("[node]\n{node}\n{}", pg.upstream("main", 4));
    for (name, password) in pools {
        s += &pool(name, password);
    }
    s
}

/// A configuration whose server is never reached, with the pools `shop` and `blog`.
fn unreached(node: &str) -> String {
    config(
        &TestPg::nowhere(),
        node,
        &[("shop", "shop_pw"), ("blog", "blog_pw")],
    )
}

async fn start(toml: &str) -> TestProxy {
    spawn_proxy(Path::new(BIN), toml).await
}

/// The column names and the rows (`NULL` for null) of one result.
async fn show(c: &Client, sql: &str) -> (Vec<String>, Vec<Vec<String>>) {
    let messages = c.simple_query(sql).await.expect(sql);
    let (mut columns, mut rows) = (Vec::new(), Vec::new());
    for m in messages {
        match m {
            SimpleQueryMessage::RowDescription(c) => {
                columns = c.iter().map(|c| c.name().to_string()).collect();
            }
            SimpleQueryMessage::Row(r) => rows.push(
                (0..r.len())
                    .map(|i| r.get(i).unwrap_or("NULL").to_string())
                    .collect(),
            ),
            _ => {}
        }
    }
    (columns, rows)
}

/// The value of `key` in `SHOW CONFIG`.
async fn setting(c: &Client, key: &str) -> Option<String> {
    let (_, rows) = show(c, "SHOW CONFIG").await;
    rows.into_iter()
        .find(|r| r[0] == key)
        .map(|mut r| r.remove(1))
}

async fn sqlstate(c: &Client, sql: &str) -> String {
    let e = c.simple_query(sql).await.expect_err(sql);
    e.code().expect("an error of the console").code().into()
}

async fn login(proxy: &TestProxy, name: &str, password: &str) -> RawClient {
    let c = RawClient::connect(proxy.port, name, name, password).await;
    c.expect("log in")
}

async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + SOON;
    while !done().await {
        assert!(Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn skip() -> Option<TestPg> {
    let pg = test_pg();
    if pg.is_none() {
        skipped("ARCO_TEST_PG is not set");
    }
    pg
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(pg) = skip() else { return };
    let name = "t13_encrypted_admin";
    let pw = create_tenant(&pg, name).await;
    let proxy = start(&config(&pg, "", &[(name, &pw)])).await;
    login(&proxy, name, &pw).await.query("select 1").await;
    assert_upstream_encryption(&pg, name).await;
}

#[tokio::test]
async fn show_pools_lists_every_pool() {
    let Some(pg) = skip() else { return };
    let (a, b) = ("t11_pools_a", "t11_pools_b");
    let pw = create_tenant(&pg, a).await;
    let door = Door::new();
    let proxy = start(&(config(&pg, "", &[(b, "x"), (a, &pw)]) + &door.unix())).await;
    let mut holder = login(&proxy, a, &pw).await;
    holder.query("begin").await;
    let mut idle = login(&proxy, a, &pw).await;
    idle.query("select 1").await;

    let c = door.console().await;
    let (columns, rows) = show(&c, "show Pools ;").await;
    assert_eq!(
        columns,
        [
            "database",
            "user",
            "upstream",
            "pool_size",
            "paused",
            "cl_active",
            "cl_waiting",
            "cl_idle",
            "sv_active",
            "sv_idle",
            "sv_closing",
            "maxwait_us",
            "memory_bytes",
            "clients",
            "max_clients"
        ]
    );
    assert_eq!(
        rows,
        [
            [
                a, a, "main", "2", "f", "1", "0", "1", "1", "1", "0", "0", "0", "2", "NULL"
            ],
            [
                b, b, "main", "2", "f", "0", "0", "0", "0", "0", "0", "0", "0", "0", "NULL"
            ],
        ]
    );

    // With both connections taken, one more waits.
    idle.query("begin").await;
    let mut waiter = login(&proxy, a, &pw).await;
    waiter.send_query("select 1").await;
    eventually("a waiter with its time", async || {
        let (_, rows) = show(&c, "SHOW POOLS").await;
        rows[0][6] == "1" && rows[0][11].parse::<u64>().unwrap() > 0
    })
    .await;
}

#[tokio::test]
async fn show_pools_has_the_client_limit() {
    let Some(pg) = skip() else { return };
    let (limited, free) = ("t21_admin_limited", "t21_admin_free");
    let pw = create_tenant(&pg, limited).await;
    let free_pw = create_tenant(&pg, free).await;
    let door = Door::new();
    let toml = config(&pg, "", &[])
        + &pool(limited, &pw)
        + "max_clients = 1\n"
        + &pool(free, &free_pw)
        + &door.unix();
    let proxy = start(&toml).await;
    let _one = login(&proxy, limited, &pw).await;
    let _two = login(&proxy, free, &free_pw).await;
    let _three = login(&proxy, free, &free_pw).await;
    let refused = RawClient::connect(proxy.port, limited, limited, &pw).await;
    assert!(refused.is_err());

    let c = door.console().await;
    let at = |columns: &[String], row: &[String], column: &str| {
        let i = columns.iter().position(|c| c == column);
        row[i.unwrap_or_else(|| panic!("no {column}"))].clone()
    };
    let (columns, rows) = show(&c, "SHOW POOLS").await;
    let shown: Vec<_> = rows
        .iter()
        .map(|r| ["database", "clients", "max_clients"].map(|c| at(&columns, r, c)))
        .collect();
    assert_eq!(shown, [[free, "2", "NULL"], [limited, "1", "1"]]);

    // The refusals are of the pools only.
    let (columns, rows) = show(&c, "SHOW STATS").await;
    let refused: Vec<_> = rows
        .iter()
        .map(|r| at(&columns, r, "clients_refused_total"))
        .collect();
    assert_eq!(refused, ["0", "1", "NULL"]);

    assert_eq!(
        setting(&c, "pools[0].max_clients").await.as_deref(),
        Some("1")
    );
    assert_eq!(setting(&c, "pools[1].max_clients").await, None);
}

#[tokio::test]
async fn show_clients_servers_and_stats() {
    let Some(pg) = skip() else { return };
    let name = "t11_rows";
    let pw = create_tenant(&pg, name).await;
    let door = Door::new();
    let proxy = start(&(config(&pg, "", &[(name, &pw)]) + &door.unix())).await;
    let mut client = login(&proxy, name, &pw).await;
    client.query("begin").await;
    let pid = client.query("select pg_backend_pid()").await;
    let pid = values(&pid).remove(0);
    let _ = RawClient::connect(proxy.port, name, name, "wrong").await;
    let _ = RawClient::connect(proxy.port, "nobody", "nowhere", "wrong").await;

    let c = door.console().await;
    let (columns, rows) = show(&c, "SHOW CLIENTS;").await;
    assert_eq!(
        columns,
        [
            "pid",
            "database",
            "user",
            "source",
            "state",
            "connected_seconds",
            "state_seconds",
            "tls"
        ]
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], client.backend_key.0.to_string());
    assert_eq!(rows[0][1..3], [name, name]);
    assert!(rows[0][3].starts_with("127.0.0.1:"), "{rows:?}");
    assert_eq!(rows[0][4], "in_transaction");
    for age in &rows[0][5..7] {
        assert!(age.parse::<u64>().unwrap() < 60, "{rows:?}");
    }
    assert_eq!(rows[0][7], "f");

    let (columns, rows) = show(&c, "SHOW SERVERS").await;
    assert_eq!(
        columns,
        [
            "database",
            "user",
            "backend_pid",
            "state",
            "age_seconds",
            "idle_seconds",
            "statements"
        ]
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][..4], [name, name, &pid, "active"]);

    let (columns, rows) = show(&c, "SHOW STATS").await;
    assert_eq!(rows.len(), 2, "the pool and the node: {rows:?}");
    let at = |row: &Vec<String>, column: &str| {
        let i = columns.iter().position(|c| c == column);
        row[i.unwrap_or_else(|| panic!("no {column}"))].clone()
    };
    assert_eq!(rows[0][..2], [name, name]);
    assert_eq!(at(&rows[0], "queries_total"), "2");
    assert_eq!(at(&rows[0], "login_failures_total"), "1");
    assert_eq!(at(&rows[0], "refused_max_clients_total"), "NULL");
    assert_eq!(rows[1][..2], ["", ""]);
    assert_eq!(at(&rows[1], "queries_total"), "NULL");
    assert_eq!(at(&rows[1], "login_failures_total"), "1");
    assert_eq!(at(&rows[1], "refused_max_clients_total"), "0");
}

#[tokio::test]
async fn show_config_lists_every_setting_but_no_secret() {
    let door = Door::new();
    let node = "query_wait_timeout = \"1500ms\"\nclient_idle_timeout = \"0\"\nmax_server_message = \"1088KiB\"\n";
    let _proxy = start(&(unreached(node) + &door.unix())).await;
    let c = door.console().await;
    let (columns, rows) = show(&c, "SHOW CONFIG").await;
    assert_eq!(columns, ["key", "value"]);
    for (key, value) in [
        ("node.max_clients", "5000"),
        ("node.query_wait_timeout", "1500ms"),
        ("node.client_idle_timeout", "0s"),
        ("node.server_lifetime", "3600s"),
        ("node.memory_limit", "256MiB"),
        ("node.max_server_message", "1088KiB"),
        ("node.tls", "false"),
        ("upstreams.main.port", "1"),
        ("upstreams.main.tls", "disable"),
        ("pools[1].database", "blog"),
        ("pools[1].upstream_database", "blog"),
        ("config_generation", "1"),
        ("config_error", ""),
    ] {
        let found = rows.iter().find(|r| r[0] == key);
        assert_eq!(found.map(|r| r[1].as_str()), Some(value), "{key}");
    }
    assert!(!rows.iter().any(|r| r[0].contains("password")), "{rows:?}");
}

#[tokio::test]
async fn show_version_and_help() {
    let door = Door::new();
    let _proxy = start(&(unreached("") + &door.unix())).await;
    let c = door.console().await;
    let version = format!("arco-proxy {}", env!("CARGO_PKG_VERSION"));
    let (columns, rows) = show(&c, "SHOW VERSION").await;
    assert_eq!(
        (columns, rows),
        (vec!["version".into()], vec![vec![version]])
    );
    let (_, rows) = show(&c, "\n show\thelp\n").await;
    let all = rows.concat().concat();
    assert!(all.contains("10 minutes") && all.contains("8 "), "{all}");
    for command in ["SHOW POOLS", "PAUSE [database]", "RELOAD"] {
        assert!(rows.iter().any(|r| r[0] == command), "{command}: {rows:?}");
    }
    let pause = rows.iter().find(|r| r[0].starts_with("PAUSE")).unwrap();
    assert!(pause[1].contains("query_wait_timeout"), "{pause:?}");
    let empty = c.simple_query(" ; ").await.unwrap();
    assert!(
        !empty
            .iter()
            .any(|m| matches!(m, SimpleQueryMessage::Row(_)))
    );
}

#[tokio::test]
async fn pause_and_resume_a_database() {
    let Some(pg) = skip() else { return };
    let (a, b) = ("t11_pause_a", "t11_pause_b");
    let (pw_a, pw_b) = (create_tenant(&pg, a).await, create_tenant(&pg, b).await);
    let door = Door::new();
    let proxy = start(&(config(&pg, "", &[(a, &pw_a), (b, &pw_b)]) + &door.unix())).await;
    let (mut ca, mut cb) = (login(&proxy, a, &pw_a).await, login(&proxy, b, &pw_b).await);
    ca.query("select 1").await;

    let c = door.console().await;
    c.simple_query(&format!("PAUSE {a};")).await.unwrap();
    let paused = async || {
        let (_, rows) = show(&c, "SHOW POOLS").await;
        rows.into_iter()
            .map(|mut r| r.remove(4))
            .collect::<Vec<_>>()
    };
    assert_eq!(paused().await, ["t", "f"]);
    ca.send_query("select 7").await;
    let early = tokio::time::timeout(Duration::from_millis(300), ca.until_ready());
    assert!(early.await.is_err(), "the query waits");
    assert_eq!(values(&cb.query("select 8").await), ["8"]);

    c.simple_query(&format!("resume \"{a}\"")).await.unwrap();
    let served = tokio::time::timeout(SOON, ca.until_ready()).await;
    assert_eq!(values(&served.expect("served in time")), ["7"]);

    c.simple_query("PAUSE").await.unwrap();
    assert_eq!(paused().await, ["t", "t"]);
    c.simple_query("RESUME").await.unwrap();
    assert_eq!(paused().await, ["f", "f"]);
}

#[tokio::test]
async fn pause_unknown_database_is_an_error() {
    let door = Door::new();
    let _proxy = start(&(unreached("") + &door.unix())).await;
    let c = door.console().await;
    // Names are compared as they are written.
    for sql in [
        "PAUSE nowhere",
        "RESUME nowhere",
        "PAUSE Shop",
        "PAUSE \"shop \"",
    ] {
        assert_eq!(sqlstate(&c, sql).await, "3D000", "{sql}");
    }
    let (_, rows) = show(&c, "SHOW POOLS").await;
    assert!(rows.iter().all(|r| r[4] == "f"), "{rows:?}");
}

/// Transactions that outlast `query_wait_timeout`: an error, and the pool stays paused. So it does if whoever paused it
/// goes away. Two of them at once do not disturb each other.
#[tokio::test]
async fn pause_is_bounded_and_outlives_its_client() {
    let Some(pg) = skip() else { return };
    let name = "t11_bounded";
    let pw = create_tenant(&pg, name).await;
    let door = Door::new();
    let pools = [(name, pw.as_str())];
    let proxy = start(&(config(&pg, "query_wait_timeout = \"1s\"", &pools) + &door.unix())).await;
    let mut holder = login(&proxy, name, &pw).await;
    holder.query("begin").await;
    let (one, two) = (door.console().await, door.console().await);
    let (e1, e2) = tokio::join!(sqlstate(&one, "PAUSE"), sqlstate(&two, "PAUSE"));
    assert_eq!((e1.as_str(), e2.as_str()), ("57014", "57014"));
    let paused = async || show(&one, "SHOW POOLS").await.1[0][4] == "t";
    assert!(paused().await);

    // Resumed by someone else while it waits: that is not a pause that succeeded.
    let (ended, ()) = tokio::join!(sqlstate(&two, "PAUSE"), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        one.simple_query("RESUME").await.unwrap();
    });
    assert_eq!(ended, "57014");
    assert!(!paused().await);

    let _ = tokio::time::timeout(Duration::from_millis(200), two.simple_query("PAUSE")).await;
    drop(two);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(paused().await);
    holder.query("commit").await;
    one.simple_query("PAUSE").await.expect("nothing is open");
}

/// `PAUSE` answers for the moment it answers in: a pool that was let go and paused again while it waited for another is
/// waited for too.
#[tokio::test]
async fn pause_waits_for_a_pool_that_was_resumed_and_paused_again() {
    let Some(pg) = skip() else { return };
    let (a, b) = ("t13_again_a", "t13_again_b");
    let (pw_a, pw_b) = (create_tenant(&pg, a).await, create_tenant(&pg, b).await);
    let door = Door::new();
    let toml = config(&pg, "", &[(a, &pw_a), (b, &pw_b)]) + &door.tcp(ADMIN_PW);
    let proxy = start(&toml).await;
    let (mut ca, mut cb) = (login(&proxy, a, &pw_a).await, login(&proxy, b, &pw_b).await);
    cb.query("begin").await;

    let (mut first, mut second) = (door.raw().await, door.raw().await);
    first.send_query("PAUSE").await;
    proxy
        .expect_log(&["\"pool_paused\"", &format!("\"{a}\"")])
        .await;
    proxy
        .expect_log(&["\"pool_paused\"", &format!("\"{b}\"")])
        .await;
    second.query(&format!("RESUME {a}")).await;
    ca.query("begin").await;
    let seen = proxy.stdout_lines().len();
    second.send_query(&format!("PAUSE {a}")).await;
    proxy
        .expect_log_after(seen, &["\"pool_paused\"", &format!("\"{a}\"")], SOON)
        .await;

    cb.query("commit").await;
    let early = tokio::time::timeout(Duration::from_millis(500), first.until_ready()).await;
    assert!(early.is_err(), "a transaction is open: {early:?}");
    ca.query("commit").await;
    for c in [&mut first, &mut second] {
        let done = tokio::time::timeout(SOON, c.until_ready()).await;
        assert_eq!(tags(&done.expect("in time")), "CZ");
    }
}

/// At the deadline one pool still has a transaction and another was resumed: it does not say that the pools stay paused.
#[tokio::test]
async fn pause_that_ends_unfinished_does_not_call_a_resumed_pool_paused() {
    let Some(pg) = skip() else { return };
    let (a, b) = ("t14_let_go_a", "t14_let_go_b");
    let (pw_a, pw_b) = (create_tenant(&pg, a).await, create_tenant(&pg, b).await);
    let door = Door::new();
    let node = "query_wait_timeout = \"1s\"";
    let toml = config(&pg, node, &[(a, &pw_a), (b, &pw_b)]) + &door.tcp(ADMIN_PW);
    let proxy = start(&toml).await;
    let mut cb = login(&proxy, b, &pw_b).await;
    cb.query("begin").await;

    let (mut first, mut second) = (door.raw().await, door.raw().await);
    for (resumed, text) in [
        (true, "not all of the pools are paused"),
        (false, "the pools stay paused"),
    ] {
        let seen = proxy.stdout_lines().len();
        first.send_query("PAUSE").await;
        proxy
            .expect_log_after(seen, &["\"pool_paused\"", &format!("\"{a}\"")], SOON)
            .await;
        if resumed {
            second.query(&format!("RESUME {a}")).await;
        }
        let reply = tokio::time::timeout(SOON, first.until_ready()).await;
        let reply = reply.expect("in time");
        assert_eq!(tags(&reply), "EZ");
        let (code, message) = error_fields(&reply[0]);
        assert_eq!(code, "57014");
        assert!(message.contains(text), "resumed: {resumed}: {message}");
    }
    cb.query("commit").await;
}

/// A pool that a reload removed and added again while `PAUSE` waited is another one, and serves.
#[tokio::test]
async fn pause_does_not_succeed_when_a_pool_was_added_again() {
    let Some(pg) = skip() else { return };
    let (a, b) = ("t13_new_a", "t13_new_b");
    let (pw_a, pw_b) = (create_tenant(&pg, a).await, create_tenant(&pg, b).await);
    let door = Door::new();
    let both = config(&pg, "", &[(a, &pw_a), (b, &pw_b)]) + &door.tcp(ADMIN_PW);
    let proxy = start(&both).await;
    let mut cb = login(&proxy, b, &pw_b).await;
    cb.query("begin").await;

    let (mut first, mut second) = (door.raw().await, door.raw().await);
    first.send_query("PAUSE").await;
    proxy
        .expect_log(&["\"pool_paused\"", &format!("\"{b}\"")])
        .await;
    for toml in [config(&pg, "", &[(b, &pw_b)]) + &door.tcp(ADMIN_PW), both] {
        proxy.rewrite_config(&toml);
        assert_eq!(tags(&second.query("RELOAD").await), "CZ");
    }
    cb.query("commit").await;
    let reply = tokio::time::timeout(SOON, first.until_ready()).await;
    let reply = reply.expect("in time");
    assert_eq!(tags(&reply), "EZ", "{a} is not paused");
    assert_eq!(error_fields(&reply[0]).0, "57014");
}

/// The password in force is the old one when the address changes with it, and the notice says so.
#[tokio::test]
async fn a_password_kept_with_the_address_is_named() {
    let door = Door::new();
    let proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    let mut c = door.raw().await;
    proxy.rewrite_config(&(unreached("") + &Door::new().tcp("marker-new")));
    let reply = c.query("RELOAD").await;
    let notices: Vec<_> = reply[..reply.len() - 2]
        .iter()
        .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
        .collect();
    assert_eq!(tags(&reply), "NNCZ", "{notices:?}");
    assert!(notices[0].contains("admin.listen"), "{notices:?}");
    assert!(notices[1].contains("admin.password"), "{notices:?}");
    assert!(!notices.concat().contains("marker"));
    door.raw().await;
}

/// Connections that have not logged in have places of their own.
#[tokio::test]
async fn silent_connections_take_no_place_of_a_session() {
    let door = Door::new();
    let _proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    let silent = async || TcpStream::connect(("127.0.0.1", door.port)).await.unwrap();
    let connect = async || {
        let c = RawClient::connect(door.port, "arco", "arco", ADMIN_PW).await;
        c.map_err(|(code, _)| code)
    };
    let mut quiet = Vec::new();
    for _ in 0..7 {
        quiet.push(silent().await);
    }
    let mut sessions = Vec::new();
    for _ in 0..8 {
        sessions.push(connect().await.expect("a place for a session"));
    }
    assert_eq!(connect().await.err(), Some("53300".into()));

    // And the other way round: a place for a session is not one to log in with.
    sessions.pop();
    eventually("no place to log in", async || {
        // The connection just refused may still have the last place: then this one is turned away, and another tried
        // once that is over.
        let eighth = silent().await;
        // Two that arrive together are not served in the order they came.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let full = connect().await.err() == Some("53300".into());
        if full {
            quiet.push(eighth);
        }
        full
    })
    .await;
    quiet.clear();
    eventually("a free place", async || connect().await.is_ok()).await;
}

#[tokio::test]
async fn reload_applies_the_file() {
    let door = Door::new();
    let toml = unreached("") + &door.tcp(ADMIN_PW);
    let proxy = start(&toml).await;
    let mut c = door.raw().await;
    let keys = async |c: &mut RawClient| {
        let rows = c.query("SHOW POOLS").await;
        values(&rows)
    };
    assert_eq!(keys(&mut c).await, ["blog", "shop"]);

    // What needs a restart, and what only new connections have, is told.
    let node = "max_clients = 9\nprepared_cache_size = 7\n";
    let moved = Door::new();
    let new = unreached(node) + &pool("wiki", "wiki_pw") + &moved.tcp(ADMIN_PW);
    proxy.rewrite_config(&new);
    let reply = c.query("RELOAD;").await;
    assert_eq!(tags(&reply), "NNCZ");
    let notice = |i: usize| String::from_utf8_lossy(&reply[i].payload).into_owned();
    assert!(notice(0).contains("admin.listen"), "{}", notice(0));
    assert!(notice(1).contains("prepared_cache_size"), "{}", notice(1));
    assert_eq!(keys(&mut c).await, ["blog", "shop", "wiki"]);

    // A rejected one: its text, which is the one of `config_error`, and nothing changes.
    proxy.rewrite_config(&(unreached("max_clients = \"marker\"") + &door.tcp(ADMIN_PW)));
    let reply = c.query("reload").await;
    assert_eq!(tags(&reply), "EZ");
    let (code, text) = error_fields(&reply[0]);
    assert_eq!(code, "F0000");
    assert!(text.contains("line") && !text.contains("marker"), "{text}");
    let config = c.query("SHOW CONFIG").await;
    let shown = config
        .iter()
        .any(|m| String::from_utf8_lossy(&m.payload).contains(&text));
    assert!(shown, "{text} is not in SHOW CONFIG");
    assert_eq!(keys(&mut c).await, ["blog", "shop", "wiki"]);
}

/// Reloads from both sources at once: each is a whole one, and the last content wins.
#[tokio::test]
async fn reload_and_sighup_take_turns() {
    let door = Door::new();
    let proxy = start(&(unreached("") + &door.unix())).await;
    let mut consoles = Vec::new();
    for _ in 0..4 {
        consoles.push(door.console().await);
    }
    for n in 1..=10 {
        proxy.rewrite_config(&(unreached(&format!("max_clients = {n}")) + &door.unix()));
        proxy.signal("HUP");
        let (a, b, c, d) = tokio::join!(
            consoles[0].simple_query("RELOAD"),
            consoles[1].simple_query("RELOAD"),
            consoles[2].simple_query("RELOAD"),
            consoles[3].simple_query("RELOAD"),
        );
        for done in [a, b, c, d] {
            done.expect("reloaded");
        }
        let value = setting(&consoles[0], "node.max_clients").await;
        assert_eq!(value, Some(n.to_string()));
    }
    let generation = setting(&consoles[0], "config_generation").await.unwrap();
    assert!(generation.parse::<u32>().unwrap() > 40, "{generation}");
}

#[tokio::test]
async fn unknown_command_is_a_syntax_error() {
    let door = Door::new();
    let proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    let mut c = door.raw().await;
    for sql in [
        "select 'sqlmarker'",
        "SHOW",
        "SHOW TABLES",
        "SHOW POOLS; SHOW CLIENTS;",
        "SHOW POOLS;;",
        "SHOW POOLS x",
        "SHOWPOOLS",
        "RELOAD now",
        "PAUSE a b",
        "PAUSE my-db",
        "PAUSE \"a",
        "PAUSE \"\"",
        "PAUSE shop; RESUME shop",
        "SET x = 1",
    ] {
        let reply = c.query(sql).await;
        assert_eq!(tags(&reply), "EZ", "{sql}");
        let (code, text) = error_fields(&reply[0]);
        assert_eq!(code, "42601", "{sql}");
        assert!(!text.contains("marker"), "{text}");
    }
    assert_eq!(tags(&c.query("").await), "IZ");
    assert_eq!(tags(&c.query("SHOW VERSION").await), "TDCZ");
    assert!(!proxy.stdout_lines().join("\n").contains("sqlmarker"));
}

#[tokio::test]
async fn extended_protocol_is_refused() {
    let door = Door::new();
    let _proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    let mut c = door.raw().await;
    let batch = [
        parse("", "SHOW POOLS", &[]),
        bind("", "", &[]),
        describe(b'P', ""),
        execute("", 0),
        sync(),
        query("SHOW VERSION"),
    ];
    let reply = c.exchange(&batch).await;
    assert_eq!(tags(&reply), "EZ", "one error for the batch");
    assert_eq!(error_fields(&reply[0]).0, "0A000");
    assert_eq!(tags(&c.until_ready().await), "TDCZ");
}

#[tokio::test]
async fn admin_password_is_enforced_when_set() {
    let door = Door::new();
    let proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    let connect = async |user: &str, database: &str, pw: &str| {
        let c = RawClient::connect(door.port, user, database, pw).await;
        c.map(drop).map_err(|(code, _)| code)
    };
    assert_eq!(connect("arco", "arco", ADMIN_PW).await, Ok(()));
    assert_eq!(connect("arco", "anything", ADMIN_PW).await, Ok(()));
    assert_eq!(
        connect("shop", "shop", "shop_pw").await,
        Err("28000".into())
    );

    // A new password holds at once, and logins of the clients of pools know nothing of the console's.
    proxy.rewrite_config(&(unreached("") + &door.tcp("another-pw")));
    let mut c = door.raw().await;
    assert_eq!(tags(&c.query("RELOAD").await), "CZ");
    assert_eq!(connect("arco", "arco", "another-pw").await, Ok(()));
    let mut codes = Vec::new();
    for _ in 0..11 {
        codes.push(connect("arco", "arco", ADMIN_PW).await.unwrap_err());
    }
    assert_eq!(codes[..10], vec!["28P01"; 10]);
    assert_eq!(codes[10], "53300", "too many failures");
    let tenant = RawClient::connect(proxy.port, "arco", "arco", "x").await;
    assert_eq!(tenant.err().unwrap().0, "28P01", "not limited");
    proxy
        .expect_log(&["\"admin_refused\"", "\"reason\":\"wrong_password\""])
        .await;
    assert!(!proxy.stdout_lines().join("\n").contains(ADMIN_PW));
}

/// Clients that fail to log in to a database of the console's names do not lock the console.
#[tokio::test]
async fn clients_cannot_lock_the_console() {
    let door = Door::new();
    let proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    for _ in 0..11 {
        let _ = RawClient::connect(proxy.port, "arco", "arco", "x").await;
    }
    door.raw().await;
}

#[tokio::test]
async fn admin_on_unix_socket_works() {
    let door = Door::new();
    let socket = door.socket();
    // Left behind by a process that was killed.
    drop(UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let toml = unreached("") + &door.unix();
    let mut proxy = start(&toml).await;
    let c = door.console().await;
    assert_eq!(show(&c, "SHOW POOLS").await.1.len(), 2);
    let meta = std::fs::metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // A second proxy does not take the socket from a running one.
    let mut second = launch_proxy(Path::new(BIN), &toml, &[]);
    second
        .expect_log(&["\"startup_failed\"", "\"reason\":\"admin_listen\""])
        .await;
    assert!(second.wait_exit(SOON).await);
    assert_ne!(second.exit_code(), Some(0));
    door.console().await;

    proxy.signal("TERM");
    assert!(proxy.wait_exit(SOON).await);
    assert_eq!(proxy.exit_code(), Some(0));
    assert!(!socket.exists(), "removed at exit");

    // Whatever else is there is left alone.
    std::fs::write(&socket, "precious").unwrap();
    let mut third = launch_proxy(Path::new(BIN), &toml, &[]);
    assert!(third.wait_exit(SOON).await);
    assert_ne!(third.exit_code(), Some(0));
    assert_eq!(std::fs::read_to_string(&socket).unwrap(), "precious");
}

#[tokio::test]
async fn row_values_never_contain_a_secret() {
    let Some(pg) = skip() else { return };
    let name = "t11_secret";
    let pw = create_tenant(&pg, name).await;
    let door = Door::new();
    let toml = config(&pg, "", &[(name, &pw), ("other", "marker-pool-pw")])
        + "\n[http]\nlisten = \"127.0.0.1:1\"\npassword = { value = \"marker-http-pw\" }\n"
        + &door.tcp(ADMIN_PW);
    let env = [("ARCO_LOG", "debug")];
    let proxy = spawn_proxy_with_env(Path::new(BIN), &toml, &env).await;
    let params = [
        ("user", name),
        ("database", name),
        ("application_name", "marker-app"),
    ];
    let client = RawClient::connect_with(proxy.port, 196_608, &params, &pw).await;
    let mut client = client.expect("log in");
    let batch = [
        parse("marker-statement", "select $1::text, 'marker-sql'", &[]),
        bind("", "marker-statement", &["marker-parameter"]),
        execute("", 0),
        sync(),
    ];
    client.exchange(&batch).await;
    client.query("begin").await;
    client.query("select 'marker-sql'").await;

    let mut c = door.raw().await;
    c.query("select 'marker-typed'").await;
    c.query("PAUSE \"marker-typed\"").await;
    let mut seen = String::new();
    for what in [
        "POOLS", "CLIENTS", "SERVERS", "STATS", "CONFIG", "VERSION", "HELP",
    ] {
        let reply = c.query(&format!("SHOW {what}")).await;
        assert!(tags(&reply).starts_with("TD"), "{what}");
        for m in &reply {
            seen += &String::from_utf8_lossy(&m.payload);
        }
    }
    // The log is written by a thread of its own: what was done last has to be there.
    proxy.expect_log(&["\"command\":\"SHOW HELP\""]).await;
    let log = proxy.stdout_lines().join("\n");
    // The cancel key, however it might be written.
    let key = &client.backend_key.1;
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let decimal = u32::from_be_bytes(key[..].try_into().unwrap()).to_string();
    for secret in ["marker", pw.as_str(), hex.as_str(), decimal.as_str()] {
        assert!(!seen.contains(secret), "{secret:?} in {seen}");
        assert!(!log.contains(secret), "{secret:?} in {log}");
    }
    assert!(log.contains("\"admin_connected\""), "{log}");
    assert!(log.contains("\"command\":\"SHOW POOLS\""), "{log}");
}

#[tokio::test]
async fn a_ninth_connection_is_refused() {
    let door = Door::new();
    let proxy = start(&(unreached("") + &door.unix())).await;
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(door.console().await);
    }
    let e = door.try_console().await.expect_err("refused");
    assert_eq!(e.code().unwrap().code(), "53300");
    proxy
        .expect_log(&["\"admin_refused\"", "\"reason\":\"too_many_connections\""])
        .await;
    open.pop();
    eventually("a free place", async || door.try_console().await.is_ok()).await;
}

#[tokio::test]
async fn a_huge_query_is_refused() {
    let door = Door::new();
    let _proxy = start(&(unreached("") + &door.tcp(ADMIN_PW))).await;
    let mut c = door.raw().await;
    // The largest that is read, and one that is not, whatever else follows.
    let reply = c.query(&" ".repeat(4096 - 5)).await;
    assert_eq!(tags(&reply), "IZ");
    let mut c = door.raw().await;
    c.send_query(&"x".repeat(1024 * 1024)).await;
    let m = c.recv().await;
    assert!(m.payload.starts_with(b"SFATAL\0"));
    assert_eq!(error_fields(&m).0, "54000");
    assert!(c.try_recv().await.is_none());
    door.raw().await;
}

#[tokio::test]
async fn a_console_client_that_stops_reading_is_closed() {
    let door = Door::new();
    let node = "client_write_timeout = \"1s\"";
    let proxy = start(&(unreached(node) + &door.tcp(ADMIN_PW))).await;
    let mut frozen = FrozenClient::connect(door.port, "arco", "arco", ADMIN_PW).await;
    // Far more output than the buffers of the sockets hold.
    let many: Vec<_> = (0..20_000).map(|_| query("SHOW HELP")).collect();
    frozen.raw().send_all(&many).await;
    proxy
        .expect_log_after(
            0,
            &["\"admin_refused\"", "\"reason\":\"write_timeout\""],
            Duration::from_secs(20),
        )
        .await;
    assert!(frozen.freeze(Duration::ZERO).await.closed);
    door.raw().await;
}

/// Says nothing at all: closed after `startup_timeout`.
#[tokio::test]
async fn a_silent_connection_is_closed() {
    let door = Door::new();
    let node = "startup_timeout = \"1s\"";
    let _proxy = start(&(unreached(node) + &door.tcp(ADMIN_PW))).await;
    let mut silent = TcpStream::connect(("127.0.0.1", door.port)).await.unwrap();
    let end = tokio::time::timeout(SOON, silent.read_to_end(&mut Vec::new())).await;
    assert!(end.is_ok(), "still open");

    // No TLS here.
    let mut c = TcpStream::connect(("127.0.0.1", door.port)).await.unwrap();
    let mut request = 8u32.to_be_bytes().to_vec();
    request.extend_from_slice(&80_877_103u32.to_be_bytes());
    c.write_all(&request).await.unwrap();
    assert_eq!(c.read_u8().await.unwrap(), b'N');
}

#[tokio::test]
async fn shutdown_closes_the_console() {
    let Some(pg) = skip() else { return };
    let name = "t11_shutdown";
    let pw = create_tenant(&pg, name).await;
    let door = Door::new();
    let toml = config(&pg, "shutdown_grace = \"3s\"", &[(name, &pw)]) + &door.tcp(ADMIN_PW);
    let mut proxy = start(&toml).await;
    let mut holder = login(&proxy, name, &pw).await;
    holder.query("begin").await;
    let (mut idle, mut pausing) = (door.raw().await, door.raw().await);
    pausing.send_query("PAUSE").await;
    proxy.expect_log(&["\"pool_paused\""]).await;

    proxy.signal("TERM");
    for c in [&mut idle, &mut pausing] {
        // At once, not when the last transaction has ended.
        let m = tokio::time::timeout(Duration::from_secs(1), c.recv()).await;
        let told = error_fields(&m.expect("told in time"));
        assert_eq!(told, ("57P01".into(), SHUTTING_DOWN.into()));
        assert!(c.try_recv().await.is_none());
    }
    // The sessions and the listener learn of it at the same time, in no order.
    eventually("nobody listens", async || {
        TcpStream::connect(("127.0.0.1", door.port)).await.is_err()
    })
    .await;
    assert_eq!(tags(&holder.query("commit").await), "CZ");
    assert!(proxy.wait_exit(Duration::from_secs(3)).await);
    assert_eq!(proxy.exit_code(), Some(0));
}
