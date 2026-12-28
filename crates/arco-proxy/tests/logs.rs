//! The structured log, through the real binary. The tests that need PostgreSQL skip when `ARCO_TEST_PG` is unset.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_postgres::NoTls;

use test_support::raw::RawClient;
use test_support::{
    TempDir, TestPg, TestProxy, admin_client, assert_upstream_encryption, create_tenant,
    parse_log_line, skipped, spawn_proxy, spawn_proxy_with_env, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");

fn pool(name: &str, password: &str) -> String {
    format!(
        "\n[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\npassword = {{ value = \"{password}\" }}\npool_size = 2\n"
    )
}

fn config(pg: &TestPg, pools: &[(&str, &str)]) -> String {
    let mut s = format!("[node]\n{}", pg.upstream("main", 4));
    for (name, password) in pools {
        s += &pool(name, password);
    }
    s
}

async fn connect(
    port: u16,
    name: &str,
    password: &str,
) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
    let (client, conn) = tokio_postgres::Config::new()
        .host("127.0.0.1")
        .port(port)
        .user(name)
        .dbname(name)
        .password(password)
        .connect(NoTls)
        .await?;
    tokio::spawn(conn);
    Ok(client)
}

/// SIGTERM, then every line of the log, each of which must be one JSON object.
async fn stop(mut proxy: TestProxy) -> (String, Vec<Vec<(String, String)>>) {
    proxy.signal("TERM");
    assert!(
        proxy.wait_exit(Duration::from_secs(20)).await,
        "the proxy did not exit"
    );
    assert_eq!(proxy.stderr_lines(), Vec::<String>::new());
    let lines = proxy.stdout_lines();
    let parsed = lines
        .iter()
        .map(|l| parse_log_line(l).unwrap_or_else(|| panic!("not a JSON object: {l}")))
        .collect();
    (lines.join("\n"), parsed)
}

fn field<'a>(line: &'a [(String, String)], key: &str) -> &'a str {
    line.iter()
        .find(|(k, _)| k == key)
        .map_or("", |(_, v)| v.as_str())
}

fn events<'a>(log: &'a [Vec<(String, String)>], name: &str) -> Vec<&'a Vec<(String, String)>> {
    log.iter().filter(|l| field(l, "event") == name).collect()
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let name = "t13_encrypted_logs";
    let pw = create_tenant(&pg, name).await;
    let proxy = spawn_proxy(Path::new(BIN), &config(&pg, &[(name, &pw)])).await;
    let c = connect(proxy.port, name, &pw).await.expect("login");
    c.simple_query("select 1").await.unwrap();
    assert_upstream_encryption(&pg, name).await;
}

#[tokio::test]
async fn no_secret_or_sql_in_logs() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let (good, bad) = ("t7_log_a", "t7_log_b");
    let password = create_tenant(&pg, good).await;
    create_tenant(&pg, bad).await;
    // The second pool holds a password the server refuses.
    let toml = config(&pg, &[(good, &password), (bad, "cfgmarker_pw")]);
    let proxy = spawn_proxy_with_env(Path::new(BIN), &toml, &[("ARCO_LOG", "debug")]).await;
    let port = proxy.port;

    let client = connect(port, good, &password).await.expect("login");
    client
        .simple_query("select 'sqlmarker_simple'")
        .await
        .unwrap();
    client
        .query("select $1::text as sqlmarker_extended", &[&"parammarker"])
        .await
        .unwrap();
    client
        .batch_execute("set application_name = 'setmarker'")
        .await
        .unwrap();
    client
        .batch_execute("select sqlmarker_error")
        .await
        .unwrap_err();
    drop(client);

    for _ in 0..3 {
        assert!(connect(port, good, "wrongmarker_pw").await.is_err());
    }
    assert!(connect(port, bad, "cfgmarker_pw").await.is_err());
    // A startup parameter the server refuses.
    let refused = RawClient::connect_with(
        port,
        196_608,
        &[
            ("user", good),
            ("database", good),
            ("no_such_guc", "startmarker"),
        ],
        &password,
    )
    .await;
    assert!(refused.is_err());
    // Bytes that are not the protocol.
    let mut garbage = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    garbage
        .write_all(b"\x00\x00\x00\x02garbagemarker")
        .await
        .unwrap();
    let mut sink = Vec::new();
    let _ = garbage.read_to_end(&mut sink).await;

    let (text, log) = stop(proxy).await;
    for secret in [
        password.as_str(),
        "wrongmarker",
        "cfgmarker",
        "sqlmarker",
        "parammarker",
        "setmarker",
        "startmarker",
        "garbagemarker",
        "SCRAM-SHA-256$",
    ] {
        assert!(!text.contains(secret), "{secret:?} is in the log:\n{text}");
    }
    for name in [
        "config_loaded",
        "listening",
        "client_connected",
        "client_disconnected",
        "login_failed",
        "server_connect_failed",
        "client_refused",
        "shutdown_started",
        "shutdown",
    ] {
        assert!(!events(&log, name).is_empty(), "no {name}:\n{text}");
    }
    for line in &log {
        assert_eq!(
            line[..3]
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            ["ts", "level", "event"]
        );
    }
    // Three wrong passwords: one line at once, the rest counted and written by shutdown at the latest.
    let failed = events(&log, "login_failed");
    assert_eq!(failed.len(), 2, "{text}");
    assert_eq!(field(failed[0], "database"), good);
    assert_eq!(field(failed[0], "user"), good);
    assert_eq!(field(failed[0], "source"), "127.0.0.1");
    assert_eq!(field(failed[0], "reason"), "wrong_password");
    let counted: u32 = failed
        .iter()
        .map(|l| field(l, "count").parse::<u32>().unwrap())
        .sum();
    assert_eq!(counted, 3);
    let connect_failed = events(&log, "server_connect_failed")[0];
    assert_eq!(field(connect_failed, "database"), bad);
    assert_eq!(field(connect_failed, "upstream"), "main");
    assert_eq!(field(connect_failed, "sqlstate"), "28P01");
    assert!(field(connect_failed, "message").contains("password authentication failed"));
}

#[tokio::test]
async fn nothing_per_connection_or_query_at_info() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let name = "t7_quiet";
    let password = create_tenant(&pg, name).await;
    let proxy = spawn_proxy(Path::new(BIN), &config(&pg, &[(name, &password)])).await;
    for _ in 0..5 {
        let client = connect(proxy.port, name, &password).await.expect("login");
        client.simple_query("select 1").await.unwrap();
        client.query("select $1::int", &[&1i32]).await.unwrap();
    }
    let (text, log) = stop(proxy).await;
    let names: Vec<&str> = log.iter().map(|l| field(l, "event")).collect();
    assert_eq!(
        names,
        ["config_loaded", "listening", "shutdown_started", "shutdown"],
        "{text}"
    );
}

/// What the operator must see of clients and connections that the proxy closes or refuses.
#[tokio::test]
async fn closures_and_refusals_are_logged() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let name = "t7_closed";
    let password = create_tenant(&pg, name).await;
    let node = "[node]\nstartup_timeout = \"1s\"\nquery_wait_timeout = \"200ms\"\n\
                idle_in_transaction_timeout = \"1s\"\nclient_idle_timeout = \"10s\"\n";
    let toml = config(&pg, &[(name, &password)])
        .replacen("[node]\n", node, 1)
        .replace("pool_size = 2", "pool_size = 1");
    let proxy = spawn_proxy_with_env(Path::new(BIN), &toml, &[("ARCO_LOG", "debug")]).await;
    let port = proxy.port;
    let who = format!("\"database\":\"{name}\",\"user\":\"{name}\"");

    // A connection that says nothing is closed at `startup_timeout`.
    let mut silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = silent.read_to_end(&mut Vec::new()).await;
    proxy
        .expect_log(&["\"client_timeout\"", "\"kind\":\"startup\""])
        .await;

    let login = || RawClient::connect(port, name, name, &password);
    let mut idle = login().await.expect("login");
    let mut holder = login().await.expect("login");
    let mut waiter = login().await.expect("login");
    holder.query("begin").await;
    waiter.query("select 1").await;
    proxy.expect_log(&["\"query_wait_timeout\"", &who]).await;
    proxy
        .expect_log(&[
            "\"client_timeout\"",
            "\"kind\":\"idle_in_transaction\",\"source\":\"127.0.0.1\"",
            &who,
        ])
        .await;

    let mut victim = login().await.expect("login");
    victim.query("begin").await;
    let admin = admin_client(&pg, "postgres").await;
    admin
        .execute(
            "select pg_terminate_backend(pid) from pg_stat_activity where usename = $1",
            &[&name],
        )
        .await
        .unwrap();
    victim.send_query("select 1").await;
    proxy
        .expect_log(&["\"server_lost\"", &who, "\"reason\":\"connection_failed\""])
        .await;

    // 10 s of silence.
    let _ = idle.recv().await;
    proxy
        .expect_log(&["\"level\":\"debug\"", "\"kind\":\"idle_session\"", &who])
        .await;
}

/// A configuration whose server is never reached: for what happens before a login.
fn unreached(node: &str) -> String {
    config(&TestPg::nowhere(), &[("app", "app_pw")]).replacen(
        "[node]\n",
        &format!("[node]\n{node}"),
        1,
    )
}

#[tokio::test]
async fn refusals_over_the_cap_are_all_counted() {
    // The silent connection keeps the only place for the whole test.
    let node = "max_unauthenticated = 1\nstartup_timeout = \"60s\"\n";
    let proxy = spawn_proxy(Path::new(BIN), &unreached(node)).await;
    let silent = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    for _ in 0..20 {
        let mut refused = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
        let _ = refused.read_to_end(&mut Vec::new()).await;
    }
    proxy
        .expect_log(&[
            "\"client_refused\"",
            "\"reason\":\"max_unauthenticated\",\"count\":1,\"peer\":",
        ])
        .await;
    drop(silent);
    let (text, log) = stop(proxy).await;
    let refusals = events(&log, "client_refused");
    assert!(refusals.len() < 10, "{text}");
    let counted: u32 = refusals
        .iter()
        .map(|l| field(l, "count").parse::<u32>().unwrap())
        .sum();
    assert_eq!(counted, 20, "{text}");
}

/// A client chooses its user name: the log cuts it to 63 bytes and escapes it.
#[tokio::test]
async fn client_names_are_cut_and_escaped() {
    let proxy = spawn_proxy(Path::new(BIN), &unreached("")).await;
    let hostile = format!(
        "q\"b\\n\nr\re\u{1b}l\u{2028}p\u{2029}o\u{202e}i\u{2066}{}",
        "é".repeat(100)
    );
    assert!(hostile.len() > 200);
    let failed = RawClient::connect(proxy.port, &hostile, "app", "wrong").await;
    assert_eq!(failed.err().expect("refused").0, "28P01");
    let line = proxy.expect_log(&["\"login_failed\""]).await;
    for c in [
        '\u{1b}', '\r', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}',
    ] {
        assert!(!line.contains(c), "{c:?} in {line:?}");
    }
    let members = parse_log_line(&line).expect("a JSON object");
    let user = field(&members, "user");
    assert!(user.len() <= 63 && user.len() >= 62, "{}", user.len());
    assert!(hostile.starts_with(user), "{user:?}");
    assert_eq!(field(&members, "database"), "app");
    assert_eq!(field(&members, "reason"), "unknown_pool");
}

#[tokio::test]
async fn a_limited_login_is_logged() {
    let proxy = spawn_proxy(Path::new(BIN), &unreached("")).await;
    for _ in 0..10 {
        let failed = RawClient::connect(proxy.port, "app", "app", "wrong").await;
        assert_eq!(failed.err().expect("refused").0, "28P01");
    }
    let limited = RawClient::connect(proxy.port, "app", "app", "app_pw").await;
    assert_eq!(limited.err().expect("limited").0, "53300");
    proxy
        .expect_log(&[
            "\"login_limited\"",
            "\"database\":\"app\",\"user\":\"app\",\"source\":\"127.0.0.1\"",
        ])
        .await;
}

/// Sessions that end because of the shutdown still get their last line written.
#[tokio::test]
async fn shutdown_writes_the_end_of_every_session() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let name = "t7_shutdown";
    let password = create_tenant(&pg, name).await;
    let toml = config(&pg, &[(name, &password)]);
    let proxy = spawn_proxy_with_env(Path::new(BIN), &toml, &[("ARCO_LOG", "debug")]).await;
    let mut clients = Vec::new();
    for _ in 0..20 {
        let client = RawClient::connect(proxy.port, name, name, &password).await;
        clients.push(client.expect("login"));
    }
    let (text, log) = stop(proxy).await;
    assert_eq!(events(&log, "client_disconnected").len(), 20, "{text}");
}

/// `--version` alone prints the version of the crate, and needs no configuration.
#[test]
fn the_version_is_printed() {
    let run = |args: &[&str]| {
        let mut command = Command::new(BIN);
        command.args(args).stdin(Stdio::null());
        command.output().expect("run the proxy")
    };
    let out = run(&["--version"]);
    let said = String::from_utf8(out.stdout).unwrap();
    let expected = concat!("arco-proxy ", env!("CARGO_PKG_VERSION"), "\n");
    assert_eq!((out.status.code(), said.as_str()), (Some(0), expected));
    assert!(out.stderr.is_empty());

    let out = run(&["--version", "--config"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

/// Before the configuration is loaded errors are text on stderr; after it they are events on stdout.
#[test]
fn startup_failures() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap();
    let dir = TempDir::new("arco-proxy-logs");
    let path = dir.path().join("arco-proxy.toml");
    let run = |toml: &str| {
        std::fs::write(&path, toml).unwrap();
        Command::new(BIN)
            .arg("--config")
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .expect("run the proxy")
    };

    let out = run("[node]\nno_such_setting = \"cfgmarker\"\n");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(
        text.starts_with("arco-proxy: invalid configuration"),
        "{text}"
    );
    assert!(!text.contains("cfgmarker"), "{text}");

    let out = run(&unreached(&format!("listen = \"{listen}\"\n")));
    assert!(!out.status.success());
    assert!(
        out.stderr.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let log: Vec<_> = text
        .lines()
        .map(|l| parse_log_line(l).unwrap_or_else(|| panic!("not a JSON object: {l}")))
        .collect();
    let failed = events(&log, "startup_failed");
    assert_eq!(failed.len(), 1, "{text}");
    assert_eq!(field(failed[0], "reason"), "listen");
    assert_eq!(field(failed[0], "kind"), "AddrInUse");
    assert_eq!(field(failed[0], "errno"), "98");
    assert_eq!(field(failed[0], "listen"), listen.to_string());
}
