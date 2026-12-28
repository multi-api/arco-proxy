//! The HTTP endpoint through the real binary. The tests that need PostgreSQL skip when `ARCO_TEST_PG` is unset.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use test_support::http::{Response, exchange, get, get_as, read_response};
use test_support::raw::{RawClient, bind, execute, parse, sync, values};
use test_support::{
    TestPg, TestProxy, assert_upstream_encryption, create_tenant, free_port, launch_proxy, skipped,
    spawn_proxy, spawn_proxy_with_env, test_pg,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const HTTP_PW: &str = "marker-http-pw";
/// `arco` and [`HTTP_PW`].
const RIGHT: &str = "Authorization: Basic YXJjbzptYXJrZXItaHR0cC1wdw==\r\n";
/// `arco` and `wrong`.
const WRONG: &str = "Authorization: Basic YXJjbzp3cm9uZw==\r\n";
/// "At once", with room for a busy machine.
const SOON: Duration = Duration::from_secs(5);

/// `[http]` on a loopback address, with `more` lines.
fn http(port: u16, more: &str) -> String {
    format!("\n[http]\nlisten = \"127.0.0.1:{port}\"\n{more}\n")
}

fn password() -> String {
    format!("password = {{ value = \"{HTTP_PW}\" }}")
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

/// A configuration whose server is never reached.
fn unreached(node: &str) -> String {
    config(&TestPg::nowhere(), node, &[("shop", "shop_pw")])
}

async fn start(toml: &str) -> TestProxy {
    spawn_proxy(Path::new(BIN), toml).await
}

async fn login(proxy: &TestProxy, name: &str, password: &str) -> RawClient {
    let c = RawClient::connect(proxy.port, name, name, password).await;
    c.expect("log in")
}

fn skip() -> Option<TestPg> {
    let pg = test_pg();
    if pg.is_none() {
        skipped("ARCO_TEST_PG is not set");
    }
    pg
}

async fn status(port: u16) -> Value {
    let response = get(port, "/status", "").await;
    assert_eq!(response.status, 200, "{}", response.head);
    assert_eq!(response.header("Content-Type"), Some("application/json"));
    serde_json::from_str(&response.body).expect("valid JSON")
}

/// Polls `/status` until `done`.
async fn status_when(port: u16, what: &str, done: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + SOON;
    loop {
        let now = status(port).await;
        if done(&now) {
            return now;
        }
        assert!(Instant::now() < deadline, "not in time: {what}: {now}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What every response has, whatever its status.
fn check_headers(response: &Response) {
    for (name, value) in [
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        ("Connection", "close"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'",
        ),
    ] {
        assert_eq!(response.header(name), Some(value), "{}", response.head);
    }
    let head = response.head.to_ascii_lowercase();
    assert!(!head.contains("access-control"), "{head}");
    assert!(!head.contains("set-cookie"), "{head}");
}

/// The other tests of this file prove something about TLS, or about its absence, only if this holds.
#[tokio::test]
async fn the_upstream_is_encrypted_if_it_should_be() {
    let Some(pg) = skip() else { return };
    let name = "t13_encrypted_http";
    let pw = create_tenant(&pg, name).await;
    let proxy = start(&config(&pg, "", &[(name, &pw)])).await;
    login(&proxy, name, &pw).await.query("select 1").await;
    assert_upstream_encryption(&pg, name).await;
}

#[tokio::test]
async fn healthz_is_200_and_empty_of_state() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    let response = get(port, "/healthz", "").await;
    assert_eq!((response.status, response.body.as_str()), (200, "ok\n"));
    check_headers(&response);
}

#[tokio::test]
async fn healthz_needs_no_password() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, &password()))).await;
    for headers in ["", WRONG, "Origin: http://elsewhere.example\r\n"] {
        let response = get(port, "/healthz", headers).await;
        assert_eq!((response.status, response.body.as_str()), (200, "ok\n"));
    }
}

/// A metric family of the text format.
#[derive(Default)]
struct Family {
    kind: String,
    /// The name with its suffix, the labels and the value.
    samples: Vec<(String, BTreeMap<String, String>, f64)>,
}

/// Reads the text format strictly: each family has its `HELP` and `TYPE` first and its samples together, and no sample
/// is there twice.
fn parse_metrics(text: &str) -> BTreeMap<String, Family> {
    let mut families: BTreeMap<String, Family> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut current = String::new();
    let mut lines = text
        .strip_suffix('\n')
        .expect("ends in a newline")
        .split('\n');
    while let Some(line) = lines.next() {
        if let Some(help) = line.strip_prefix("# HELP ") {
            let (name, help) = help.split_once(' ').expect("a help text");
            assert!(!help.trim().is_empty(), "{line}");
            let kind = lines.next().and_then(|l| l.strip_prefix("# TYPE "));
            let (typed, kind) = kind.expect("TYPE after HELP").split_once(' ').unwrap();
            assert_eq!(typed, name);
            current = name.to_string();
            let family = Family {
                kind: kind.to_string(),
                ..Family::default()
            };
            assert!(families.insert(current.clone(), family).is_none(), "{name}");
            continue;
        }
        let end = line.find(['{', ' ']).expect("a sample");
        let (name, mut rest) = line.split_at(end);
        let mut labels = BTreeMap::new();
        if let Some(inner) = rest.strip_prefix('{') {
            rest = inner;
            loop {
                let (key, value) = rest.split_once("=\"").expect("a label");
                let mut chars = value.char_indices();
                let mut text = String::new();
                let end = loop {
                    match chars.next().expect("a closing quote") {
                        (i, '"') => break i + 1,
                        (_, '\\') => text.push(match chars.next() {
                            Some((_, 'n')) => '\n',
                            Some((_, c @ ('\\' | '"'))) => c,
                            other => panic!("escape {other:?}"),
                        }),
                        (_, c) => text.push(c),
                    }
                };
                assert!(labels.insert(key.to_string(), text).is_none(), "{line}");
                rest = &value[end..];
                match rest.strip_prefix(',') {
                    Some(next) => rest = next,
                    None => break,
                }
            }
            rest = rest.strip_prefix('}').expect("a closing brace");
        }
        let value: f64 = rest.trim_start().parse().expect(line);
        let family = families.get_mut(&current).expect("a family");
        let base = if family.kind == "histogram" {
            let suffixes = ["_bucket", "_sum", "_count"];
            suffixes.iter().find_map(|s| name.strip_suffix(s))
        } else {
            Some(name)
        };
        assert_eq!(base, Some(current.as_str()), "{line}");
        assert!(seen.insert((name.to_string(), labels.clone())), "{line}");
        family.samples.push((name.to_string(), labels, value));
    }
    families
}

fn labels(of: &[(&str, &str)]) -> BTreeMap<String, String> {
    of.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn keys(object: &Value) -> Vec<&str> {
    object
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[tokio::test]
async fn metrics_are_prometheus_text() {
    let Some(pg) = skip() else { return };
    let name = "t12_metrics";
    let pw = create_tenant(&pg, name).await;
    let port = free_port();
    // A second pool whose names need every escape there is.
    let odd = pool("ODD", "x")
        .replacen("database = \"ODD\"", "database = \"a\\\"b\\\\c\\nd<i>\"", 1)
        .replacen("user = \"ODD\"", "user = \"é\"", 1);
    // The first pool has a limit of its own, the second none.
    let limited = config(&pg, "", &[(name, &pw)]) + "max_clients = 9\n";
    let proxy = start(&(limited + &odd + &http(port, ""))).await;
    let mut client = login(&proxy, name, &pw).await;
    for sql in ["begin", "select 1", "commit"] {
        client.query(sql).await;
    }

    let response = get(port, "/metrics", "").await;
    assert_eq!(response.status, 200);
    let kind = response.header("Content-Type");
    assert_eq!(kind, Some("text/plain; version=0.0.4; charset=utf-8"));
    check_headers(&response);
    let families = parse_metrics(&response.body);
    let pool = labels(&[("database", name), ("user", name), ("upstream", "main")]);
    let value = |family: &str, labels: &BTreeMap<String, String>| {
        let family = &families
            .get(family)
            .unwrap_or_else(|| panic!("no {family}"));
        let sample = family.samples.iter().find(|(_, l, _)| l == labels);
        sample.unwrap_or_else(|| panic!("no {labels:?}")).2
    };
    assert_eq!(value("arco_proxy_transactions_total", &pool), 1.0);
    assert_eq!(value("arco_proxy_queries_total", &pool), 3.0);
    assert_eq!(value("arco_proxy_clients_idle", &pool), 1.0);
    assert_eq!(value("arco_proxy_paused", &pool), 0.0);
    assert_eq!(value("arco_proxy_clients", &labels(&[])), 1.0);
    assert_eq!(value("arco_proxy_config_error", &labels(&[])), 0.0);
    let started = value("arco_proxy_started_at_seconds", &labels(&[]));
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs_f64();
    assert!((now - 60.0..now).contains(&started), "{started}");
    let version = labels(&[("version", env!("CARGO_PKG_VERSION"))]);
    assert_eq!(value("arco_proxy_build_info", &version), 1.0);
    let odd = labels(&[
        ("database", "a\"b\\c\nd<i>"),
        ("user", "é"),
        ("upstream", "main"),
    ]);
    assert_eq!(value("arco_proxy_pool_size", &odd), 2.0);

    // Every number of the snapshot is there, by the name it has in `/status`.
    let status = status(port).await;
    let mut expected = BTreeSet::from(["arco_proxy_build_info".to_string()]);
    // Of a pool, those of its clients: without the prefix they would be, or look like, numbers of the node.
    for name in keys(&status["pools"][0]) {
        if ["clients", "max_clients", "clients_refused_total"].contains(&name) {
            expected.insert(format!("arco_proxy_pool_{name}"));
        }
    }
    let objects = [
        (&status["node"], false),
        (&status["pools"][0], true),
        (&status["node"]["upstreams"][0], false),
    ];
    let names = objects.into_iter().flat_map(|(object, pool)| {
        let clients = ["clients", "max_clients", "clients_refused_total"];
        let prefixed = move |name: &&str| pool && clients.contains(name);
        keys(object).into_iter().filter(move |n| !prefixed(n))
    });
    for name in names {
        let texts = [
            "version",
            "upstreams",
            "name",
            "database",
            "user",
            "upstream",
        ];
        if !texts.contains(&name) {
            let unit = if name == "started_at" { "_seconds" } else { "" };
            expected.insert(format!("arco_proxy_{name}{unit}"));
        }
    }
    let served: BTreeSet<_> = families.keys().cloned().collect();
    assert_eq!(served, expected);

    let pool_labels = ["database", "upstream", "user"];
    for (name, family) in &families {
        let kind = match name.as_str() {
            "arco_proxy_wait_seconds" => "histogram",
            n if n.ends_with("_total") => "counter",
            _ => "gauge",
        };
        assert_eq!(family.kind, kind, "{name}");
        assert!(!family.samples.is_empty(), "{name}");
        for (sample, labels, value) in &family.samples {
            assert!(value.is_finite() && *value >= 0.0, "{sample}");
            let mut names: Vec<_> = labels.keys().map(String::as_str).collect();
            let extra = match (name.as_str(), sample.ends_with("_bucket")) {
                ("arco_proxy_build_info", _) => Some("version"),
                ("arco_proxy_refused_total", _) => Some("reason"),
                ("arco_proxy_client_timeouts_total", _) => Some("kind"),
                (_, true) => Some("le"),
                _ => None,
            };
            if let Some(extra) = extra {
                let at = names.iter().position(|n| *n == extra);
                names.remove(at.unwrap_or_else(|| panic!("no {extra}: {labels:?}")));
            }
            let ok = names.is_empty() || names == ["upstream"] || names == pool_labels;
            assert!(ok, "{sample} {labels:?}");
        }
    }

    // The histogram of the pool: cumulative, ending in all of them.
    let wait = &families["arco_proxy_wait_seconds"].samples;
    let mine: Vec<_> = wait
        .iter()
        .filter(|(_, l, _)| l["database"] == name)
        .collect();
    let les: Vec<_> = mine.iter().filter_map(|(_, l, _)| l.get("le")).collect();
    let bounds = [
        "0.001", "0.005", "0.025", "0.1", "0.5", "2", "10", "30", "+Inf",
    ];
    assert_eq!(les, bounds);
    let counts: Vec<_> = mine[..9].iter().map(|(_, _, n)| *n).collect();
    assert!(counts.is_sorted(), "{counts:?}");
    assert_eq!(mine[9].0, "arco_proxy_wait_seconds_sum");
    assert_eq!(mine[10].0, "arco_proxy_wait_seconds_count");
    // The transaction, and the first login of the pool, which learns the parameters of the server.
    assert_eq!((counts[8], mine[10].2), (2.0, 2.0));
}

/// The first question in a spike: how long the client that has waited longest for a server connection has waited. The
/// metric, `/status` and the console tell the same.
#[tokio::test]
async fn the_oldest_wait_is_the_same_everywhere() {
    let Some(pg) = skip() else { return };
    let name = "t14_oldest_wait";
    let pw = create_tenant(&pg, name).await;
    let (port, console) = (free_port(), free_port());
    let admin = format!(
        "\n[admin]\nlisten = \"127.0.0.1:{console}\"\npassword = {{ value = \"marker-admin-pw\" }}\n"
    );
    let toml = config(&pg, "", &[(name, &pw), ("other", "x")]) + &http(port, "") + &admin;
    let proxy = start(&toml).await;
    let (console, conn) = tokio_postgres::Config::new()
        .host("127.0.0.1")
        .port(console)
        .user("arco")
        .password("marker-admin-pw")
        .connect(tokio_postgres::NoTls)
        .await
        .expect("log in to the console");
    tokio::spawn(conn);
    // The metric, `/status` and `SHOW POOLS`, asked in this order, for the pools `other` and `name`.
    let shown = async || {
        let families = parse_metrics(&get(port, "/metrics", "").await.body);
        let samples = &families["arco_proxy_oldest_wait_seconds"].samples;
        let metric = |database: &str| {
            let of = labels(&[
                ("database", database),
                ("user", database),
                ("upstream", "main"),
            ]);
            samples
                .iter()
                .find(|(_, l, _)| *l == of)
                .expect("a sample")
                .2
        };
        let metrics = [metric("other"), metric(name)];
        let status = status(port).await;
        let status = [0, 1].map(|i| status["pools"][i]["oldest_wait_seconds"].as_f64().unwrap());
        let rows = console.simple_query("SHOW POOLS").await.unwrap();
        let rows: Vec<f64> = rows
            .iter()
            .filter_map(|m| match m {
                tokio_postgres::SimpleQueryMessage::Row(r) => r.get("maxwait_us"),
                _ => None,
            })
            .map(|us| us.parse::<f64>().unwrap() / 1e6)
            .collect();
        [metrics, status, [rows[0], rows[1]]]
    };

    // The pool has two connections, and both are taken: nobody waits yet.
    let mut holders = [
        login(&proxy, name, &pw).await,
        login(&proxy, name, &pw).await,
    ];
    for h in &mut holders {
        h.query("begin").await;
    }
    assert_eq!(shown().await, [[0.0; 2]; 3]);

    let (mut first, mut second) = (
        login(&proxy, name, &pw).await,
        login(&proxy, name, &pw).await,
    );
    first.send_query("select 1").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    second.send_query("select 1").await;
    status_when(port, "both wait", |s| s["pools"][1]["clients_waiting"] == 2).await;
    let waits = shown().await;
    for [other, mine] in waits {
        assert_eq!(other, 0.0);
        // Of the first of them, not of the second.
        assert!((0.5..5.0).contains(&mine), "{waits:?}");
    }
    // One clock, read three times.
    let [metric, status, row] = waits.map(|[_, mine]| mine);
    assert!(metric <= status && status <= row + 1e-6, "{waits:?}");

    for h in &mut holders {
        h.query("commit").await;
    }
    first.until_ready().await;
    second.until_ready().await;
    assert_eq!(shown().await, [[0.0; 2]; 3]);
}

#[tokio::test]
async fn the_client_limit_is_in_status_and_metrics() {
    let Some(pg) = skip() else { return };
    let (limited, free) = ("t21_http_limited", "t21_http_free");
    let pw = create_tenant(&pg, limited).await;
    let port = free_port();
    let toml = config(&pg, "", &[(limited, &pw)])
        + "max_clients = 2\n"
        + &pool(free, "x")
        + &http(port, "");
    let proxy = start(&toml).await;
    let _one = login(&proxy, limited, &pw).await;
    let two = login(&proxy, limited, &pw).await;
    let refused = RawClient::connect(proxy.port, limited, limited, &pw).await;
    assert!(refused.is_err());
    drop(two);

    let s = status_when(port, "one left", |s| s["pools"][1]["clients"] == 1).await;
    let shown = |i: usize| {
        [
            "database",
            "clients",
            "max_clients",
            "clients_refused_total",
        ]
        .map(|key| s["pools"][i].get(key).cloned().expect(key))
    };
    assert_eq!(shown(0), [json!(free), json!(0), json!(null), json!(0)]);
    assert_eq!(shown(1), [json!(limited), json!(1), json!(2), json!(1)]);

    let families = parse_metrics(&get(port, "/metrics", "").await.body);
    let of = |name: &str| labels(&[("database", name), ("user", name), ("upstream", "main")]);
    let samples = |family: &str| -> Vec<_> {
        let found = families.get(family);
        let samples = &found.unwrap_or_else(|| panic!("no {family}")).samples;
        samples.iter().map(|(_, l, v)| (l.clone(), *v)).collect()
    };
    assert_eq!(
        samples("arco_proxy_pool_clients"),
        [(of(free), 0.0), (of(limited), 1.0)]
    );
    assert_eq!(samples("arco_proxy_pool_max_clients"), [(of(limited), 2.0)]);
    assert_eq!(
        samples("arco_proxy_pool_clients_refused_total"),
        [(of(free), 0.0), (of(limited), 1.0)]
    );
}

/// The members of a JSON object, in the order of the text.
fn has_keys(object: &Value, wanted: &[&str]) {
    let wanted: BTreeSet<_> = wanted.iter().copied().collect();
    assert_eq!(BTreeSet::from_iter(keys(object)), wanted);
}

#[tokio::test]
async fn status_json_matches_the_snapshot() {
    let Some(pg) = skip() else { return };
    let name = "t12_status";
    let pw = create_tenant(&pg, name).await;
    let port = free_port();
    let toml = config(&pg, "max_clients = 77", &[(name, &pw), ("other", "x")]) + &http(port, "");
    let proxy = start(&toml).await;
    let mut client = login(&proxy, name, &pw).await;
    client.query("begin").await;
    let backend = values(&client.query("select pg_backend_pid()").await).remove(0);
    let mut idle = login(&proxy, name, &pw).await;
    idle.query("select 1").await;
    let _ = RawClient::connect(proxy.port, "nobody", "nowhere", "wrong").await;

    let s = status_when(port, "both idle again", |s| {
        s["pools"][1]["servers_idle"] == 1
    })
    .await;
    has_keys(
        &s,
        &[
            "time",
            "node",
            "pools",
            "clients",
            "clients_total",
            "servers",
            "servers_total",
        ],
    );
    let node = &s["node"];
    assert_eq!(node["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(node["clients"], 2);
    assert_eq!(node["max_clients"], 77);
    assert_eq!(node["config_generation"], 1);
    assert_eq!(node["config_error"], Value::Null);
    assert_eq!(node["login_failures_unknown_total"], 1);
    assert_eq!(node["refused_total"]["max_clients"], 0);
    assert_eq!(node["upstreams"][0]["name"], "main");
    assert_eq!(node["upstreams"][0]["servers"], 2);
    assert_eq!(node["upstreams"][0]["upstream_max"], 4);
    let started = node["started_at"].as_str().unwrap();
    assert!(started.ends_with('Z') && started < s["time"].as_str().unwrap());

    let pools = s["pools"].as_array().unwrap();
    assert_eq!((pools.len(), &pools[0]["database"]), (2, &"other".into()));
    let pool = &pools[1];
    assert_eq!(pool["database"], name);
    assert_eq!(pool["upstream"], "main");
    assert_eq!(pool["paused"], false);
    assert_eq!(pool["clients_active"], 1);
    assert_eq!(pool["servers_active"], 1);
    assert_eq!(pool["client_timeouts_total"]["write"], 0);
    // Two for the clients, one for the first login of the pool.
    assert_eq!(pool["wait_seconds"]["count"], 3);
    let buckets = pool["wait_seconds"]["buckets"].as_array().unwrap();
    assert_eq!((buckets.len(), &buckets[7][0]), (8, &30.into()));
    assert!(pool["oldest_transaction_seconds"].as_f64().unwrap() > 0.0);

    assert_eq!(
        (&s["clients_total"], &s["servers_total"]),
        (&2.into(), &2.into())
    );
    let row = &s["clients"][0];
    has_keys(
        row,
        &[
            "pid",
            "database",
            "user",
            "source",
            "state",
            "connected_seconds",
            "state_seconds",
            "tls",
        ],
    );
    assert_eq!(row["pid"], client.backend_key.0);
    assert_eq!(row["state"], "in_transaction");
    assert_eq!(row["tls"], false);
    let servers = s["servers"].as_array().unwrap();
    let mine = servers.iter().find(|r| r["state"] == "active").unwrap();
    has_keys(
        mine,
        &[
            "pool",
            "backend_pid",
            "state",
            "age_seconds",
            "idle_seconds",
            "statements",
        ],
    );
    assert_eq!(mine["pool"]["database"], name);
    assert_eq!(mine["backend_pid"].to_string(), backend);
}

/// The page is there with a proxy that has pools, clients and a rejected reload, and needs nothing from elsewhere.
#[tokio::test]
async fn status_page_is_served_and_self_contained() {
    let Some(pg) = skip() else { return };
    let name = "t12_page";
    let pw = create_tenant(&pg, name).await;
    let port = free_port();
    let toml = config(&pg, "", &[(name, &pw), ("other", "x")]) + &http(port, "");
    let proxy = start(&toml).await;
    let _client = login(&proxy, name, &pw).await;
    proxy.rewrite_config(&(toml.clone() + "\n[[pools]]\nbogus = \"<b>marker</b>\"\n"));
    proxy.signal("HUP");
    let rejected = status_when(port, "a rejected reload", |s| {
        s["node"]["config_error"].is_string()
    });
    let rejected = rejected.await;
    assert_eq!(rejected["node"]["config_generation"], 1);
    assert_eq!(rejected["node"]["clients"], 1);
    assert!(!rejected.to_string().contains("marker"));
    let metrics = parse_metrics(&get(port, "/metrics", "").await.body);
    assert_eq!(metrics["arco_proxy_config_error"].samples[0].2, 1.0);

    let page = get(port, "/", "").await;
    for (path, kind) in [
        ("/", "text/html; charset=utf-8"),
        ("/status.js", "text/javascript; charset=utf-8"),
        ("/status.css", "text/css; charset=utf-8"),
    ] {
        let file = get(port, path, "").await;
        assert_eq!(file.status, 200, "{path}");
        assert_eq!(file.header("Content-Type"), Some(kind));
        check_headers(&file);
        let length = file.header("Content-Length").unwrap();
        assert_eq!(length.parse(), Ok(file.body.len()));
        for elsewhere in ["http://", "https://", "url(", "@import", "\"//", "import("] {
            assert!(!file.body.contains(elsewhere), "{elsewhere} in {path}");
        }
        // What the policy forbids, and what would read a name as HTML.
        for forbidden in [
            " style=",
            "<style",
            " onclick",
            " onload",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "javascript:",
        ] {
            assert!(!file.body.contains(forbidden), "{forbidden} in {path}");
        }
    }
    let tags: Vec<_> = page.body.match_indices("<script").collect();
    assert_eq!(tags.len(), 1);
    assert!(
        page.body
            .contains("<script src=\"/status.js\" defer></script>")
    );
    assert!(page.body.contains("href=\"/status.css\""));
    assert!(!page.body.contains("<form") && !page.body.contains("<input"));
}

#[tokio::test]
async fn status_page_off_returns_404() {
    let port = free_port();
    let toml = unreached("") + &http(port, "status_page = false");
    let proxy = start(&toml).await;
    for path in ["/", "/status.js", "/status.css"] {
        assert_eq!(get(port, path, "").await.status, 404, "{path}");
    }
    for path in ["/metrics", "/status", "/healthz"] {
        assert_eq!(get(port, path, "").await.status, 200, "{path}");
    }
    // A reload turns it on.
    proxy.rewrite_config(&toml.replace("status_page = false", "status_page = true"));
    proxy.signal("HUP");
    status_when(port, "the reload", |s| s["node"]["config_generation"] == 2).await;
    assert_eq!(get(port, "/", "").await.status, 200);
}

#[tokio::test]
async fn password_is_required_off_loopback_paths() {
    let port = free_port();
    let toml = unreached("") + &http(port, &password());
    let proxy = start(&toml).await;
    // The user `Arco`; no colon; not base64; another scheme; nothing at all.
    let bad = [
        "",
        WRONG,
        "Authorization: Basic QXJjbzptYXJrZXItaHR0cC1wdw==\r\n",
        "Authorization: Basic YXJjbw==\r\n",
        "Authorization: Basic !\r\n",
        "Authorization: Bearer marker-http-pw\r\n",
        "Authorization:\r\n",
    ];
    for path in ["/", "/status", "/status.js", "/metrics", "/nothing"] {
        let response = get(port, path, "").await;
        assert_eq!(response.status, 401, "{path}");
        let challenge = response.header("WWW-Authenticate");
        assert_eq!(challenge, Some("Basic realm=\"arco-proxy\""));
        check_headers(&response);
    }
    let bodies: BTreeSet<_> = {
        let mut all = BTreeSet::new();
        for headers in bad {
            let response = get(port, "/status", headers).await;
            assert_eq!(response.status, 401, "{headers:?}");
            all.insert(response.head + &response.body);
        }
        all
    };
    assert_eq!(bodies.len(), 1, "no hint of what was wrong: {bodies:?}");
    for path in ["/", "/status", "/status.js", "/metrics"] {
        assert_eq!(get(port, path, RIGHT).await.status, 200, "{path}");
    }
    // The name of the scheme and of the header have no case.
    let odd = RIGHT.replace("Authorization: Basic", "aUTHORIZATION:basic");
    assert_eq!(get(port, "/status", &odd).await.status, 200);
    proxy
        .expect_log(&["\"http_refused\"", "\"reason\":\"auth\"", "\"peer\":"])
        .await;

    // A new password holds at once.
    proxy.rewrite_config(&toml.replace(HTTP_PW, "wrong"));
    proxy.signal("HUP");
    proxy
        .expect_log(&["\"config_loaded\"", "\"generation\":2"])
        .await;
    assert_eq!(get(port, "/status", RIGHT).await.status, 401);
    assert_eq!(get(port, "/status", WRONG).await.status, 200);
}

#[tokio::test]
async fn guessing_the_password_is_limited() {
    let port = free_port();
    let proxy = start(&(unreached("") + &http(port, &password()))).await;
    // Right ones, and requests without any, are not failures.
    for _ in 0..12 {
        assert_eq!(get(port, "/status", RIGHT).await.status, 200);
        assert_eq!(get(port, "/status", "").await.status, 401);
    }
    for _ in 0..10 {
        assert_eq!(get(port, "/status", WRONG).await.status, 401);
    }
    for headers in [WRONG, RIGHT] {
        let response = get(port, "/status", headers).await;
        assert_eq!(response.status, 429);
        assert_eq!(response.header("Retry-After"), Some("60"));
    }
    assert_eq!(get(port, "/healthz", "").await.status, 200);
    // Logins of clients know nothing of it.
    let tenant = RawClient::connect(proxy.port, "arco", "arco", "x").await;
    assert_eq!(tenant.err().unwrap().0, "28P01", "not limited");
}

#[tokio::test]
async fn only_get_and_head() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    for method in ["POST", "PUT", "DELETE", "OPTIONS", "get", "CONNECT"] {
        let request = format!("{method} /status HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc");
        let response = exchange(port, request.as_bytes()).await.expect("answer");
        assert_eq!(response.status, 405, "{method}");
        assert_eq!(response.header("Allow"), Some("GET, HEAD"));
        check_headers(&response);
    }
    for path in ["/", "/healthz", "/metrics", "/nothing"] {
        let request = format!("HEAD {path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
        let head = exchange(port, request.as_bytes()).await.expect("answer");
        let full = get(port, path, "").await;
        assert_eq!((head.status, head.body.as_str()), (full.status, ""));
        assert_ne!(head.header("Content-Length"), Some("0"));
    }
    for request in [
        "GET\r\n\r\n",
        "GET /healthz\r\n\r\n",
        "GET /healthz HTTP/2\r\n\r\n",
        "GET /a b HTTP/1.1\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nno colon\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nA: b\r\n folded\r\n\r\n",
        "\r\n\r\n",
    ] {
        let response = exchange(port, request.as_bytes()).await.expect("answer");
        assert_eq!(response.status, 400, "{request:?}");
    }
    // A header that comes in pieces, and a second request on the connection, which is not served.
    let mut slow = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for piece in ["GET /healthz HT", "TP/1.1\r\nA: b\r", "\n\r", "\n"] {
        slow.write_all(piece.as_bytes()).await.unwrap();
        slow.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(read_response(&mut slow).await.expect("answer").status, 200);
    let two = "GET /healthz HTTP/1.1\r\n\r\n".repeat(2);
    let response = exchange(port, two.as_bytes()).await.expect("answer");
    assert_eq!(response.body, "ok\n");
}

#[tokio::test]
async fn unknown_path_is_404() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    for path in [
        "/marker",
        "/status/",
        "/../arco-proxy.toml",
        "//",
        "/status.html",
        "*",
        "http://x/status",
    ] {
        let response = get(port, path, "").await;
        assert_eq!(response.status, 404, "{path}");
        assert!(!response.body.contains("marker"));
        check_headers(&response);
    }
    assert_eq!(get(port, "/healthz?probe=1", "").await.status, 200);
}

#[tokio::test]
async fn other_origins_are_refused() {
    let port = free_port();
    let proxy = start(&(unreached("") + &http(port, ""))).await;
    for origin in [
        "http://elsewhere.example".to_string(),
        "null".to_string(),
        "http://127.0.0.1".to_string(),
        format!("https://127.0.0.1:{port}"),
        // What the client says its host is counts for nothing.
        "http://proxy.example".to_string(),
        format!("http://127.0.0.1:{port}.elsewhere.example"),
        String::new(),
    ] {
        for path in ["/", "/status", "/metrics"] {
            let response = get(port, path, &format!("Origin: {origin}\r\n")).await;
            assert_eq!(response.status, 403, "{origin} {path}");
            check_headers(&response);
        }
    }
    for own in ["127.0.0.1", "localhost"] {
        let own = format!("Origin: http://{own}:{port}\r\n");
        let response = get(port, "/status", &own).await;
        assert_eq!(response.status, 200, "{own}");
        check_headers(&response);
        // One that is its own does not vouch for a second one.
        let two = own + "Origin: http://elsewhere.example\r\n";
        assert_eq!(get(port, "/status", &two).await.status, 403);
    }
    proxy
        .expect_log(&["\"http_refused\"", "\"reason\":\"origin\""])
        .await;
}

#[tokio::test]
async fn slow_or_huge_http_request_is_dropped() {
    let Some(pg) = skip() else { return };
    let name = "t12_slow";
    let pw = create_tenant(&pg, name).await;
    let port = free_port();
    let proxy = start(&(config(&pg, "", &[(name, &pw)]) + &http(port, ""))).await;
    let mut client = login(&proxy, name, &pw).await;

    let huge = format!("GET / HTTP/1.1\r\nA: {}\r\n\r\n", "x".repeat(1 << 20));
    let response = exchange(port, huge.as_bytes()).await.expect("answer");
    assert_eq!(response.status, 431);
    check_headers(&response);
    proxy
        .expect_log(&["\"http_refused\"", "\"reason\":\"too_large\""])
        .await;
    // The largest that is read.
    let fill = |size: usize| {
        let frame = "GET /healthz HTTP/1.1\r\nA: \r\n\r\n".len();
        format!(
            "GET /healthz HTTP/1.1\r\nA: {}\r\n\r\n",
            "x".repeat(size - frame)
        )
    };
    let most = exchange(port, fill(8192).as_bytes()).await.expect("answer");
    assert_eq!(most.status, 200);
    let more = exchange(port, fill(8193).as_bytes()).await.expect("answer");
    assert_eq!(more.status, 431);

    // Of 100 that say nothing, 32 are waited for, 4 more for a second, and the others are refused at once. What is seen
    // of that counts only if the machine was fast enough to look before the time of the first ones was over.
    let mut held = Vec::new();
    for round in 0.. {
        assert!(round < 5, "the machine is too slow for this test");
        held.clear();
        // Until the places of the last round are free.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let begun = Instant::now();
        for _ in 0..32 {
            held.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        let mut spare = Vec::new();
        for _ in 0..4 {
            spare.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        let mut refused = Vec::new();
        for _ in 0..64 {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            refused.push(read_response(&mut s).await.map(|r| r.status));
        }
        let at_once = begun.elapsed() < Duration::from_millis(900);
        assert_eq!(values(&client.query("select 1").await), ["1"]);
        for s in &mut spare {
            refused.push(read_response(s).await.map(|r| r.status));
        }
        // Their places are free once they have left.
        drop(spare);
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The health check has places of its own, and nothing else has.
        let mut answers = Vec::new();
        for path in ["/healthz", "/status", "/metrics", "/", "/healthz"] {
            answers.push(get(port, path, "").await.status);
        }
        let post = b"POST /healthz HTTP/1.1\r\n\r\n";
        answers.push(exchange(port, post).await.expect("answer").status);
        assert_eq!(values(&client.query("select 1").await), ["1"]);
        if at_once && begun.elapsed() < Duration::from_millis(4500) {
            assert_eq!(refused, [Some(503); 68]);
            assert_eq!(answers, [200, 503, 503, 503, 200, 503]);
            break;
        }
    }
    proxy
        .expect_log(&["\"http_refused\"", "\"reason\":\"busy\""])
        .await;
    // One of the 32 sends a byte now and then: that gives it no more time.
    let mut dribbling = held.pop().unwrap();
    let dribble = tokio::spawn(async move {
        while dribbling.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let patience = Duration::from_secs(20);
    let mut last = held.pop().unwrap();
    let end = tokio::time::timeout(patience, last.read(&mut [0; 1])).await;
    assert_eq!(end.expect("closed in time").unwrap(), 0);
    let end = tokio::time::timeout(patience, dribble).await;
    end.expect("closed in time").unwrap();
    proxy
        .expect_log(&["\"http_refused\"", "\"reason\":\"timeout\""])
        .await;
    assert_eq!(get(port, "/status", "").await.status, 200);
    assert_eq!(values(&client.query("select 1").await), ["1"]);
}

/// Takes every ordinary place with a connection that says nothing: what comes next gets a spare one.
async fn occupy_places(port: u16) -> Vec<TcpStream> {
    let mut held = Vec::new();
    for _ in 0..32 {
        held.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    held
}

#[tokio::test]
async fn a_refused_head_request_gets_no_body_in_a_spare_place() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    let _held = occupy_places(port).await;
    for path in ["/status", "/healthz"] {
        let request = format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let response = exchange(port, request.as_bytes()).await.expect("answer");
        let status = if path == "/healthz" { 200 } else { 503 };
        assert_eq!(
            (response.status, response.body.as_str()),
            (status, ""),
            "{path}"
        );
    }
}

/// A socket closed with unread bytes is reset, and the client may lose the response: what still comes has to be read.
#[tokio::test]
async fn a_spare_place_reads_what_still_comes() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    let _held = occupy_places(port).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = b"POST /healthz HTTP/1.1\r\nContent-Length: 3000\r\n\r\n";
    s.write_all(head).await.unwrap();
    let response = read_response(&mut s).await.expect("answer");
    assert_eq!(response.status, 503);
    // The body comes after the response: against a closed socket the first piece draws a reset and the next one fails.
    for piece in 0..3 {
        let sent = s.write_all(&[b'x'; 1000]).await;
        assert!(sent.is_ok(), "piece {piece}: {sent:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A page of another site whose name was made to lead here is of the same origin for the browser, which then sends no
/// `Origin`. Only the name tells.
#[tokio::test]
async fn without_a_password_only_an_address_is_a_host() {
    const PATHS: [&str; 5] = ["/", "/status", "/metrics", "/status.js", "/status.css"];
    let port = free_port();
    let proxy = start(&(unreached("") + &http(port, ""))).await;
    for host in [
        "evil.example".to_string(),
        format!("evil.example:{port}"),
        format!("127.0.0.1.evil.example:{port}"),
        "localhost.evil.example".into(),
        "127.0.0.1:x".into(),
        "localhost:".into(),
        "evil@127.0.0.1".into(),
        "[::1".into(),
        String::new(),
    ] {
        for path in PATHS {
            let response = get_as(port, &host, path, "").await;
            assert_eq!(response.status, 403, "{host:?} {path}");
            check_headers(&response);
        }
        assert_eq!(get_as(port, &host, "/healthz", "").await.status, 200);
    }
    for host in [
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
        "[::1]".into(),
        format!("localhost:{port}"),
        "LocalHost".into(),
    ] {
        for path in PATHS {
            let response = get_as(port, &host, path, "").await;
            assert_eq!(response.status, 200, "{host:?} {path}");
        }
        // A good one does not vouch for a second one.
        let two = get_as(port, &host, "/status", "Host: evil.example\r\n").await;
        assert_eq!(two.status, 403);
    }
    let none = exchange(port, b"GET /status HTTP/1.0\r\n\r\n").await;
    assert_eq!(none.expect("answer").status, 403);
    proxy
        .expect_log(&["\"http_refused\"", "\"reason\":\"origin\""])
        .await;
}

#[tokio::test]
async fn with_a_password_the_host_can_have_any_name() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, &password()))).await;
    for path in ["/", "/status", "/metrics", "/status.js", "/status.css"] {
        let named = get_as(port, "proxy.example", path, RIGHT).await;
        assert_eq!(named.status, 200, "{path}");
        let unknown = get_as(port, "proxy.example", path, "").await;
        assert_eq!(unknown.status, 401, "{path}");
    }
}

/// A response far larger than the buffers of the sockets, which nobody reads.
#[tokio::test]
async fn a_reader_that_stops_is_closed() {
    let port = free_port();
    let long = "n".repeat(300_000);
    let toml = unreached("").replacen("database = \"shop\"", &format!("database = \"{long}\""), 1);
    let proxy = start(&(toml + &http(port, ""))).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let begun = Instant::now();
    let timeout = ["\"http_refused\"", "\"reason\":\"timeout\""];
    proxy
        .expect_log_after(0, &timeout, Duration::from_secs(20))
        .await;
    assert!(begun.elapsed() > Duration::from_secs(9), "{begun:?}");
    assert_eq!(get(port, "/healthz", "").await.status, 200);
}

#[tokio::test]
async fn no_secret_in_any_response() {
    let Some(pg) = skip() else { return };
    let name = "t12_secret";
    let pw = create_tenant(&pg, name).await;
    let port = free_port();
    let toml = config(&pg, "", &[(name, &pw), ("other", "marker-pool-pw")])
        + "\n[admin]\nlisten = \"127.0.0.1:"
        + &free_port().to_string()
        + "\"\npassword = { value = \"marker-admin-pw\" }\n"
        + &http(port, &password());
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
    let _ = RawClient::connect(proxy.port, "marker-user", "marker-database", "x").await;
    // A file with an error that quotes secrets.
    proxy.rewrite_config(&toml.replace("pool_size = 2", "pool_size = \"marker-size\""));
    proxy.signal("HUP");
    proxy.expect_log(&["\"config_rejected\""]).await;

    let mut seen = String::new();
    let typed = "X-Marker: marker-header\r\nCookie: marker-cookie\r\n";
    for path in [
        "/",
        "/status",
        "/status.js",
        "/status.css",
        "/metrics",
        "/healthz",
        "/marker-path",
    ] {
        for headers in [
            typed.to_string(),
            format!("{typed}{RIGHT}"),
            format!("{typed}{WRONG}"),
        ] {
            let response = get(port, path, &headers).await;
            seen += &response.head;
            seen += &response.body;
        }
    }
    let requests = [
        "marker-method / HTTP/1.1\r\n\r\n".to_string(),
        format!("GET / HTTP/1.1\r\nmarker: {}", "marker".repeat(2000)),
        "GET / HTTP/1.1\r\nOrigin: marker-origin\r\n\r\n".to_string(),
    ];
    for request in requests {
        let response = exchange(port, request.as_bytes()).await.expect("answer");
        seen += &response.head;
        seen += &response.body;
    }
    assert!(seen.contains(name) && seen.contains("in_transaction"));
    assert!(seen.contains("invalid configuration"), "the reload's error");
    let log = proxy
        .stdout_lines()
        .join("\n")
        .replace("marker-user", "")
        .replace("marker-database", "");
    let key = &client.backend_key.1;
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let decimal = u32::from_be_bytes(key[..].try_into().unwrap()).to_string();
    for secret in [
        "marker",
        "YXJjbzpt",
        pw.as_str(),
        hex.as_str(),
        decimal.as_str(),
    ] {
        assert!(!seen.contains(secret), "{secret:?} in {seen}");
        assert!(!log.contains(secret), "{secret:?} in {log}");
    }
}

/// Load balancers see the drain; everything else is over.
#[tokio::test]
async fn healthz_fails_during_the_drain() {
    let Some(pg) = skip() else { return };
    let name = "t12_drain";
    let pw = create_tenant(&pg, name).await;
    let port = free_port();
    let mut proxy = start(&(config(&pg, "", &[(name, &pw)]) + &http(port, ""))).await;
    let mut holder = login(&proxy, name, &pw).await;
    holder.query("begin").await;
    proxy.signal("TERM");
    proxy.expect_log(&["\"shutdown_started\""]).await;
    let deadline = Instant::now() + SOON;
    while get(port, "/healthz", "").await.status != 503 {
        assert!(Instant::now() < deadline);
    }
    for path in ["/healthz", "/status", "/metrics", "/"] {
        let response = get(port, path, "").await;
        assert_eq!(response.status, 503, "{path}");
        assert!(!response.body.contains(name));
        check_headers(&response);
    }
    // One that never sends its request does not hold up the exit.
    let _silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    holder.query("commit").await;
    assert!(proxy.wait_exit(Duration::from_secs(3)).await);
    assert_eq!(proxy.exit_code(), Some(0));
    let log = proxy.stdout_lines();
    assert!(log.last().unwrap().contains("\"shutdown\""), "{log:?}");
}

#[tokio::test]
async fn an_address_in_use_stops_the_start() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap();
    let toml = unreached("") + &http(listen.port(), "");
    let mut proxy = launch_proxy(Path::new(BIN), &toml, &[]);
    assert!(proxy.wait_exit(SOON).await);
    assert_ne!(proxy.exit_code(), Some(0));
    let listen = format!("\"listen\":\"{listen}\"");
    let line = ["\"startup_failed\"", "\"reason\":\"http_listen\"", &listen];
    proxy.expect_log(&line).await;
}

/// The dashboard is JSON, names no metric that is not served and no data source of its own.
#[tokio::test]
async fn the_dashboard_uses_metrics_that_exist() {
    let text = include_str!("../../../grafana/arco-proxy.json");
    let dashboard: Value = serde_json::from_str(text).expect("valid JSON");
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    let families = parse_metrics(&get(port, "/metrics", "").await.body);
    let mut used = BTreeSet::new();
    let mut sources = 0;
    let mut left = vec![&dashboard];
    while let Some(value) = left.pop() {
        match value {
            Value::Object(o) => {
                if let Some(source) = o.get("datasource") {
                    assert_eq!(source["uid"], "${datasource}");
                    sources += 1;
                }
                left.extend(o.values());
            }
            Value::Array(a) => left.extend(a),
            Value::String(s) => {
                let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
                let words = s
                    .split(|c| !word(c))
                    .filter(|w| w.starts_with("arco_proxy_"));
                used.extend(words.map(str::to_string));
            }
            _ => {}
        }
    }
    assert!(dashboard.get("uid").is_none(), "Grafana gives it one");
    assert!(sources > 5 && used.len() > 10, "{used:?}");
    for name in &used {
        let family = name.strip_suffix("_bucket").unwrap_or(name);
        assert!(families.contains_key(family), "{name} is not served");
    }
}

/// The tables of metrics in `docs/operations.md` name what is served, all of it and nothing else. The rest of the page,
/// such as what it says to watch, names no other metric either.
#[tokio::test]
async fn the_operations_page_lists_the_metrics_that_exist() {
    let port = free_port();
    let _proxy = start(&(unreached("") + &http(port, ""))).await;
    let families = parse_metrics(&get(port, "/metrics", "").await.body);
    let served: BTreeSet<&str> = families.keys().map(String::as_str).collect();
    let page = include_str!("../../../docs/operations.md");
    let names = |text: &'static str| {
        let words = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        words.filter(|w| w.starts_with("arco_proxy_"))
    };
    let (_, tables) = page.split_once("\n## Metrics\n").expect("the section");
    let tables = tables.split("\n## ").next().unwrap_or_default();
    let listed: BTreeSet<&str> = tables
        .lines()
        .filter(|line| line.starts_with("| `arco_proxy_"))
        .filter_map(|line| line.split('|').nth(1))
        .flat_map(names)
        .collect();
    assert_eq!(listed, served);
    for name in names(page) {
        assert!(served.contains(name), "{name} is not served");
    }
}
