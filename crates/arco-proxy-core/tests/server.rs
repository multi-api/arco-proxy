//! Integration tests for the upstream connection. They need the throwaway PostgreSQL (`scripts/test-pg.sh up`).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use arco_proxy_core::Secret;
use arco_proxy_core::config::{PoolConfig, PoolKey, Upstream, UpstreamTls};
use arco_proxy_core::fuzzing::{SETTINGS_ANSWER_BYTES, settings_answer, settings_question};
use arco_proxy_core::server::{ServerConn, ServerError};
use arco_proxy_core::session::params::{ParamState, classify};
use bytes::Bytes;
use test_support::{
    TEST_CA, TestPg, admin_client, assert_upstream_encryption, create_tenant, create_tenant_md5,
    plain_pg, skipped, superuser_password, test_pg, test_pg_tls,
};

const TIMEOUT: Duration = Duration::from_secs(10);

fn upstream(pg: &TestPg, tls: UpstreamTls) -> Upstream {
    Upstream {
        host: pg.host.clone(),
        port: pg.port,
        upstream_max: 10,
        tls,
    }
}

/// How [`test_pg`] is to be connected to.
fn chosen(pg: &TestPg) -> Upstream {
    let tls = match pg.tls {
        test_support::UpstreamTls::Disable => UpstreamTls::Disable,
        test_support::UpstreamTls::Require => UpstreamTls::Require,
        test_support::UpstreamTls::VerifyFull => UpstreamTls::VerifyFull {
            extra_ca_pem: Some(ca_pem()),
        },
    };
    upstream(pg, tls)
}

fn pool(user: &str, database: &str, password: &str) -> PoolConfig {
    PoolConfig {
        key: PoolKey {
            database: database.into(),
            user: user.into(),
        },
        upstream: "main".into(),
        upstream_database: database.into(),
        password: Secret::new(password.into()),
        pool_size: 2,
        max_clients: None,
    }
}

fn ca_pem() -> Vec<u8> {
    std::fs::read(TEST_CA).expect("read .test-certs/ca.crt (run scripts/test-pg.sh up)")
}

#[tokio::test]
async fn connects_with_scram() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant(&pg, "t4_scram").await;
    let params = [("application_name".to_string(), "arco-test".to_string())];
    let mut conn = ServerConn::connect(
        &chosen(&pg),
        &pool("t4_scram", "t4_scram", &pw),
        &params,
        TIMEOUT,
    )
    .await
    .expect("connect");
    conn.simple("select 1").await.expect("select 1");
    assert_ne!(conn.backend_pid, 0);
    assert!(!conn.backend_key.is_empty());
    assert!(conn.params.contains_key("server_version"));
    assert_eq!(conn.params["application_name"], "arco-test");
    assert_eq!(conn.tx_status(), b'I');
    assert_eq!(conn.pool().user, "t4_scram");
    // The other tests on `chosen` prove something about TLS, or about its absence, only if this holds.
    assert_upstream_encryption(&pg, "t4_scram").await;
}

#[tokio::test]
async fn connects_with_md5() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant_md5(&pg, "t4_md5").await;
    let mut conn = ServerConn::connect(&chosen(&pg), &pool("t4_md5", "t4_md5", &pw), &[], TIMEOUT)
        .await
        .expect("connect");
    conn.simple("select 1").await.expect("select 1");
}

#[tokio::test]
async fn wrong_password_is_auth_error() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    create_tenant(&pg, "t4_wrongpw").await;
    let bad = "definitely-not-the-password";
    let err = ServerConn::connect(
        &chosen(&pg),
        &pool("t4_wrongpw", "t4_wrongpw", bad),
        &[],
        TIMEOUT,
    )
    .await
    .expect_err("must fail");
    assert!(matches!(err, ServerError::Auth(_)), "got {err:?}");
    assert!(!format!("{err:?} {err}").contains(bad));
}

#[tokio::test]
async fn unknown_database_is_fatal_with_sqlstate() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant(&pg, "t4_nodb").await;
    let mut p = pool("t4_nodb", "t4_nodb", &pw);
    p.upstream_database = "t4_does_not_exist".into();
    let err = ServerConn::connect(&chosen(&pg), &p, &[], TIMEOUT)
        .await
        .expect_err("must fail");
    assert!(
        matches!(&err, ServerError::Fatal { sqlstate } if sqlstate == "3D000" || sqlstate == "28000"),
        "got {err:?}"
    );
}

#[tokio::test]
async fn query_error_leaves_the_connection_usable() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant(&pg, "t4_qerr").await;
    let mut conn =
        ServerConn::connect(&chosen(&pg), &pool("t4_qerr", "t4_qerr", &pw), &[], TIMEOUT)
            .await
            .expect("connect");
    let err = conn
        .simple("select 1/0")
        .await
        .expect_err("division by zero");
    assert!(
        matches!(&err, ServerError::Fatal { sqlstate } if sqlstate == "22012"),
        "got {err:?}"
    );
    assert!(!format!("{err:?}").contains("select"));
    conn.simple("select 1").await.expect("still usable");
    assert_eq!(conn.tx_status(), b'I');
    conn.simple("begin").await.expect("begin");
    assert_eq!(conn.tx_status(), b'T');
}

#[tokio::test]
async fn require_against_a_server_without_tls_is_a_tls_error() {
    let Some(pg) = plain_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let err = ServerConn::connect(
        &upstream(&pg, UpstreamTls::Require),
        &pool("postgres", "postgres", superuser_password()),
        &[],
        TIMEOUT,
    )
    .await
    .expect_err("must fail");
    assert!(matches!(err, ServerError::Tls(_)), "got {err:?}");
}

#[tokio::test]
async fn verify_full_rejects_unknown_ca() {
    let Some(pg) = test_pg_tls() else {
        skipped("ARCO_TEST_PG_TLS is not set");
        return;
    };
    let p = pool("postgres", "postgres", superuser_password());
    let err = ServerConn::connect(
        &upstream(&pg, UpstreamTls::VerifyFull { extra_ca_pem: None }),
        &p,
        &[],
        TIMEOUT,
    )
    .await
    .expect_err("unknown CA must be rejected");
    assert!(matches!(err, ServerError::Tls(_)), "got {err:?}");

    let tls = UpstreamTls::VerifyFull {
        extra_ca_pem: Some(ca_pem()),
    };
    let mut conn = ServerConn::connect(&upstream(&pg, tls), &p, &[], TIMEOUT)
        .await
        .expect("connects with the CA");
    conn.simple("select 1").await.expect("select 1");

    // Require encrypts without verifying the certificate.
    let mut conn = ServerConn::connect(&upstream(&pg, UpstreamTls::Require), &p, &[], TIMEOUT)
        .await
        .expect("require connects");
    conn.simple("select 1").await.expect("select 1");
}

#[tokio::test]
async fn verify_full_checks_the_host_name() {
    let Some(pg) = test_pg_tls() else {
        skipped("ARCO_TEST_PG_TLS is not set");
        return;
    };
    let p = pool("postgres", "postgres", superuser_password());
    // Same server, trusted CA, but reached under a name the certificate does not carry.
    let addr = tokio::net::lookup_host((pg.host.as_str(), pg.port))
        .await
        .expect("resolve")
        .next()
        .expect("address");
    let by_ip = Upstream {
        host: addr.ip().to_string(),
        port: pg.port,
        upstream_max: 10,
        tls: UpstreamTls::VerifyFull {
            extra_ca_pem: Some(ca_pem()),
        },
    };
    let err = ServerConn::connect(&by_ip, &p, &[], TIMEOUT)
        .await
        .expect_err("name mismatch must be rejected");
    assert!(matches!(err, ServerError::Tls(_)), "got {err:?}");
}

#[tokio::test]
async fn connect_timeout_fires() {
    // A local server that accepts and then never answers the startup packet.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });
    let up = Upstream {
        host: "127.0.0.1".into(),
        port,
        upstream_max: 1,
        tls: UpstreamTls::Disable,
    };
    let start = Instant::now();
    let err = ServerConn::connect(&up, &pool("u", "d", "pw"), &[], Duration::from_millis(300))
        .await
        .expect_err("must time out");
    assert!(matches!(err, ServerError::Timeout), "got {err:?}");
    assert!(start.elapsed() < Duration::from_secs(1));
}

/// A connection of a tenant of its own, made anew.
async fn tenant_conn(pg: &TestPg, tenant: &str) -> ServerConn {
    let pw = create_tenant(pg, tenant).await;
    ServerConn::connect(&chosen(pg), &pool(tenant, tenant, &pw), &[], TIMEOUT)
        .await
        .expect("connect")
}

/// A row as [`ServerConn::rows`] gives it.
fn row(values: &[Option<&'static str>]) -> Vec<Option<Bytes>> {
    values.iter().map(|v| v.map(Bytes::from)).collect()
}

/// What [`ServerConn::rows`] charges, besides the bytes of the values, for each row and for each of its columns.
const ROW: usize = size_of::<Vec<Option<Bytes>>>();
const COLUMN: usize = size_of::<Option<Bytes>>();

#[tokio::test]
async fn rows_come_back() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_rows").await;
    let got = conn
        .rows("values ('one', null), ('', 'two')", 1000)
        .await
        .expect("rows");
    assert_eq!(
        got,
        [row(&[Some("one"), None]), row(&[Some(""), Some("two")])]
    );
    // Several statements: the rows of all of them, in order. One that returns none adds none.
    let got = conn
        .rows(
            "select 'a'; set application_name = 'x'; select 'b', 'c'",
            1000,
        )
        .await
        .expect("rows");
    assert_eq!(got, [row(&[Some("a")]), row(&[Some("b"), Some("c")])]);
    // What the server reports on the way is recorded, as with `simple`.
    assert_eq!(conn.params["application_name"], "x");
}

#[tokio::test]
async fn an_error_leaves_the_connection_usable() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_error").await;
    let err = conn
        .rows("select 1/0", 1000)
        .await
        .expect_err("division by zero");
    assert!(
        matches!(&err, ServerError::Fatal { sqlstate } if sqlstate == "22012"),
        "got {err:?}"
    );
    let got = conn.rows("select 1", 1000).await.expect("still usable");
    assert_eq!(got, [row(&[Some("1")])]);
    assert_eq!(conn.tx_status(), b'I');
}

#[tokio::test]
async fn too_many_bytes_is_an_error_after_the_end() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_bytes").await;
    let err = conn
        .rows("select repeat('x', 200000)", 1000)
        .await
        .expect_err("over the limit");
    assert!(
        matches!(
            err,
            ServerError::QueryReplyTooLarge {
                bytes,
                max_bytes: 1000
            } if bytes == 200_000 + ROW + COLUMN
        ),
        "got {err:?}"
    );
    let got = conn.rows("select 1", 1000).await.expect("still usable");
    assert_eq!(got, [row(&[Some("1")])]);
    assert_eq!(conn.tx_status(), b'I');

    // All rows count together, and in them only the values and the fixed costs: exactly the limit is allowed, one
    // more is not.
    let sql = "values ('abc', null), ('de', '')";
    let exact = 5 + 2 * ROW + 4 * COLUMN;
    assert_eq!(conn.rows(sql, exact).await.expect("just fits").len(), 2);
    let err = conn.rows(sql, exact - 1).await.expect_err("one too many");
    assert!(
        matches!(
            err,
            ServerError::QueryReplyTooLarge { bytes, max_bytes }
                if bytes == exact && max_bytes == exact - 1
        ),
        "got {err:?}"
    );
}

/// NULLs take room too.
#[tokio::test]
async fn many_empty_rows_are_bounded() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_empty").await;
    let err = conn
        .rows("select null from generate_series(1, 200000)", 1000)
        .await
        .expect_err("over the limit");
    assert!(
        matches!(
            err,
            ServerError::QueryReplyTooLarge { bytes, max_bytes: 1000 }
                if bytes == 200_000 * (ROW + COLUMN)
        ),
        "got {err:?}"
    );
    let got = conn.rows("select 1", 1000).await.expect("still usable");
    assert_eq!(got, [row(&[Some("1")])]);
}

#[tokio::test]
async fn rows_without_columns_are_bounded() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_nocolumns").await;
    let err = conn
        .rows("select from generate_series(1, 200000)", 1000)
        .await
        .expect_err("over the limit");
    assert!(
        matches!(
            err,
            ServerError::QueryReplyTooLarge { bytes, max_bytes: 1000 }
                if bytes == 200_000 * ROW
        ),
        "got {err:?}"
    );
    let got = conn.rows("select 1", 1000).await.expect("still usable");
    assert_eq!(got, [row(&[Some("1")])]);
}

#[tokio::test]
async fn a_notice_between_rows_changes_nothing() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_notice").await;
    let sql = "create function pg_temp.loud(i int) returns int language plpgsql \
               as $$ begin raise notice 'row %', i; return i; end $$; \
               select pg_temp.loud(i) from generate_series(1, 3) i";
    let got = conn.rows(sql, 1000).await.expect("rows");
    assert_eq!(
        got,
        [row(&[Some("1")]), row(&[Some("2")]), row(&[Some("3")])]
    );
}

#[tokio::test]
async fn the_error_does_not_show_the_statement() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t9_quiet").await;
    // The server's message quotes the value.
    let refused = conn
        .rows("select 'sesame'::int", 1000)
        .await
        .expect_err("not a number");
    let too_large = conn
        .rows("select 'sesame'", 1)
        .await
        .expect_err("over the limit");
    for err in [refused, too_large] {
        let text = format!("{err} {err:?}");
        assert!(!text.contains("sesame"), "{text}");
        assert!(!text.contains("select"), "{text}");
    }
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// A record in which these statements were run.
fn record(statements: &[&str]) -> ParamState {
    let mut state = ParamState::default();
    for sql in statements {
        state.apply(&classify(sql).expect("a SET"));
    }
    state
}

/// The client's record as the server tells it.
async fn ask(conn: &mut ServerConn, asked: &[&str], login: &ParamState) -> Option<ParamState> {
    let names = names(asked);
    let sql = settings_question(&names).expect("a question");
    let rows = conn.rows(&sql, SETTINGS_ANSWER_BYTES).await.expect("rows");
    settings_answer(&names, rows, login)
}

/// The bytes that `SHOW name` gives.
async fn show(conn: &mut ServerConn, name: &str) -> Bytes {
    let rows = conn.rows(&format!("SHOW {name}"), 1000).await;
    rows.expect("SHOW")[0][0].clone().expect("a value")
}

/// Sets, asks, resets, and replays the answer: every setting has to be what it was.
async fn comes_back(conn: &mut ServerConn, sets: &str, asked: &[&str]) {
    conn.simple(sets).await.expect("set");
    let mut before = Vec::new();
    for name in asked {
        before.push(show(conn, name).await);
    }
    let none = ParamState::default();
    let answer = ask(conn, asked, &none).await.expect("an answer");
    assert_eq!(answer.len(), asked.len(), "{sets}");
    conn.simple("RESET ALL").await.expect("reset");
    for (name, before) in asked.iter().zip(&before) {
        assert_ne!(show(conn, name).await, before, "RESET {name}");
    }
    let replay = answer.diff_sql(&none).expect("something to replay");
    conn.simple(&replay).await.expect("replay");
    for (name, before) in asked.iter().zip(&before) {
        assert_eq!(show(conn, name).await, before, "{name} after {sets}");
    }
    conn.simple("RESET ALL").await.expect("reset");
}

#[tokio::test]
async fn settings_come_back_as_they_were() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant(&pg, "t11_back").await;
    let (up, pool) = (chosen(&pg), pool("t11_back", "t11_back", &pw));
    let connect = || ServerConn::connect(&up, &pool, &[], TIMEOUT);
    // So that the server's own default, one of the values below, is not what a RESET gives.
    let mut conn = connect().await.expect("connect");
    conn.simple("ALTER ROLE t11_back SET search_path = elsewhere")
        .await
        .expect("alter role");
    let mut conn = connect().await.expect("connect");
    for (sets, asked) in [
        ("SET search_path = ''", &["search_path"][..]),
        (
            r#"SET search_path = "a,b", "c""d", public"#,
            &["search_path"],
        ),
        (r#"SET search_path = "$user", public"#, &["search_path"]),
        ("SET DateStyle = 'German, DMY'", &["datestyle"]),
        ("SET TimeZone = '<-08>+08'", &["timezone"]),
        // Shown, and so kept, in six digits.
        ("SET seq_page_cost = 1.23456789", &["seq_page_cost"]),
        ("SET app.tenant = 'two\nlines'", &["app.tenant"]),
        ("SET app.tenant = 'a\\b\\\\c'", &["app.tenant"]),
        ("SET statement_timeout = '90s'", &["statement_timeout"]),
        (
            "SET app.tenant = U&'\\00D1u\\00F1oa'; SET client_encoding = LATIN1",
            &["app.tenant", "client_encoding"],
        ),
    ] {
        comes_back(&mut conn, sets, asked).await;
    }
    // The case of LATIN1 is one: the server wrote the value in it.
    conn.simple("SET app.tenant = U&'\\00D1u\\00F1oa'; SET client_encoding = LATIN1")
        .await
        .expect("set");
    assert_eq!(show(&mut conn, "app.tenant").await, &b"\xD1u\xF1oa"[..]);
}

/// A function can give a list that no `SET` would write. What is replayed means the same, but `SHOW` spells it as a `SET`
/// does.
#[tokio::test]
async fn a_raw_list_comes_back_in_effect() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_raw").await;
    let schemas = "SELECT pg_catalog.current_schemas(false)";
    conn.simple(
        "CREATE SCHEMA app; CREATE SCHEMA b; SELECT set_config('search_path', 'App,b', false)",
    )
    .await
    .expect("set");
    assert_eq!(show(&mut conn, "search_path").await, "App,b");
    assert_eq!(
        conn.rows(schemas, 1000).await.unwrap(),
        [row(&[Some("{app,b}")])]
    );
    let none = ParamState::default();
    let answer = ask(&mut conn, &["search_path"], &none).await;
    let replay = answer.expect("an answer").diff_sql(&none);
    conn.simple("RESET ALL").await.expect("reset");
    conn.simple(&replay.expect("something to replay"))
        .await
        .expect("replay");
    assert_eq!(
        conn.rows(schemas, 1000).await.unwrap(),
        [row(&[Some("{app,b}")])]
    );
    assert_eq!(show(&mut conn, "search_path").await, "app, b");
}

/// `SET` still takes a few names of settings that were renamed long ago, but `pg_settings` has only the new ones.
#[tokio::test]
async fn an_old_name_is_no_answer() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_old").await;
    let none = ParamState::default();
    for (old, new) in [
        ("sort_mem", "work_mem"),
        ("vacuum_mem", "maintenance_work_mem"),
    ] {
        conn.simple(&format!("SET {old} = '77MB'"))
            .await
            .expect(old);
        assert_eq!(show(&mut conn, new).await, "77MB");
        assert!(ask(&mut conn, &[old], &none).await.is_none(), "{old}");
        // By its own name it is found.
        let answer = ask(&mut conn, &[new], &none).await.expect("an answer");
        assert_eq!(answer.get(new), Some("E'77MB'"));
    }
}

/// A connection to a new database `name` of its own tenant, in `encoding`.
async fn conn_in(pg: &TestPg, name: &str, encoding: &str) -> ServerConn {
    let pw = create_tenant(pg, name).await;
    let admin = admin_client(pg, "postgres").await;
    for sql in [
        format!("DROP DATABASE {name} WITH (FORCE)"),
        format!(
            "CREATE DATABASE {name} OWNER {name} TEMPLATE template0 \
             ENCODING '{encoding}' LC_COLLATE 'C' LC_CTYPE 'C'"
        ),
    ] {
        admin.batch_execute(&sql).await.expect("a database");
    }
    ServerConn::connect(&chosen(pg), &pool(name, name, &pw), &[], TIMEOUT)
        .await
        .expect("connect")
}

/// Such a database takes any bytes, but no escape for a character outside ASCII, which is how a record holds one.
#[tokio::test]
async fn what_sql_ascii_cannot_replay_is_no_answer() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = conn_in(&pg, "t11_ascii", "SQL_ASCII").await;
    comes_back(&mut conn, "SET app.tenant = 'plain'", &["app.tenant"]).await;
    conn.simple("SET app.tenant = 'a'; SELECT set_config('app.tenant', '\u{d1}', false)")
        .await
        .expect("set");
    assert_eq!(show(&mut conn, "app.tenant").await, "\u{d1}");
    let none = ParamState::default();
    assert!(ask(&mut conn, &["app.tenant"], &none).await.is_none());
    // Why: the server refuses the replay.
    let err = conn.simple("SET app.tenant = E'\\u00D1'").await;
    assert!(
        matches!(&err, Err(ServerError::Fatal { sqlstate }) if sqlstate == "0A000"),
        "{err:?}"
    );
    // Bytes that are not UTF-8 fail the question itself, unless they are too many to be looked at.
    let asked = names(&["app.other", "app.tenant"]);
    let question = settings_question(&asked).expect("a question");
    for (len, answered) in [(1, false), (32_713, false), (32_714, true)] {
        conn.simple(&format!(
            "SELECT count(set_config('app.tenant', repeat(E'\\xD1', {len}), false)); SET app.other = 'x'"
        ))
        .await
        .expect("set");
        let rows = conn.rows(&question, SETTINGS_ANSWER_BYTES).await;
        assert!(
            match &rows {
                Ok(rows) => answered && rows.len() == 3,
                Err(ServerError::Fatal { sqlstate }) => !answered && sqlstate == "22021",
                Err(_) => false,
            },
            "{len}: {:?}",
            rows.err()
        );
    }
}

/// The value is measured as it travels: in UTF-8, where each of these takes two bytes and in the database one.
#[tokio::test]
async fn a_value_that_grows_is_measured_in_utf8() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = conn_in(&pg, "t15_latin1", "LATIN1").await;
    let asked = names(&["app.big"]);
    let question = settings_question(&asked).expect("a question");
    // Two digits for each byte.
    for (len, sent) in [(16_356, true), (16_357, false), (32_713, false)] {
        conn.simple(&format!(
            "SELECT count(set_config('app.big', repeat(U&'\\00E9', {len}), false))"
        ))
        .await
        .expect("set");
        let rows = conn.rows(&question, SETTINGS_ANSWER_BYTES).await;
        let rows = rows.expect("no row is too long");
        let of_big = rows.iter().find(|r| r[0].as_deref() == Some(b"0"));
        let value = of_big.expect("a row")[3].as_ref().map(Bytes::len);
        assert_eq!(value, sent.then_some(4 * len), "{len}");
    }
}

/// A custom name may have a default of the role, so an empty value is not the same as none.
#[tokio::test]
async fn an_empty_custom_value_hides_a_default() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant(&pg, "t11_empty").await;
    let (up, pool) = (chosen(&pg), pool("t11_empty", "t11_empty", &pw));
    let connect = || ServerConn::connect(&up, &pool, &[], TIMEOUT);
    // Only a superuser may for a name that no extension defines.
    admin_client(&pg, "postgres")
        .await
        .batch_execute("ALTER ROLE t11_empty SET app.tenant = 'acme'")
        .await
        .expect("alter role");
    let mut conn = connect().await.expect("connect");
    assert_eq!(show(&mut conn, "app.tenant").await, "acme");
    let none = ParamState::default();
    let asked = ["app.none", "app.tenant", "app.x"];
    // On a name without a default, a RESET leaves the empty value in a session of its own too.
    for (sql, tenant) in [
        ("SET app.x = ''; RESET app.x; SET app.tenant = ''", ""),
        ("RESET app.tenant", "acme"),
    ] {
        conn.simple(sql).await.expect(sql);
        let answer = ask(&mut conn, &asked, &none).await.expect("an answer");
        assert_eq!(answer.get("app.none"), None, "it has no value");
        let mut next = connect().await.expect("connect");
        let replay = answer.diff_sql(&none).expect("something to replay");
        next.simple(&replay).await.expect("replay");
        for (name, value) in [("app.tenant", tenant), ("app.x", "")] {
            assert_eq!(show(&mut conn, name).await, value, "{name} after {sql}");
            assert_eq!(show(&mut next, name).await, value, "{name} after {sql}");
        }
    }
}

/// One whose row would not be received whole.
#[tokio::test]
async fn a_huge_value_is_not_sent() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_huge").await;
    let asked = names(&["app.tenant"]);
    let question = settings_question(&asked).expect("a question");
    let none = ParamState::default();
    for (len, sent) in [(32_713, true), (32_714, false), (5_000_000, false)] {
        conn.simple(&format!(
            "SELECT count(set_config('app.tenant', repeat('x', {len}), false))"
        ))
        .await
        .expect("set");
        let rows = conn.rows(&question, 1_000_000).await.expect("rows");
        let bytes: usize = rows.iter().flatten().flatten().map(Bytes::len).sum();
        assert_eq!(bytes > 2 * 32_713, sent, "{len}: {bytes}");
        assert!(sent || bytes < 100, "{len}: {bytes}");
        assert_eq!(
            settings_answer(&asked, rows, &none).is_some(),
            sent,
            "{len}"
        );
    }
}

/// PostgreSQL cuts each identifier of the name in a `SET`, but not what `current_setting` is given.
#[tokio::test]
async fn a_long_custom_name_is_found() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_long").await;
    let name = format!("app.{}", "x".repeat(100));
    comes_back(&mut conn, &format!("SET {name} = 'v'"), &[&name]).await;
}

/// Everything the question uses, by the name it would have without a schema, stands before `pg_catalog` in the
/// client's path, and what can fail does.
#[tokio::test]
async fn the_question_uses_nothing_of_the_client() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_hostile").await;
    let raises = |head: &str| {
        format!(
            "CREATE FUNCTION mine.{head} LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'used' USING ERRCODE = 'ZZ001'; END $$; "
        )
    };
    let mut sql = "CREATE SCHEMA mine; ".to_string();
    for head in [
        "eq(text, text) RETURNS boolean",
        "lower(text) RETURNS text",
        "encode(bytea, text) RETURNS text",
        "convert_to(text, name) RETURNS bytea",
        "current_setting(text, boolean) RETURNS text",
        "octet_length(text) RETURNS integer",
        "gt(integer, integer) RETURNS boolean",
        "boom() RETURNS text",
    ] {
        sql += &raises(head);
    }
    sql += "CREATE OPERATOR mine.= (LEFTARG = text, RIGHTARG = text, FUNCTION = mine.eq); \
            CREATE OPERATOR mine.> (LEFTARG = integer, RIGHTARG = integer, FUNCTION = mine.gt); \
            CREATE COLLATION mine.\"C\" (provider = icu, locale = 'tr'); \
            CREATE VIEW mine.pg_settings AS {SETTINGS}; \
            CREATE TEMP VIEW pg_settings AS {SETTINGS}; \
            CREATE DOMAIN mine.text AS pg_catalog.text CHECK (false); \
            CREATE DOMAIN mine.name AS pg_catalog.name CHECK (false); \
            CREATE DOMAIN mine.int4 AS pg_catalog.int4 CHECK (false); \
            CREATE DOMAIN mine.bool AS pg_catalog.bool CHECK (false); \
            SET app.tenant = 'x'; SET intervalstyle = 'iso_8601'; \
            SET standard_conforming_strings = off; SET backslash_quote = on; \
            SET search_path = mine, pg_catalog, public";
    let settings = ["name", "source", "vartype", "unit", "setting", "reset_val"];
    let settings = settings.map(|column| format!("mine.boom() AS {column}"));
    let sql = sql.replace("{SETTINGS}", &format!("SELECT {}", settings.join(", ")));
    conn.simple(&sql).await.expect("the client's own objects");

    let asked = names(&["app.tenant", "intervalstyle", "search_path"]);
    let question = settings_question(&asked).expect("a question");
    let none = ParamState::default();
    let rows = conn
        .rows(&question, SETTINGS_ANSWER_BYTES)
        .await
        .expect("nothing of the client's runs");
    let answer = settings_answer(&asked, rows, &none).expect("an answer");
    assert_eq!(answer.get("app.tenant"), Some("E'x'"));
    assert_eq!(answer.get("intervalstyle"), Some("E'iso_8601'"));
    assert_eq!(
        answer.get("search_path"),
        Some("E'mine', E'pg_catalog', E'public'")
    );

    // Each of them would be used if the question did not name the schema.
    for (qualified, bare) in [
        ("pg_catalog.encode(", "encode("),
        ("pg_catalog.convert_to(", "convert_to("),
        ("pg_catalog.current_setting(", "current_setting("),
        ("pg_catalog.lower(", "lower("),
        ("pg_catalog.octet_length(", "octet_length("),
        ("OPERATOR(pg_catalog.=)", "="),
        ("OPERATOR(pg_catalog.>)", ">"),
        ("pg_catalog.pg_settings", "pg_settings"),
    ] {
        assert!(question.contains(qualified), "{qualified}");
        let err = conn
            .rows(&question.replace(qualified, bare), SETTINGS_ANSWER_BYTES)
            .await
            .expect_err(bare);
        assert!(
            matches!(&err, ServerError::Fatal { sqlstate } if sqlstate == "ZZ001"),
            "{bare}: {err:?}"
        );
    }
    let turkish = question.replace("pg_catalog.\"C\"", "\"C\"");
    assert_ne!(turkish, question);
    let rows = conn.rows(&turkish, SETTINGS_ANSWER_BYTES).await;
    let answer = settings_answer(&asked, rows.expect("rows"), &none);
    assert!(answer.is_none(), "IntervalStyle is not found in Turkish");
    // And the view itself is not theirs to replace, although the database is.
    let err = conn
        .simple("CREATE OR REPLACE VIEW pg_catalog.pg_settings AS SELECT 1")
        .await
        .expect_err("not the owner");
    assert!(
        matches!(&err, ServerError::Fatal { sqlstate } if sqlstate == "42501"),
        "{err:?}"
    );
}

/// The default collation of a database decides how `lower` folds: in Turkish `I` is not the capital of `i`.
#[tokio::test]
async fn the_language_of_the_database_does_not_matter() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let admin = admin_client(&pg, "postgres").await;
    let row = admin
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .await
        .expect("version");
    if row.get::<_, i32>(0) < 150_000 {
        skipped("a database has no ICU locale before PostgreSQL 15");
        return;
    }
    let pw = create_tenant(&pg, "t11_turkish").await;
    for sql in [
        "DROP DATABASE t11_turkish WITH (FORCE)",
        "CREATE DATABASE t11_turkish OWNER t11_turkish TEMPLATE template0 \
         LOCALE_PROVIDER icu ICU_LOCALE 'tr'",
    ] {
        admin.batch_execute(sql).await.expect("a Turkish database");
    }
    let pool = pool("t11_turkish", "t11_turkish", &pw);
    let mut conn = ServerConn::connect(&chosen(&pg), &pool, &[], TIMEOUT)
        .await
        .expect("connect");
    // Not found, it would be a setting with a value that the catalogue does not list.
    let none = ParamState::default();
    assert!(ask(&mut conn, &["intervalstyle"], &none).await == Some(none));
    comes_back(
        &mut conn,
        "SET IntervalStyle = 'iso_8601'",
        &["intervalstyle"],
    )
    .await;
}

#[tokio::test]
async fn a_default_is_not_recorded() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let pw = create_tenant(&pg, "t11_default").await;
    let (up, pool) = (chosen(&pg), pool("t11_default", "t11_default", &pw));
    let connect = || ServerConn::connect(&up, &pool, &[], TIMEOUT);
    let mut conn = connect().await.expect("connect");
    conn.simple("ALTER ROLE t11_default SET lock_timeout = '7s'")
        .await
        .expect("alter role");
    let mut conn = connect().await.expect("connect");
    assert_eq!(show(&mut conn, "lock_timeout").await, "7s");
    conn.simple("SET statement_timeout = '90s'; RESET statement_timeout")
        .await
        .expect("set and reset");
    let asked = [
        "app.never",
        "lock_timeout",
        "no_such_setting",
        "statement_timeout",
    ];
    let none = ParamState::default();
    assert!(ask(&mut conn, &asked, &none).await == Some(none));
    // What the client gave at login is its own again.
    let login = record(&["SET lock_timeout = '1s'", "SET statement_timeout = '2s'"]);
    assert!(ask(&mut conn, &asked, &login).await == Some(login));
}

/// A `SET` that failed is asked about too. The server has a value for this one and does not list it, as with a custom
/// name, but replaying it would fail.
#[tokio::test]
async fn a_setting_nobody_can_set_is_not_recorded() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_hidden").await;
    conn.simple("SET is_superuser = on")
        .await
        .expect_err("not to be set");
    let none = ParamState::default();
    let asked = ["is_superuser", "server_version"];
    assert!(ask(&mut conn, &asked, &none).await == Some(none));
}

/// As many names and as many bytes as a record holds.
#[tokio::test]
async fn the_largest_record_can_be_asked() {
    let Some(pg) = test_pg() else {
        skipped("ARCO_TEST_PG is not set");
        return;
    };
    let mut conn = tenant_conn(&pg, "t11_largest").await;
    // 256 bytes each: the name (8), E'' around the value (3), the value.
    let all: Vec<String> = (0..256).map(|i| format!("app.p{i:03}")).collect();
    let value = "v".repeat(256 - 8 - 3);
    let sets: Vec<String> = all.iter().map(|n| format!("SET {n} = '{value}'")).collect();
    conn.simple(&sets.join("; ")).await.expect("set");
    let asked: Vec<&str> = all.iter().map(String::as_str).collect();
    let none = ParamState::default();
    let answer = ask(&mut conn, &asked, &none).await.expect("an answer");
    assert_eq!(answer.len(), 256);
    // One byte more is too much.
    let more = format!("SET app.p000 = '{value}v'");
    conn.simple(&more).await.expect("set");
    assert!(ask(&mut conn, &asked, &none).await.is_none());
}

/// Over TLS: nothing left from the handshake makes a fresh or used connection look dead, and a killed one is seen.
#[tokio::test]
async fn is_usable_over_tls() {
    let Some(pg) = test_pg_tls() else {
        skipped("ARCO_TEST_PG_TLS is not set");
        return;
    };
    let p = pool("postgres", "postgres", superuser_password());
    let up = upstream(&pg, UpstreamTls::Require);
    let mut conn = ServerConn::connect(&up, &p, &[], TIMEOUT)
        .await
        .expect("connect");
    let mut killer = ServerConn::connect(&up, &p, &[], TIMEOUT)
        .await
        .expect("connect");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(conn.is_usable(), "fresh");
    conn.simple("select 1").await.expect("select 1");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(conn.is_usable(), "used");
    conn.simple("select 1").await.expect("still works");

    let kill = format!("select pg_terminate_backend({})", conn.backend_pid);
    killer.simple(&kill).await.expect("terminate");
    let deadline = Instant::now() + Duration::from_secs(5);
    while conn.is_usable() {
        assert!(Instant::now() < deadline, "a dead connection looks usable");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(killer.close(true));
}

/// PostgreSQL ends its side when its process has given up its place, told goodbye or not, over TLS and without. Nothing
/// of a reply under way keeps the wait from ending.
#[tokio::test]
async fn close_waits_for_the_end_of_the_backend() {
    let servers = [
        (test_pg(), UpstreamTls::Disable),
        (test_pg_tls(), UpstreamTls::Require),
    ];
    for (pg, tls) in servers {
        let Some(pg) = pg else {
            skipped("ARCO_TEST_PG or ARCO_TEST_PG_TLS is not set");
            return;
        };
        let p = pool("postgres", "postgres", superuser_password());
        let up = upstream(&pg, tls);
        let connect = || ServerConn::connect(&up, &p, &[], TIMEOUT);
        let mut watcher = connect().await.expect("connect");
        for (goodbye, busy) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut conn = connect().await.expect("connect");
            conn.simple("select 1").await.expect("select 1");
            if busy {
                // Far more than the sockets hold.
                let sql = b"select repeat('x', 1000) from generate_series(1, 20000)\0";
                let mut query = vec![b'Q'];
                query.extend_from_slice(&(sql.len() as u32 + 4).to_be_bytes());
                query.extend_from_slice(sql);
                conn.send(&query).await.expect("send");
            }
            let pid = conn.backend_pid;
            tokio::time::timeout(Duration::from_secs(5), conn.close(goodbye))
                .await
                .expect("the server closes its end");
            let sql = format!("select 1 from pg_stat_activity where pid = {pid}");
            let left = watcher.rows(&sql, 1000).await.expect("watch");
            assert!(left.is_empty(), "goodbye {goodbye}, busy {busy}");
        }
    }
}
