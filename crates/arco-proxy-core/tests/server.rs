//! Integration tests for the upstream connection. They need the throwaway PostgreSQL (`scripts/test-pg.sh up`).

use std::time::{Duration, Instant};

use arco_proxy_core::Secret;
use arco_proxy_core::config::{PoolConfig, PoolKey, Upstream, UpstreamTls};
use arco_proxy_core::server::{ServerConn, ServerError};
use bytes::Bytes;
use test_support::{
    TEST_CA, TestPg, assert_upstream_encryption, create_tenant, create_tenant_md5, plain_pg,
    skipped, superuser_password, test_pg, test_pg_tls,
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
    killer.close();
}
