//! Helpers shared by the integration tests: locate the throwaway PostgreSQL and create tenants in it.
#![forbid(unsafe_code)]

use rand::Rng;
use tokio_postgres::{Client, NoTls};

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
