use std::borrow::Cow;
use std::time::Duration;

use crate::config::{
    AdminConfig, AdminListen, ClientTls, Config, HttpConfig, NodeConfig, PoolConfig, PoolKey,
    Upstream, UpstreamTls,
};
use crate::protocol::ColumnType;
use crate::stats::{ClientRow, NodeSnapshot, PoolSnapshot, ServerRow};

/// A value as text, `None` for null. A column of type `bool` has `t` or `f`.
pub(super) type Cell = Option<Cow<'static, str>>;

pub(super) fn text(s: impl Into<Cow<'static, str>>) -> Cell {
    Some(s.into())
}

fn number(n: impl std::fmt::Display) -> Cell {
    text(n.to_string())
}

fn boolean(b: bool) -> Cell {
    text(if b { "t" } else { "f" })
}

/// Whole seconds.
fn age(seconds: f64) -> Cell {
    number(seconds as u64)
}

fn micros(seconds: f64) -> Cell {
    number((seconds * 1e6) as u64)
}

type Columns = &'static [(&'static str, ColumnType)];

pub(super) const POOLS: Columns = {
    use ColumnType::*;
    &[
        ("database", Text),
        ("user", Text),
        ("upstream", Text),
        ("pool_size", Int8),
        ("paused", Bool),
        ("cl_active", Int8),
        ("cl_waiting", Int8),
        ("cl_idle", Int8),
        ("sv_active", Int8),
        ("sv_idle", Int8),
        ("sv_closing", Int8),
        ("maxwait_us", Int8),
        ("memory_bytes", Int8),
        ("clients", Int8),
        ("max_clients", Int8),
    ]
};

pub(super) fn pool_row(p: &PoolSnapshot) -> Vec<Cell> {
    vec![
        text(p.database.clone()),
        text(p.user.clone()),
        text(p.upstream.clone()),
        number(p.pool_size),
        boolean(p.paused),
        number(p.clients_active),
        number(p.clients_waiting),
        number(p.clients_idle),
        number(p.servers_active),
        number(p.servers_idle),
        number(p.servers_closing),
        micros(p.oldest_wait_seconds),
        number(p.pool_memory_bytes),
        number(p.clients),
        p.max_clients.map(|n| n.to_string().into()),
    ]
}

pub(super) const CLIENTS: Columns = {
    use ColumnType::*;
    &[
        ("pid", Int8),
        ("database", Text),
        ("user", Text),
        ("source", Text),
        ("state", Text),
        ("connected_seconds", Int8),
        ("state_seconds", Int8),
        ("tls", Bool),
    ]
};

pub(super) fn client_row(row: ClientRow) -> Vec<Cell> {
    let ClientRow {
        pid,
        database,
        user,
        source,
        state,
        connected_seconds,
        state_seconds,
        tls,
    } = row;
    vec![
        number(pid),
        text(database),
        text(user),
        number(source),
        text(state.name()),
        age(connected_seconds),
        age(state_seconds),
        boolean(tls),
    ]
}

pub(super) const SERVERS: Columns = {
    use ColumnType::*;
    &[
        ("database", Text),
        ("user", Text),
        ("backend_pid", Int8),
        ("state", Text),
        ("age_seconds", Int8),
        ("idle_seconds", Int8),
        ("statements", Int8),
    ]
};

pub(super) fn server_row(row: ServerRow) -> Vec<Cell> {
    let ServerRow {
        pool: PoolKey { database, user },
        backend_pid,
        state,
        age_seconds,
        idle_seconds,
        statements,
    } = row;
    vec![
        text(database),
        text(user),
        number(backend_pid),
        text(state.name()),
        age(age_seconds),
        age(idle_seconds),
        number(statements),
    ]
}

/// First what both kinds of row have, then what only pools have, then what only the node has.
pub(super) const STATS: Columns = {
    use ColumnType::*;
    &[
        ("database", Text),
        ("user", Text),
        ("login_failures_total", Int8),
        ("login_limited_total", Int8),
        ("transactions_total", Int8),
        ("queries_total", Int8),
        ("bytes_received_total", Int8),
        ("bytes_sent_total", Int8),
        ("waits_total", Int8),
        ("wait_us_total", Int8),
        ("wait_timeouts_total", Int8),
        ("server_connects_total", Int8),
        ("server_connect_errors_total", Int8),
        ("server_lost_total", Int8),
        ("server_close_timeouts_total", Int8),
        ("client_timeouts_write_total", Int8),
        ("client_timeouts_idle_in_transaction_total", Int8),
        ("client_timeouts_idle_session_total", Int8),
        ("client_timeouts_message_total", Int8),
        ("stale_statements_total", Int8),
        ("reprepared_total", Int8),
        ("cancels_total", Int8),
        ("clients_refused_total", Int8),
        ("refused_max_clients_total", Int8),
        ("refused_max_unauthenticated_total", Int8),
        ("refused_tls_required_total", Int8),
        ("refused_protocol_total", Int8),
        ("startup_timeouts_total", Int8),
        ("memory_refusals_total", Int8),
        ("accept_errors_total", Int8),
        ("log_dropped_total", Int8),
    ]
};
const SHARED_STATS: usize = 4;
const POOL_STATS: usize = 19;
const NODE_STATS: usize = STATS.len() - SHARED_STATS - POOL_STATS;

pub(super) fn pool_stats(p: &PoolSnapshot) -> Vec<Cell> {
    let [write, in_transaction, session, message] = p.client_timeouts_total.map(|(_, n)| number(n));
    let own: [Cell; POOL_STATS] = [
        number(p.transactions_total),
        number(p.queries_total),
        number(p.bytes_received_total),
        number(p.bytes_sent_total),
        number(p.wait_seconds.count),
        micros(p.wait_seconds.sum_seconds),
        number(p.wait_timeouts_total),
        number(p.server_connects_total),
        number(p.server_connect_errors_total),
        number(p.server_lost_total),
        number(p.server_close_timeouts_total),
        write,
        in_transaction,
        session,
        message,
        number(p.stale_statements_total),
        number(p.reprepared_total),
        number(p.cancels_total),
        number(p.clients_refused_total),
    ];
    let mut row = vec![
        text(p.database.clone()),
        text(p.user.clone()),
        number(p.login_failures_total),
        number(p.login_limited_total),
    ];
    row.extend(own);
    row.extend([const { None }; NODE_STATS]);
    row
}

pub(super) fn node_stats(n: &NodeSnapshot) -> Vec<Cell> {
    let [clients, unauthenticated, tls, protocol] = n.refused_total.map(|(_, n)| number(n));
    let own: [Cell; NODE_STATS] = [
        clients,
        unauthenticated,
        tls,
        protocol,
        number(n.startup_timeouts_total),
        number(n.memory_refusals_total),
        number(n.accept_errors_total),
        number(n.log_dropped_total),
    ];
    let mut row = vec![
        text(""),
        text(""),
        number(n.login_failures_unknown_total),
        number(n.login_limited_unknown_total),
    ];
    row.extend([const { None }; POOL_STATS]);
    row.extend(own);
    row
}

pub(super) const CONFIG: Columns = &[("key", ColumnType::Text), ("value", ColumnType::Text)];
pub(super) const VERSION: Columns = &[("version", ColumnType::Text)];
pub(super) const HELP_COLUMNS: Columns = &[
    ("command", ColumnType::Text),
    ("description", ColumnType::Text),
];

pub(super) const HELP: &[(&str, &str)] = &[
    ("SHOW POOLS", "clients and server connections of each pool"),
    ("SHOW CLIENTS", "logged-in clients"),
    ("SHOW SERVERS", "open server connections"),
    (
        "SHOW STATS",
        "counters of each pool, and in the last row of the node",
    ),
    (
        "SHOW CONFIG",
        "the settings in force, without passwords and keys",
    ),
    ("SHOW VERSION", "version of the proxy"),
    ("SHOW HELP", "this list"),
    (
        "PAUSE [database]",
        "stop serving the pools of the database, or all; done when their transactions have ended. \
         After query_wait_timeout it fails with 57014 and the pools stay paused",
    ),
    ("RESUME [database]", "end a PAUSE"),
    ("RELOAD", "read the configuration file again, as on SIGHUP"),
    (
        "(limits)",
        "at most 8 sessions, and 8 connections that are logging in; a session without a command for 10 minutes is \
         closed with 57P05, unless it waits for PAUSE or RELOAD",
    ),
];

/// Every setting by the name it has in the file, without passwords, certificates and keys. The patterns name every
/// field: a new setting does not compile until it is decided here whether it can be shown.
pub(super) fn settings(config: &Config) -> Vec<(String, String)> {
    let Config {
        node,
        upstreams,
        pools,
        admin,
        http,
    } = config;
    let NodeConfig {
        listen,
        max_clients,
        client_tls,
        query_wait_timeout,
        server_idle_timeout,
        server_lifetime,
        connect_timeout,
        prepared_cache_size,
        client_write_timeout,
        idle_in_transaction_timeout,
        client_idle_timeout,
        startup_timeout,
        max_unauthenticated,
        shutdown_grace,
        memory_limit,
        max_server_message,
        cancel_permits_per_pool,
    } = node;
    let mut all = Vec::new();
    let mut add = |key: String, value: String| all.push((key, value));
    // Zero is how a timeout is turned off.
    let or_off = |d: &Option<Duration>| duration(d.unwrap_or_default());
    for (name, value) in [
        ("listen", listen.to_string()),
        ("max_clients", max_clients.to_string()),
        ("tls", client_tls.is_some().to_string()),
        ("query_wait_timeout", duration(*query_wait_timeout)),
        ("server_idle_timeout", duration(*server_idle_timeout)),
        ("server_lifetime", duration(*server_lifetime)),
        ("connect_timeout", duration(*connect_timeout)),
        ("prepared_cache_size", prepared_cache_size.to_string()),
        ("client_write_timeout", duration(*client_write_timeout)),
        (
            "idle_in_transaction_timeout",
            or_off(idle_in_transaction_timeout),
        ),
        ("client_idle_timeout", or_off(client_idle_timeout)),
        ("startup_timeout", duration(*startup_timeout)),
        ("max_unauthenticated", max_unauthenticated.to_string()),
        ("shutdown_grace", duration(*shutdown_grace)),
        ("memory_limit", size(*memory_limit)),
        ("max_server_message", size(*max_server_message)),
        (
            "cancel_permits_per_pool",
            cancel_permits_per_pool.to_string(),
        ),
    ] {
        add(format!("node.{name}"), value);
    }
    if let Some(ClientTls {
        cert_pem: _,
        key_pem: _,
        required,
    }) = client_tls
    {
        add("node.tls.required".into(), required.to_string());
    }
    for (name, upstream) in upstreams {
        let Upstream {
            host,
            port,
            upstream_max,
            tls,
        } = upstream;
        let mode = match tls {
            UpstreamTls::VerifyFull { .. } => "verify-full",
            UpstreamTls::Require => "require",
            UpstreamTls::Disable => "disable",
        };
        let extra_ca = matches!(
            tls,
            UpstreamTls::VerifyFull {
                extra_ca_pem: Some(_)
            }
        );
        for (key, value) in [
            ("host", host.clone()),
            ("port", port.to_string()),
            ("upstream_max", upstream_max.to_string()),
            ("tls", mode.into()),
            ("ca_file", extra_ca.to_string()),
        ] {
            add(format!("upstreams.{name}.{key}"), value);
        }
    }
    for (i, pool) in pools.iter().enumerate() {
        let PoolConfig {
            key: PoolKey { database, user },
            upstream,
            upstream_database,
            password: _,
            pool_size,
            max_clients,
        } = pool;
        for (key, value) in [
            ("database", database.clone()),
            ("user", user.clone()),
            ("upstream", upstream.clone()),
            ("upstream_database", upstream_database.clone()),
            ("pool_size", pool_size.to_string()),
        ] {
            add(format!("pools[{i}].{key}"), value);
        }
        if let Some(max_clients) = max_clients {
            add(format!("pools[{i}].max_clients"), max_clients.to_string());
        }
    }
    if let Some(AdminConfig {
        listen,
        password: _,
    }) = admin
    {
        let listen = match listen {
            AdminListen::Unix(path) => format!("unix:{}", path.display()),
            AdminListen::Tcp(addr) => addr.to_string(),
        };
        add("admin.listen".into(), listen);
    }
    if let Some(HttpConfig {
        listen,
        password: _,
        status_page,
    }) = http
    {
        add("http.listen".into(), listen.to_string());
        add("http.status_page".into(), status_page.to_string());
    }
    all
}

fn duration(d: Duration) -> String {
    if d.subsec_nanos() == 0 {
        format!("{}s", d.as_secs())
    } else {
        format!("{}ms", d.as_millis())
    }
}

fn size(bytes: usize) -> String {
    const KIB: usize = 1 << 10;
    const MIB: usize = 1 << 20;
    if bytes.is_multiple_of(MIB) {
        format!("{}MiB", bytes / MIB)
    } else if bytes.is_multiple_of(KIB) {
        format!("{}KiB", bytes / KIB)
    } else {
        bytes.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::admin::tests::config;
    use crate::connector::UpstreamConnector;
    use crate::secret::Secret;
    use crate::session::Shared;

    #[test]
    fn values_are_written_as_in_the_file() {
        assert_eq!(duration(Duration::from_millis(1500)), "1500ms");
        assert_eq!(duration(Duration::from_secs(90)), "90s");
        assert_eq!(size(64 << 20), "64MiB");
        assert_eq!(size(1000), "1000");
    }

    #[test]
    fn settings_have_no_secret() {
        let mut c = config();
        c.node.client_tls = Some(ClientTls {
            cert_pem: b"marker-cert".to_vec(),
            key_pem: Secret::new("marker-key".into()),
            required: true,
        });
        c.http = Some(HttpConfig {
            listen: "127.0.0.1:2".parse().unwrap(),
            password: Some(Secret::new("marker-http".into())),
            status_page: true,
        });
        let shown = settings(&c);
        let has = |k: &str, v: &str| shown.contains(&(k.into(), v.into()));
        assert!(has("node.tls.required", "true") && has("admin.listen", "unix:/run/a.sock"));
        assert!(has("http.status_page", "true"));
        assert!(!format!("{shown:?}").contains("marker"));
        assert!(!shown.iter().any(|(k, _)| k.contains("password")));
    }

    #[tokio::test]
    async fn stats_columns_match_their_values() {
        let shared = Shared::new(Arc::new(config()), UpstreamConnector)
            .await
            .unwrap();
        let snapshot = shared.snapshot();
        let (pool, node) = (pool_stats(&snapshot.pools[0]), node_stats(&snapshot.node));
        assert_eq!((pool.len(), node.len()), (STATS.len(), STATS.len()));
        let at = |name: String| STATS.iter().position(|(n, _)| *n == name).expect("column");
        let timeouts = snapshot.pools[0].client_timeouts_total.map(|(l, _)| l);
        let first = at(format!("client_timeouts_{}_total", timeouts[0]));
        for (i, label) in timeouts.iter().enumerate() {
            assert_eq!(at(format!("client_timeouts_{label}_total")), first + i);
        }
        for (i, (label, _)) in snapshot.node.refused_total.iter().enumerate() {
            let column = at(format!("refused_{label}_total"));
            assert_eq!(column, SHARED_STATS + POOL_STATS + i);
        }
    }
}
