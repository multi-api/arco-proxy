//! The metrics and the status document: a snapshot as text.

use std::fmt::{Display, Write as _};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use arco_proxy_core::config::PoolKey;
use arco_proxy_core::log;
use arco_proxy_core::stats::{
    ClientRow, ClientState, HistogramSnapshot, Labelled, NodeSnapshot, PoolSnapshot, ServerRow,
    ServerState, Snapshot, UpstreamSnapshot,
};

/// Rows of clients, and of server connections, in the status document.
const MAX_ROWS: usize = 5000;

/// The status document: the snapshot with the names it has in the code, the time it was made at, and `clients` and
/// `servers` cut to [`MAX_ROWS`] with their full numbers beside them.
pub fn status(snapshot: &Snapshot) -> String {
    let Snapshot {
        node,
        pools,
        clients,
        servers,
    } = snapshot;
    let mut out = String::from("{");
    member(&mut out, "time", &SystemTime::now());
    member(&mut out, "node", node);
    member(&mut out, "pools", pools.as_slice());
    member(&mut out, "clients", &clients[..clients.len().min(MAX_ROWS)]);
    member(&mut out, "clients_total", &clients.len());
    member(&mut out, "servers", &servers[..servers.len().min(MAX_ROWS)]);
    member(&mut out, "servers_total", &servers.len());
    out.push('}');
    out
}

trait Json {
    fn json(&self, out: &mut String);
}

/// One more member of the object that `out` ends in.
fn member(out: &mut String, name: &str, value: &(impl Json + ?Sized)) {
    if !out.ends_with('{') {
        out.push(',');
    }
    log::string(out, name);
    out.push(':');
    value.json(out);
}

/// An object with a member for each field. All have to be named, so a new one does not compile until it is decided here
/// whether it can be shown.
macro_rules! object {
    ($type:ident { $($field:ident),* $(,)? }) => {
        impl Json for $type {
            fn json(&self, out: &mut String) {
                let $type { $($field),* } = self;
                out.push('{');
                $(member(out, stringify!($field), $field);)*
                out.push('}');
            }
        }
    };
}

object!(NodeSnapshot {
    version,
    started_at,
    clients,
    max_clients,
    unauthenticated,
    memory_used,
    memory_limit,
    config_generation,
    config_error,
    upstreams,
    login_failures_unknown_total,
    login_limited_unknown_total,
    refused_total,
    startup_timeouts_total,
    memory_refusals_total,
    accept_errors_total,
    log_dropped_total,
});
object!(UpstreamSnapshot {
    name,
    servers,
    upstream_max,
});
object!(PoolSnapshot {
    database,
    user,
    upstream,
    pool_size,
    paused,
    clients,
    max_clients,
    clients_active,
    clients_waiting,
    oldest_wait_seconds,
    clients_idle,
    servers_active,
    servers_idle,
    servers_closing,
    transactions_total,
    queries_total,
    bytes_received_total,
    bytes_sent_total,
    wait_seconds,
    wait_timeouts_total,
    server_connects_total,
    server_connect_errors_total,
    server_lost_total,
    server_close_timeouts_total,
    login_failures_total,
    login_limited_total,
    clients_refused_total,
    client_timeouts_total,
    stale_statements_total,
    reprepared_total,
    cancels_total,
    oldest_transaction_seconds,
    pool_memory_bytes,
});
object!(HistogramSnapshot {
    buckets,
    count,
    sum_seconds,
});
object!(ClientRow {
    pid,
    database,
    user,
    source,
    state,
    connected_seconds,
    state_seconds,
    tls,
});
object!(ServerRow {
    pool,
    backend_pid,
    state,
    age_seconds,
    idle_seconds,
    statements,
});
object!(PoolKey { database, user });

/// Those that JSON writes as `Display` does. Every `f64` here is finite.
macro_rules! plain {
    ($($type:ty),*) => {
        $(impl Json for $type {
            fn json(&self, out: &mut String) {
                let _ = write!(out, "{self}");
            }
        })*
    };
}

plain!(usize, u64, i32, f64, bool);

impl Json for str {
    fn json(&self, out: &mut String) {
        log::string(out, self);
    }
}

impl Json for &str {
    fn json(&self, out: &mut String) {
        log::string(out, self);
    }
}

impl Json for String {
    fn json(&self, out: &mut String) {
        log::string(out, self);
    }
}

impl Json for SocketAddr {
    fn json(&self, out: &mut String) {
        log::string(out, &self.to_string());
    }
}

impl Json for ClientState {
    fn json(&self, out: &mut String) {
        self.name().json(out);
    }
}

impl Json for ServerState {
    fn json(&self, out: &mut String) {
        self.name().json(out);
    }
}

impl Json for SystemTime {
    fn json(&self, out: &mut String) {
        out.push('"');
        log::timestamp(out, *self);
        out.push('"');
    }
}

impl<T: Json> Json for Option<T> {
    fn json(&self, out: &mut String) {
        match self {
            Some(value) => value.json(out),
            None => out.push_str("null"),
        }
    }
}

impl<const N: usize> Json for Labelled<N> {
    fn json(&self, out: &mut String) {
        out.push('{');
        for (word, count) in self {
            member(out, word, count);
        }
        out.push('}');
    }
}

/// A bound and its count.
impl Json for (f64, u64) {
    fn json(&self, out: &mut String) {
        let _ = write!(out, "[{},{}]", self.0, self.1);
    }
}

impl<const N: usize> Json for [(f64, u64); N] {
    fn json(&self, out: &mut String) {
        self.as_slice().json(out);
    }
}

impl<T: Json> Json for Vec<T> {
    fn json(&self, out: &mut String) {
        self.as_slice().json(out);
    }
}

impl<T: Json> Json for [T] {
    fn json(&self, out: &mut String) {
        out.push('[');
        for (i, item) in self.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            item.json(out);
        }
        out.push(']');
    }
}

/// The metrics, in the text format of Prometheus. `docs/operations.md` has the same list.
pub fn metrics(snapshot: &Snapshot) -> String {
    let node = &snapshot.node;
    let mut m = Metrics {
        out: String::new(),
        pools: snapshot
            .pools
            .iter()
            .map(|pool| {
                let labels = [
                    ("database", pool.database.as_str()),
                    ("user", pool.user.as_str()),
                    ("upstream", pool.upstream.as_str()),
                ];
                (labelled(&labels), pool)
            })
            .collect(),
    };

    m.family(
        "build_info",
        "gauge",
        "Always 1; the version of the proxy is its label.",
    );
    m.sample("build_info", &labelled(&[("version", node.version)]), 1);
    let started = node.started_at.duration_since(UNIX_EPOCH);
    m.node(
        "started_at_seconds",
        "gauge",
        "When the process started serving, in seconds since 1970.",
        started.unwrap_or_default().as_secs_f64(),
    );
    m.node("clients", "gauge", "Logged-in clients.", node.clients);
    m.node(
        "max_clients",
        "gauge",
        "The setting max_clients.",
        node.max_clients,
    );
    m.node(
        "unauthenticated",
        "gauge",
        "Accepted sockets that have not finished authentication.",
        node.unauthenticated,
    );
    m.node(
        "memory_used",
        "gauge",
        "Bytes of client data held now: batches not yet sent and stored prepared statements.",
        node.memory_used,
    );
    m.node(
        "memory_limit",
        "gauge",
        "The setting memory_limit, in bytes.",
        node.memory_limit,
    );
    m.node(
        "config_generation",
        "gauge",
        "The number of the configuration in force: 1 is the one read at the start.",
        node.config_generation,
    );
    m.node(
        "config_error",
        "gauge",
        "1 if the last attempt to load another configuration was rejected, else 0.",
        u8::from(node.config_error.is_some()),
    );
    m.node(
        "login_failures_unknown_total",
        "counter",
        "Failed logins for a database and user that have no pool.",
        node.login_failures_unknown_total,
    );
    m.node(
        "login_limited_unknown_total",
        "counter",
        "Logins refused for too many failures, for a database and user that have no pool.",
        node.login_limited_unknown_total,
    );
    m.family(
        "refused_total",
        "counter",
        "Connections refused, by reason.",
    );
    for (reason, count) in node.refused_total {
        m.sample("refused_total", &labelled(&[("reason", reason)]), count);
    }
    m.node(
        "startup_timeouts_total",
        "counter",
        "Connections closed because they did not finish authentication within startup_timeout.",
        node.startup_timeouts_total,
    );
    m.node(
        "memory_refusals_total",
        "counter",
        "Messages and batches refused with 53200 because of memory_limit.",
        node.memory_refusals_total,
    );
    m.node(
        "accept_errors_total",
        "counter",
        "Failures of the operating system to accept a connection, such as too many open files.",
        node.accept_errors_total,
    );
    m.node(
        "log_dropped_total",
        "counter",
        "Log lines dropped because the output of the log was not read fast enough.",
        node.log_dropped_total,
    );

    m.family(
        "servers",
        "gauge",
        "Connections open, being opened or being closed to the upstream, all its pools together.",
    );
    for upstream in &node.upstreams {
        m.sample(
            "servers",
            &labelled(&[("upstream", &upstream.name)]),
            upstream.servers,
        );
    }
    m.family("upstream_max", "gauge", "The setting upstream_max.");
    for upstream in &node.upstreams {
        let labels = labelled(&[("upstream", &upstream.name)]);
        m.sample("upstream_max", &labels, upstream.upstream_max);
    }

    m.pools("pool_size", "gauge", "The setting pool_size.", |p| {
        p.pool_size
    });
    m.pools(
        "paused",
        "gauge",
        "1 if an operator paused the pool, else 0.",
        |p| u8::from(p.paused),
    );
    m.pools(
        "clients_active",
        "gauge",
        "Clients that hold a server connection.",
        |p| p.clients_active,
    );
    m.pools(
        "clients_waiting",
        "gauge",
        "Clients waiting for a server connection: queued for one, or having one opened.",
        |p| p.clients_waiting,
    );
    m.pools(
        "oldest_wait_seconds",
        "gauge",
        "How long the client that has waited longest for a server connection has waited so far; 0 if none waits.",
        |p| p.oldest_wait_seconds,
    );
    m.pools(
        "clients_idle",
        "gauge",
        "Clients logged in that neither hold nor wait for a server connection.",
        |p| p.clients_idle,
    );
    m.pools(
        "servers_active",
        "gauge",
        "Server connections in use, or being opened.",
        |p| p.servers_active,
    );
    m.pools(
        "servers_idle",
        "gauge",
        "Server connections open and free.",
        |p| p.servers_idle,
    );
    m.pools(
        "servers_closing",
        "gauge",
        "Server connections the proxy has closed or given up opening and the server has yet to let go of; they keep their places meanwhile.",
        |p| p.servers_closing,
    );
    m.pools(
        "oldest_transaction_seconds",
        "gauge",
        "How long the client that has held a server connection longest has had it; 0 if none is held.",
        |p| p.oldest_transaction_seconds,
    );
    m.pools(
        "pool_memory_bytes",
        "gauge",
        "Bytes the clients of the pool have reserved against memory_limit; at most half of it.",
        |p| p.pool_memory_bytes,
    );
    m.pools(
        "pool_clients",
        "gauge",
        "Clients logged in to the pool, as its max_clients counts them.",
        |p| p.clients,
    );
    m.pools_where(
        "pool_max_clients",
        "gauge",
        "The setting max_clients of the pool; no sample if it is not set.",
        |p| p.max_clients,
    );
    m.pools(
        "transactions_total",
        "counter",
        "Transactions ended, by a commit, a rollback, the end of a statement outside a transaction block or the loss \
         of the connection.",
        |p| p.transactions_total,
    );
    m.pools(
        "queries_total",
        "counter",
        "Queries forwarded to a server: simple Query messages and Execute messages.",
        |p| p.queries_total,
    );
    m.pools(
        "bytes_received_total",
        "counter",
        "Bytes read from clients after they logged in, not counting TLS.",
        |p| p.bytes_received_total,
    );
    m.pools(
        "bytes_sent_total",
        "counter",
        "Bytes written to clients after they logged in, not counting TLS.",
        |p| p.bytes_sent_total,
    );
    m.histograms(
        "wait_seconds",
        "The whole wait of each checkout for a server connection, a pause of the pool and the opening of a connection \
         included, whether it was served or not.",
        |p| &p.wait_seconds,
    );
    m.pools(
        "wait_timeouts_total",
        "counter",
        "Checkouts that got no server connection within query_wait_timeout.",
        |p| p.wait_timeouts_total,
    );
    m.pools(
        "server_connects_total",
        "counter",
        "Server connections opened.",
        |p| p.server_connects_total,
    );
    m.pools(
        "server_connect_errors_total",
        "counter",
        "Attempts to open a server connection that failed, those given up at query_wait_timeout included: under \
         saturation not proof that the upstream is down.",
        |p| p.server_connect_errors_total,
    );
    m.pools(
        "server_lost_total",
        "counter",
        "Server connections closed because they broke or could no longer be trusted while a client was using them.",
        |p| p.server_lost_total,
    );
    m.pools(
        "server_close_timeouts_total",
        "counter",
        "Server connections the server had not let go of 1 second after the proxy closed them or gave up opening them.",
        |p| p.server_close_timeouts_total,
    );
    m.pools(
        "login_failures_total",
        "counter",
        "Logins that failed for a wrong password.",
        |p| p.login_failures_total,
    );
    m.pools(
        "login_limited_total",
        "counter",
        "Logins refused because their address had too many failures for this database and user.",
        |p| p.login_limited_total,
    );
    m.pools(
        "pool_clients_refused_total",
        "counter",
        "Logins refused because the pool had max_clients of them.",
        |p| p.clients_refused_total,
    );
    m.family(
        "client_timeouts_total",
        "counter",
        "Clients closed by a timeout, by kind.",
    );
    for i in 0..m.pools.len() {
        let (labels, pool) = m.pools[i].clone();
        for (kind, count) in pool.client_timeouts_total {
            let labels = format!("{labels},{}", labelled(&[("kind", kind)]));
            m.sample("client_timeouts_total", &labels, count);
        }
    }
    m.pools(
        "stale_statements_total",
        "counter",
        "Times a server refused a shared prepared statement with 0A000, as after a schema change.",
        |p| p.stale_statements_total,
    );
    m.pools(
        "reprepared_total",
        "counter",
        "Batches sent again with their stale statement prepared anew, unseen by the client.",
        |p| p.reprepared_total,
    );
    m.pools(
        "cancels_total",
        "counter",
        "Cancel requests of clients accepted for forwarding to a server.",
        |p| p.cancels_total,
    );
    m.out
}

struct Metrics<'a> {
    out: String,
    /// Each with its labels.
    pools: Vec<(String, &'a PoolSnapshot)>,
}

impl Metrics<'_> {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = write!(
            self.out,
            "# HELP arco_proxy_{name} {help}\n# TYPE arco_proxy_{name} {kind}\n"
        );
    }

    fn sample(&mut self, name: &str, labels: &str, value: impl Display) {
        let _ = writeln!(self.out, "arco_proxy_{name}{{{labels}}} {value}");
    }

    /// A family with one number, for the node.
    fn node(&mut self, name: &str, kind: &str, help: &str, value: impl Display) {
        self.family(name, kind, help);
        let _ = writeln!(self.out, "arco_proxy_{name} {value}");
    }

    /// A family with a number for each pool.
    fn pools<D: Display>(
        &mut self,
        name: &str,
        kind: &str,
        help: &str,
        value: impl Fn(&PoolSnapshot) -> D,
    ) {
        self.pools_where(name, kind, help, |pool| Some(value(pool)));
    }

    /// A family with a number for each pool that has one.
    fn pools_where<D: Display>(
        &mut self,
        name: &str,
        kind: &str,
        help: &str,
        value: impl Fn(&PoolSnapshot) -> Option<D>,
    ) {
        self.family(name, kind, help);
        for (labels, pool) in &self.pools {
            if let Some(value) = value(pool) {
                let _ = writeln!(self.out, "arco_proxy_{name}{{{labels}}} {value}");
            }
        }
    }

    fn histograms(
        &mut self,
        name: &str,
        help: &str,
        value: impl Fn(&PoolSnapshot) -> &HistogramSnapshot,
    ) {
        self.family(name, "histogram", help);
        for (labels, pool) in &self.pools {
            let h = value(pool);
            let bounds = h.buckets.iter().map(|(bound, n)| (bound.to_string(), *n));
            for (le, n) in bounds.chain([("+Inf".into(), h.count)]) {
                let _ = writeln!(
                    self.out,
                    "arco_proxy_{name}_bucket{{{labels},le=\"{le}\"}} {n}"
                );
            }
            let _ = write!(
                self.out,
                "arco_proxy_{name}_sum{{{labels}}} {}\narco_proxy_{name}_count{{{labels}}} {}\n",
                h.sum_seconds, h.count
            );
        }
    }
}

/// `name="value"` for each, with a comma between them.
fn labelled(labels: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (name, value) in labels {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(name);
        out.push_str("=\"");
        for c in value.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                c => out.push(c),
            }
        }
        out.push('"');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_cut_and_counted() {
        let node = NodeSnapshot {
            version: "0",
            started_at: UNIX_EPOCH,
            clients: 0,
            max_clients: 0,
            unauthenticated: 0,
            memory_used: 0,
            memory_limit: 0,
            config_generation: 1,
            config_error: Some("a \"b\"\n<i>".into()),
            upstreams: Vec::new(),
            login_failures_unknown_total: 0,
            login_limited_unknown_total: 0,
            refused_total: [("a", 0), ("b", 0), ("c", 0), ("d", u64::MAX)],
            startup_timeouts_total: 0,
            memory_refusals_total: 0,
            accept_errors_total: 0,
            log_dropped_total: 0,
        };
        let client = ClientRow {
            pid: 1,
            database: "d".into(),
            user: "u".into(),
            source: "[::1]:5".parse().unwrap(),
            state: ClientState::Idle,
            connected_seconds: 1.5,
            state_seconds: 0.0,
            tls: true,
        };
        let server = ServerRow {
            pool: PoolKey {
                database: "d".into(),
                user: "u".into(),
            },
            backend_pid: 2,
            state: ServerState::Idle,
            age_seconds: 1.0,
            idle_seconds: 1.0,
            statements: 0,
        };
        let snapshot = Snapshot {
            node,
            pools: Vec::new(),
            clients: vec![client; MAX_ROWS + 1],
            servers: vec![server; MAX_ROWS + 2],
        };
        let json: serde_json::Value = serde_json::from_str(&status(&snapshot)).unwrap();
        assert_eq!(json["clients"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(json["clients_total"], MAX_ROWS + 1);
        assert_eq!(json["servers"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(json["servers_total"], MAX_ROWS + 2);
        assert_eq!(json["pools"], serde_json::json!([]));
        assert_eq!(json["node"]["config_error"], "a \"b\"\n<i>");
        assert_eq!(json["node"]["refused_total"]["d"], u64::MAX);
        assert_eq!(json["node"]["started_at"], "1970-01-01T00:00:00.000Z");
        assert_eq!(json["clients"][0]["source"], "[::1]:5");
    }
}
