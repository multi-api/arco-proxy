//! Counters and snapshots: what the node can tell about itself.
//!
//! Counting is a relaxed atomic addition, with no lock or allocation. The times come from clock reads that a checkout
//! and a release make anyway, except that a checkout that was queued, or failed, reads the clock once more when that
//! ends. [`Shared::snapshot`] puts the rest together when it is asked for. The registries of clients and server
//! connections are locked only while the references to their entries are copied; the rows are built afterwards.
//!
//! Numbers are kept per configured pool and for the node, never by a name a client chose: a login for a (database,
//! user) that has no pool counts on the node. Nothing here holds a password, a cancel key, statement text, a parameter
//! value or an `application_name`.
//!
//! A `_total` only grows, from 0 when the process starts. The events of the log are counted at the moment they
//! happen, whether or not the log's rate limits let their line through. The numbers of a snapshot are read one after
//! the other while sessions go on, so two of them can be a moment apart.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use crate::config::PoolKey;
use crate::log;
use crate::memory::Budget;
use crate::pool::Connector;
use crate::session::Shared;

/// Upper bounds, inclusive, of the buckets of [`PoolSnapshot::wait_seconds`].
pub const WAIT_BOUNDS: [f64; 8] = [0.001, 0.005, 0.025, 0.1, 0.5, 2.0, 10.0, 30.0];

/// A count for each of a fixed set of words.
pub type Labelled<const N: usize> = [(&'static str, u64); N];

/// A number that only grows.
#[derive(Default)]
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub(crate) fn inc(&self) {
        self.add(1);
    }

    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Why a connection was refused: before or during login, or, for `Protocol`, also later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Refusal {
    MaxClients,
    MaxUnauthenticated,
    TlsRequired,
    Protocol,
}

impl Refusal {
    const ALL: [Self; 4] = [
        Self::MaxClients,
        Self::MaxUnauthenticated,
        Self::TlsRequired,
        Self::Protocol,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::MaxClients => "max_clients",
            Self::MaxUnauthenticated => "max_unauthenticated",
            Self::TlsRequired => "tls_required",
            Self::Protocol => "protocol",
        }
    }
}

/// Which bound a logged-in client was closed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeoutKind {
    Write,
    IdleInTransaction,
    IdleSession,
    /// The body of a long message took too long to arrive.
    Message,
}

impl TimeoutKind {
    const ALL: [Self; 4] = [
        Self::Write,
        Self::IdleInTransaction,
        Self::IdleSession,
        Self::Message,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::IdleInTransaction => "idle_in_transaction",
            Self::IdleSession => "idle_session",
            Self::Message => "message",
        }
    }
}

/// Counts durations by [`WAIT_BOUNDS`].
#[derive(Default)]
pub(crate) struct Histogram {
    /// One per bound and one for what is above the last; each value is in one of them only.
    buckets: [Counter; WAIT_BOUNDS.len() + 1],
    sum_micros: Counter,
}

impl Histogram {
    pub(crate) fn observe(&self, value: Duration) {
        let seconds = value.as_secs_f64();
        self.buckets[WAIT_BOUNDS.partition_point(|bound| seconds > *bound)].inc();
        if !value.is_zero() {
            self.sum_micros.add(micros(value));
        }
    }

    pub(crate) fn snapshot(&self) -> HistogramSnapshot {
        let mut count = 0;
        let buckets = std::array::from_fn(|i| {
            count += self.buckets[i].get();
            (WAIT_BOUNDS[i], count)
        });
        HistogramSnapshot {
            buckets,
            count: count + self.buckets[WAIT_BOUNDS.len()].get(),
            sum_seconds: self.sum_micros.get() as f64 / 1e6,
        }
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// The counters of the node. See [`NodeSnapshot`] for what each means.
pub struct Node {
    started_at: SystemTime,
    refused: [Counter; Refusal::ALL.len()],
    pub(crate) login_failures_unknown: Counter,
    pub(crate) login_limited_unknown: Counter,
    pub(crate) startup_timeouts: Counter,
    pub(crate) memory_refusals: Counter,
    pub(crate) accept_errors: Counter,
}

impl Node {
    pub(crate) fn new() -> Self {
        Self {
            started_at: SystemTime::now(),
            refused: Default::default(),
            login_failures_unknown: Counter::default(),
            login_limited_unknown: Counter::default(),
            startup_timeouts: Counter::default(),
            memory_refusals: Counter::default(),
            accept_errors: Counter::default(),
        }
    }

    pub(crate) fn refused(&self, reason: Refusal) {
        self.refused[reason as usize].inc();
    }
}

/// The counters of one pool. See [`PoolSnapshot`] for what each means.
pub struct Pool {
    pub(crate) key: PoolKey,
    /// What its clients hold of the node's budget.
    pub(crate) memory: Budget,
    /// Its clients: each holds a place in this for as long as it has one of the node's.
    pub(crate) clients: Arc<AtomicUsize>,
    /// Logins refused because `clients` had reached the pool's `max_clients`.
    pub(crate) clients_refused: Counter,
    pub(crate) transactions: Counter,
    pub(crate) queries: Counter,
    pub(crate) bytes_received: Counter,
    pub(crate) bytes_sent: Counter,
    pub(crate) wait: Histogram,
    pub(crate) wait_timeouts: Counter,
    pub(crate) server_connects: Counter,
    pub(crate) server_connect_errors: Counter,
    pub(crate) server_lost: Counter,
    pub(crate) server_close_timeouts: Counter,
    pub(crate) login_failures: Counter,
    pub(crate) login_limited: Counter,
    client_timeouts: [Counter; TimeoutKind::ALL.len()],
    pub(crate) stale_statements: Counter,
    pub(crate) reprepared: Counter,
    pub(crate) cancels: Counter,
}

impl Pool {
    pub(crate) fn new(key: PoolKey) -> Self {
        Self {
            key,
            memory: Budget::new(),
            clients: Arc::default(),
            clients_refused: Counter::default(),
            transactions: Counter::default(),
            queries: Counter::default(),
            bytes_received: Counter::default(),
            bytes_sent: Counter::default(),
            wait: Histogram::default(),
            wait_timeouts: Counter::default(),
            server_connects: Counter::default(),
            server_connect_errors: Counter::default(),
            server_lost: Counter::default(),
            server_close_timeouts: Counter::default(),
            login_failures: Counter::default(),
            login_limited: Counter::default(),
            client_timeouts: Default::default(),
            stale_statements: Counter::default(),
            reprepared: Counter::default(),
            cancels: Counter::default(),
        }
    }

    pub(crate) fn client_timeout(&self, kind: TimeoutKind) {
        self.client_timeouts[kind as usize].inc();
    }
}

/// What a logged-in client is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// Holds no server connection and waits for none.
    Idle,
    /// Holds a server connection for a query or batch outside a transaction block.
    Active,
    /// Queued for a server connection, or having one opened.
    Waiting,
    /// Holds a server connection on which it opened a transaction block that has not ended.
    InTransaction,
}

impl ClientState {
    /// By the number that stands for each in [`Client::state`].
    const ALL: [Self; 4] = [Self::Idle, Self::Active, Self::Waiting, Self::InTransaction];

    pub fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::Waiting => "waiting",
            Self::InTransaction => "in_transaction",
        }
    }
}

/// A logged-in client, as its session keeps it up to date for snapshots.
pub(crate) struct Client {
    pub(crate) pool: Arc<Pool>,
    source: SocketAddr,
    tls: bool,
    connected: Instant,
    /// Written by the session only. The low two bits are the [`ClientState`], the others the microseconds from
    /// `connected` to its start: one word, so that a reader never sees the one without the other.
    state: AtomicU64,
}

impl Client {
    pub(crate) fn new(pool: Arc<Pool>, source: SocketAddr, tls: bool, connected: Instant) -> Self {
        Self {
            pool,
            source,
            tls,
            connected,
            state: AtomicU64::new(ClientState::Idle as u64),
        }
    }

    fn set(&self, state: ClientState, since: Instant) {
        let since = micros(since.saturating_duration_since(self.connected));
        self.state
            .store(since << 2 | state as u64, Ordering::Relaxed);
    }

    pub(crate) fn idle(&self, since: Instant) {
        self.set(ClientState::Idle, since);
    }

    pub(crate) fn waiting(&self, since: Instant) {
        self.set(ClientState::Waiting, since);
    }

    pub(crate) fn active(&self, since: Instant) {
        self.set(ClientState::Active, since);
    }

    /// The connection it holds is in a transaction block. The time stays that of the checkout.
    pub(crate) fn in_transaction(&self) {
        let word = self.state.load(Ordering::Relaxed);
        self.state
            .store(word | ClientState::InTransaction as u64, Ordering::Relaxed);
    }

    fn row(&self, pid: i32, now: Instant) -> ClientRow {
        let word = self.state.load(Ordering::Relaxed);
        let since = self.connected + Duration::from_micros(word >> 2);
        ClientRow {
            pid,
            database: self.pool.key.database.clone(),
            user: self.pool.key.user.clone(),
            source: self.source,
            state: ClientState::ALL[(word & 3) as usize],
            connected_seconds: seconds(self.connected, now),
            state_seconds: seconds(since, now),
            tls: self.tls,
        }
    }
}

fn seconds(since: Instant, now: Instant) -> f64 {
    now.saturating_duration_since(since).as_secs_f64()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// In its pool, free.
    Idle,
    /// Held for a client.
    Active,
    /// Closed by the proxy; the server has yet to let go of it, and it keeps its place until then.
    Closing,
}

impl ServerState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::Closing => "closing",
        }
    }
}

/// An open server connection, as its pool keeps it up to date for snapshots.
pub(crate) struct Server {
    backend_pid: i32,
    opened: Instant,
    /// 0 while it is held for a client; [`Self::CLOSING`] once the proxy has closed it; else 1 more than the
    /// microseconds from `opened` to its return to the pool.
    idle: AtomicU64,
    statements: AtomicUsize,
}

impl Server {
    const CLOSING: u64 = u64::MAX;

    /// A connection opened at `opened` for a client.
    pub(crate) fn new(backend_pid: i32, opened: Instant) -> Self {
        Self {
            backend_pid,
            opened,
            idle: AtomicU64::new(0),
            statements: AtomicUsize::new(0),
        }
    }

    pub(crate) fn active(&self) {
        self.idle.store(0, Ordering::Relaxed);
    }

    pub(crate) fn idle(&self, since: Instant) {
        let since = micros(since.saturating_duration_since(self.opened));
        self.idle.store(since.saturating_add(1), Ordering::Relaxed);
    }

    pub(crate) fn closing(&self) {
        self.idle.store(Self::CLOSING, Ordering::Relaxed);
    }

    pub(crate) fn has_statements(&self, count: usize) {
        self.statements.store(count, Ordering::Relaxed);
    }

    fn row(&self, pool: &PoolKey, now: Instant) -> ServerRow {
        let (state, idle_seconds) = match self.idle.load(Ordering::Relaxed) {
            0 => (ServerState::Active, 0.0),
            Self::CLOSING => (ServerState::Closing, 0.0),
            n => {
                let since = self.opened + Duration::from_micros(n - 1);
                (ServerState::Idle, seconds(since, now))
            }
        };
        ServerRow {
            pool: pool.clone(),
            backend_pid: self.backend_pid,
            state,
            age_seconds: seconds(self.opened, now),
            idle_seconds,
            statements: self.statements.load(Ordering::Relaxed),
        }
    }
}

/// The state of the node at one moment.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub node: NodeSnapshot,
    /// Every configured pool and every removed one that still has clients, by database and user.
    pub pools: Vec<PoolSnapshot>,
    /// Every logged-in client, the one connected longest first.
    pub clients: Vec<ClientRow>,
    /// Every open server connection, by pool. One still being opened has no row.
    pub servers: Vec<ServerRow>,
}

#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    /// The version of the proxy.
    pub version: &'static str,
    /// When the process started serving.
    pub started_at: SystemTime,
    /// Logged-in clients.
    pub clients: usize,
    /// The setting `max_clients`.
    pub max_clients: usize,
    /// Accepted sockets that have not finished authentication.
    pub unauthenticated: usize,
    /// Bytes of client data reserved now, by all pools: messages longer than 64 KiB, extended-protocol batches until they are
    /// written, what is kept of them until they are answered, and stored prepared statements.
    pub memory_used: usize,
    /// The setting `memory_limit`, in bytes.
    pub memory_limit: usize,
    /// The number of the configuration in force: 1 is the one read at the start.
    pub config_generation: u64,
    /// Why the last attempt to load another configuration was rejected. `None` if it was not.
    pub config_error: Option<String>,
    pub upstreams: Vec<UpstreamSnapshot>,
    /// Failed logins (wrong password, whatever it was) for a (database, user) that has no pool.
    pub login_failures_unknown_total: u64,
    /// Logins refused for too many failures, for a (database, user) that has no pool.
    pub login_limited_unknown_total: u64,
    /// Connections refused, by reason: `max_clients`, `max_unauthenticated`, `tls_required`, or `protocol` for a
    /// client that broke the protocol, at login or later, or asked for a startup parameter that cannot be set.
    pub refused_total: Labelled<4>,
    /// Connections closed because they did not finish authentication within `startup_timeout`.
    pub startup_timeouts_total: u64,
    /// Batches refused with `53200` because `memory_limit` was reached.
    pub memory_refusals_total: u64,
    /// Failures of the operating system to accept a connection, such as too many open files.
    pub accept_errors_total: u64,
    /// Log lines dropped because the log's output was not read fast enough.
    pub log_dropped_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSnapshot {
    pub name: String,
    /// Connections open, being opened or being closed to it, all its pools together.
    pub servers: usize,
    /// The setting `upstream_max`.
    pub upstream_max: usize,
}

#[derive(Debug, Clone)]
pub struct PoolSnapshot {
    pub database: String,
    pub user: String,
    /// The name of the upstream it connects to.
    pub upstream: String,
    /// The setting `pool_size`.
    pub pool_size: usize,
    /// Whether an operator paused it.
    pub paused: bool,
    /// Clients logged in, as `max_clients` counts them.
    pub clients: usize,
    /// The setting `max_clients` of the pool; `None` if it is not set.
    pub max_clients: Option<usize>,
    /// Clients that hold a server connection.
    pub clients_active: usize,
    /// Clients waiting for a server connection: queued for one, or having one opened. `wait_seconds` measures this.
    pub clients_waiting: usize,
    /// How long the one of `clients_waiting` that has waited longest has waited so far. 0 if nobody waits.
    pub oldest_wait_seconds: f64,
    /// Clients logged in that neither hold nor wait for a server connection.
    pub clients_idle: usize,
    /// Server connections in use, or being opened.
    pub servers_active: usize,
    /// Server connections open and free.
    pub servers_idle: usize,
    /// Server connections the proxy has closed, or given up opening, and the server has yet to let go of. They count
    /// against `pool_size` and `upstream_max` until it has, for 1 second at most.
    pub servers_closing: usize,
    /// Transactions ended: by a commit, a rollback, the end of a statement outside a transaction block (an implicit
    /// transaction), or the loss of the connection.
    pub transactions_total: u64,
    /// Queries forwarded to a server: simple `Query` messages and `Execute` messages. A batch sent again after a stale
    /// statement counts once.
    pub queries_total: u64,
    /// Bytes read from clients of the pool after they logged in, not counting TLS.
    pub bytes_received_total: u64,
    /// Bytes written to clients of the pool after they logged in, not counting TLS.
    pub bytes_sent_total: u64,
    /// The whole wait of each checkout for a server connection, which `query_wait_timeout` bounds: the time in the
    /// queue, a pause of the pool included, and the opening of a connection. Observed once, when the checkout is served,
    /// times out or fails. One that found an idle connection is in the first bucket.
    pub wait_seconds: HistogramSnapshot,
    /// Checkouts that got no server connection within `query_wait_timeout`.
    pub wait_timeouts_total: u64,
    /// Server connections opened.
    pub server_connects_total: u64,
    /// Attempts to open a server connection that failed, those given up because the client's `query_wait_timeout` ended
    /// first included (they count in `wait_timeouts_total` as well).
    pub server_connect_errors_total: u64,
    /// Server connections closed because they broke or could no longer be trusted while a client was using them.
    pub server_lost_total: u64,
    /// Server connections that the server had not let go of 1 second after the proxy closed them. Their places were given
    /// to others all the same, so for a while the server may have had more connections than `upstream_max`.
    pub server_close_timeouts_total: u64,
    /// Logins that failed for a wrong password.
    pub login_failures_total: u64,
    /// Logins refused because their address had too many failures for this database and user.
    pub login_limited_total: u64,
    /// Logins refused because `clients` had reached `max_clients`.
    pub clients_refused_total: u64,
    /// Clients closed by a timeout, by kind: `write` (`client_write_timeout`), `idle_in_transaction`
    /// (`idle_in_transaction_timeout`), `idle_session` (`client_idle_timeout`), `message` (a message longer than 64 KiB
    /// did not arrive in the time its length allows).
    pub client_timeouts_total: Labelled<4>,
    /// Times a server refused a shared prepared statement with `0A000`, as after a schema change.
    pub stale_statements_total: u64,
    /// Batches sent again with their stale statement prepared anew, unseen by the client.
    pub reprepared_total: u64,
    /// Cancel requests of clients accepted for forwarding to a server. Whether they reached it is not known.
    pub cancels_total: u64,
    /// Age of the longest-held checkout: how long the client that has held a server connection longest has had it. 0
    /// if none is held.
    pub oldest_transaction_seconds: f64,
    /// Bytes its clients have reserved against `memory_limit`; at most half of that.
    pub pool_memory_bytes: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HistogramSnapshot {
    /// Each bound in seconds and how many values were at most that.
    pub buckets: [(f64, u64); WAIT_BOUNDS.len()],
    /// All values, those above the last bound included.
    pub count: u64,
    pub sum_seconds: f64,
}

#[derive(Debug, Clone)]
pub struct ClientRow {
    /// The process id the proxy gave the client for cancel requests; no process has it.
    pub pid: i32,
    pub database: String,
    pub user: String,
    /// The address the client connects from.
    pub source: SocketAddr,
    pub state: ClientState,
    /// Time since the connection was accepted.
    pub connected_seconds: f64,
    /// Time in this state; for `active` and `in_transaction`, since the client got its server connection.
    pub state_seconds: f64,
    /// Whether the client's connection uses TLS.
    pub tls: bool,
}

#[derive(Debug, Clone)]
pub struct ServerRow {
    pub pool: PoolKey,
    /// The process id of the PostgreSQL backend.
    pub backend_pid: i32,
    pub state: ServerState,
    /// Time since it was opened.
    pub age_seconds: f64,
    /// Time since it was last used; 0 unless it is idle.
    pub idle_seconds: f64,
    /// Prepared statements the proxy keeps on it, as of the last time a client gave it back.
    pub statements: usize,
}

/// The clients of one pool.
#[derive(Default)]
struct Tally {
    active: usize,
    waiting: usize,
    idle: usize,
    oldest_wait: f64,
    oldest_transaction: f64,
}

impl Tally {
    fn add(&mut self, row: &ClientRow) {
        match row.state {
            ClientState::Idle => self.idle += 1,
            ClientState::Waiting => {
                self.waiting += 1;
                self.oldest_wait = self.oldest_wait.max(row.state_seconds);
            }
            ClientState::Active | ClientState::InTransaction => {
                self.active += 1;
                self.oldest_transaction = self.oldest_transaction.max(row.state_seconds);
            }
        }
    }
}

impl<C: Connector> Shared<C> {
    /// The state of the node now. Costs time in proportion to the clients and server connections, none of it at the
    /// expense of the sessions: see the module documentation.
    pub fn snapshot(&self) -> Snapshot {
        let mut connected = self.cancels.clients();
        connected.sort_unstable_by_key(|(pid, client)| (client.connected, *pid));
        let now = Instant::now();
        let mut tallies: HashMap<*const Pool, Tally> = HashMap::new();
        let clients = connected
            .iter()
            .map(|(pid, client)| {
                let row = client.row(*pid, now);
                let pool = Arc::as_ptr(&client.pool);
                tallies.entry(pool).or_default().add(&row);
                row
            })
            .collect();

        let mut pools: Vec<PoolSnapshot> = Vec::new();
        let mut servers = Vec::new();
        let mut all = self.registry.pools();
        // Stable: of two with the same key, the one in the configuration stays first.
        all.sort_by(|a, b| a.key().cmp(b.key()));
        for pool in all {
            let config = pool.config();
            let open = pool.servers();
            let now = Instant::now();
            servers.extend(open.iter().map(|server| server.row(&config.key, now)));
            let (servers_active, servers_idle, servers_closing) = pool.connections();
            // One that was removed and added again has a row: its counters and clients are in it already.
            if let Some(row) = pools
                .last_mut()
                .filter(|r| (&r.database, &r.user) == (&config.key.database, &config.key.user))
            {
                row.servers_active += servers_active;
                row.servers_closing += servers_closing;
                continue;
            }
            let counters = pool.counters();
            let tally = tallies.remove(&Arc::as_ptr(counters)).unwrap_or_default();
            pools.push(PoolSnapshot {
                database: config.key.database.clone(),
                user: config.key.user.clone(),
                upstream: config.upstream.clone(),
                pool_size: config.pool_size,
                paused: pool.is_paused(),
                clients: counters.clients.load(Ordering::Relaxed),
                max_clients: config.max_clients,
                clients_active: tally.active,
                clients_waiting: tally.waiting,
                oldest_wait_seconds: tally.oldest_wait,
                clients_idle: tally.idle,
                servers_active,
                servers_idle,
                servers_closing,
                transactions_total: counters.transactions.get(),
                queries_total: counters.queries.get(),
                bytes_received_total: counters.bytes_received.get(),
                bytes_sent_total: counters.bytes_sent.get(),
                wait_seconds: counters.wait.snapshot(),
                wait_timeouts_total: counters.wait_timeouts.get(),
                server_connects_total: counters.server_connects.get(),
                server_connect_errors_total: counters.server_connect_errors.get(),
                server_lost_total: counters.server_lost.get(),
                server_close_timeouts_total: counters.server_close_timeouts.get(),
                login_failures_total: counters.login_failures.get(),
                login_limited_total: counters.login_limited.get(),
                clients_refused_total: counters.clients_refused.get(),
                client_timeouts_total: TimeoutKind::ALL
                    .map(|kind| (kind.name(), counters.client_timeouts[kind as usize].get())),
                stale_statements_total: counters.stale_statements.get(),
                reprepared_total: counters.reprepared.get(),
                cancels_total: counters.cancels.get(),
                oldest_transaction_seconds: tally.oldest_transaction,
                pool_memory_bytes: counters.memory.used(),
            });
        }

        let node = &self.stats;
        let config = self.config();
        let load = self.config_state();
        Snapshot {
            node: NodeSnapshot {
                version: env!("CARGO_PKG_VERSION"),
                started_at: node.started_at,
                clients: self.clients(),
                max_clients: config.node.max_clients,
                unauthenticated: self.unauthenticated(),
                memory_used: self.memory_used(),
                memory_limit: config.node.memory_limit,
                config_generation: load.generation,
                config_error: load.error,
                upstreams: self.registry.upstreams(),
                login_failures_unknown_total: node.login_failures_unknown.get(),
                login_limited_unknown_total: node.login_limited_unknown.get(),
                refused_total: Refusal::ALL
                    .map(|reason| (reason.name(), node.refused[reason as usize].get())),
                startup_timeouts_total: node.startup_timeouts.get(),
                memory_refusals_total: node.memory_refusals.get(),
                accept_errors_total: node.accept_errors.get(),
                log_dropped_total: log::dropped(),
            },
            pools,
            clients,
            servers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_are_cumulative() {
        let h = Histogram::default();
        for ms in [0, 1, 2, 5, 90, 1_000, 30_000, 30_001] {
            h.observe(Duration::from_millis(ms));
        }
        let s = h.snapshot();
        // A value on a bound belongs to its bucket.
        assert_eq!(s.buckets.map(|(_, n)| n), [2, 4, 4, 5, 5, 6, 6, 7]);
        assert_eq!(s.buckets.map(|(bound, _)| bound), WAIT_BOUNDS);
        assert_eq!(s.count, 8);
        assert!((s.sum_seconds - 61.099).abs() < 1e-9, "{}", s.sum_seconds);
    }

    #[test]
    fn labels_are_in_the_order_of_their_counters() {
        for (i, reason) in Refusal::ALL.into_iter().enumerate() {
            assert_eq!(reason as usize, i);
        }
        for (i, kind) in TimeoutKind::ALL.into_iter().enumerate() {
            assert_eq!(kind as usize, i);
        }
        for (i, state) in ClientState::ALL.into_iter().enumerate() {
            assert_eq!(state as usize, i);
        }
    }

    #[test]
    fn a_client_keeps_its_state_and_the_time_of_it() {
        let key = PoolKey {
            database: "d".into(),
            user: "u".into(),
        };
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let client = Client::new(
            Arc::new(Pool::new(key)),
            "127.0.0.1:1".parse().unwrap(),
            true,
            t,
        );
        let seen = |now| {
            let row = client.row(7, now);
            (row.state, row.connected_seconds, row.state_seconds)
        };
        assert_eq!(seen(at(1)), (ClientState::Idle, 1.0, 1.0));
        client.waiting(at(2));
        assert_eq!(seen(at(3)), (ClientState::Waiting, 3.0, 1.0));
        client.active(at(4));
        assert_eq!(seen(at(6)), (ClientState::Active, 6.0, 2.0));
        client.in_transaction();
        assert_eq!(seen(at(7)), (ClientState::InTransaction, 7.0, 3.0));
        client.idle(at(8));
        assert_eq!(seen(at(8)), (ClientState::Idle, 8.0, 0.0));
        // A state newer than the snapshot's clock is not negative.
        assert_eq!(seen(at(5)).2, 0.0);
    }
}
