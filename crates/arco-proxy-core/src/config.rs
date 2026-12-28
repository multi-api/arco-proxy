//! Configuration types and their validation. Loading from a file lives in the binary crate.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::protocol::MAX_MESSAGE_LEN;
use crate::secret::Secret;
use crate::server::check_extra_ca;

#[derive(Debug, Clone)]
pub struct Config {
    pub node: NodeConfig,
    pub upstreams: BTreeMap<String, Upstream>,
    pub pools: Vec<PoolConfig>,
    /// The admin console. `None`: not served.
    pub admin: Option<AdminConfig>,
    /// The HTTP endpoint. `None`: not served.
    pub http: Option<HttpConfig>,
}

#[derive(Debug, Clone)]
pub struct AdminConfig {
    pub listen: AdminListen,
    pub password: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminListen {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub listen: SocketAddr,
    pub password: Option<Secret>,
    pub status_page: bool,
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub listen: SocketAddr,
    pub max_clients: usize,
    pub client_tls: Option<ClientTls>,
    pub query_wait_timeout: Duration,
    pub server_idle_timeout: Duration,
    pub server_lifetime: Duration,
    pub connect_timeout: Duration,
    pub prepared_cache_size: usize,
    /// Longest wait for a client to accept bytes while a server connection is held.
    pub client_write_timeout: Duration,
    /// Longest silence from a client inside a transaction. `None`: off.
    pub idle_in_transaction_timeout: Option<Duration>,
    /// Longest silence from a client outside a transaction. `None`: off.
    pub client_idle_timeout: Option<Duration>,
    /// Time allowed from accept to the end of authentication.
    pub startup_timeout: Duration,
    /// Sockets that have not finished authentication.
    pub max_unauthenticated: usize,
    /// Time running transactions get after `SIGTERM`.
    pub shutdown_grace: Duration,
    /// Bytes the proxy may hold in client batches and stored statement text, all clients together.
    pub memory_limit: usize,
    /// The longest message taken from a server, as its length word counts it. Each server connection holds one, twice.
    pub max_server_message: usize,
    /// Concurrent cancel connections per pool.
    pub cancel_permits_per_pool: usize,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 5432)),
            max_clients: 5000,
            client_tls: None,
            query_wait_timeout: Duration::from_secs(30),
            server_idle_timeout: Duration::from_secs(60),
            server_lifetime: Duration::from_secs(3600),
            connect_timeout: Duration::from_secs(120),
            prepared_cache_size: 200,
            client_write_timeout: Duration::from_secs(30),
            idle_in_transaction_timeout: Some(Duration::from_secs(60)),
            client_idle_timeout: Some(Duration::from_secs(30 * 60)),
            startup_timeout: Duration::from_secs(10),
            max_unauthenticated: 2000,
            shutdown_grace: Duration::from_secs(30),
            memory_limit: 256 * 1024 * 1024,
            max_server_message: MAX_MESSAGE_LEN,
            cancel_permits_per_pool: 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientTls {
    pub cert_pem: Vec<u8>,
    pub key_pem: Secret,
    pub required: bool,
}

#[derive(Debug, Clone)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub upstream_max: usize,
    pub tls: UpstreamTls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTls {
    VerifyFull { extra_ca_pem: Option<Vec<u8>> },
    Require,
    Disable,
}

impl Default for UpstreamTls {
    fn default() -> Self {
        UpstreamTls::VerifyFull { extra_ca_pem: None }
    }
}

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub key: PoolKey,
    pub upstream: String,
    pub upstream_database: String,
    pub password: Secret,
    pub pool_size: usize,
    /// Clients logged in to the pool. `None`: no limit but the node's `max_clients`.
    pub max_clients: Option<usize>,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct PoolKey {
    pub database: String,
    pub user: String,
}

/// What differs between two configurations. It names pools and settings and never holds a value, so it can be logged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigDiff {
    pub added: Vec<PoolKey>,
    pub removed: Vec<PoolKey>,
    pub changed: Vec<(PoolKey, PoolChange)>,
    pub node: NodeChange,
    /// Sections that changed and keep their old content until the process is restarted: `node.listen`, `node.tls` (the
    /// certificate, its key, or whether there is one), `admin.listen` and `http.listen`. If something else changed in the
    /// section of one of the last two, which is kept as well, that is named too: `admin.password`, `http.password`,
    /// `http.status_page`.
    pub restart_required: Vec<&'static str>,
}

/// What changed in a pool that both configurations have.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolChange {
    /// `pool_size`.
    pub size: bool,
    pub password: bool,
    /// Where it connects to: the upstream, its host, port or TLS mode, or the database there.
    pub target: bool,
    /// `max_clients`.
    pub clients: bool,
}

/// What changed outside the pools and takes effect while the process runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeChange {
    /// The names of the settings, `upstream_max` if that of any upstream changed.
    pub settings: Vec<&'static str>,
    /// Those that only server connections opened from now on have: `prepared_cache_size`. One that is open keeps the old
    /// value until it is closed, at the latest at the end of its `server_lifetime`.
    pub new_connections: Vec<&'static str>,
}

const LISTEN: &str = "node.listen";
const TLS: &str = "node.tls";
const ADMIN_LISTEN: &str = "admin.listen";
const HTTP_LISTEN: &str = "http.listen";
const ADMIN_PASSWORD: &str = "admin.password";
const HTTP_PASSWORD: &str = "http.password";
const STATUS_PAGE: &str = "http.status_page";

/// Never carries a password: the texts are built by the loader and name settings. Not the file or variable that a
/// setting names either: someone may have written the password itself there.
#[derive(Debug)]
pub enum ConfigError {
    /// A file could not be read: the one that the setting `named_by` has the path of, or the configuration file.
    Unreadable {
        named_by: Option<String>,
        kind: io::ErrorKind,
        errno: Option<i32>,
    },
    /// There is no pool: more likely a file that is still being written than a wish.
    NoPools,
    DuplicatePool(PoolKey),
    UnknownUpstream {
        pool: PoolKey,
        upstream: String,
    },
    ZeroLimit(&'static str),
    TooSmall {
        name: &'static str,
        min: &'static str,
    },
    AdminNotLocal,
    AdminNeedsPassword,
    HttpNeedsPassword,
    PoolLargerThanUpstream {
        pool: PoolKey,
    },
    /// The file is not TOML of the right structure.
    Syntax {
        line: Option<usize>,
        problem: String,
    },
    /// A setting has a value that cannot be used.
    Setting {
        field: String,
        problem: String,
    },
    /// The password of `field` could not be had.
    Password {
        field: String,
        problem: String,
    },
    /// Nothing is wrong with the configuration.
    Internal(&'static str),
}

impl ConfigError {
    /// [`Self::Unreadable`] for the file that the setting `field` names.
    pub fn unreadable(field: &str, e: &io::Error) -> Self {
        Self::Unreadable {
            named_by: Some(field.into()),
            kind: e.kind(),
            errno: e.raw_os_error(),
        }
    }

    /// [`Self::Setting`]
    pub fn setting(field: impl Into<String>, problem: impl Into<String>) -> Self {
        Self::Setting {
            field: field.into(),
            problem: problem.into(),
        }
    }

    /// What is wrong, as a word fixed here.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Unreadable { .. } => "unreadable",
            Self::NoPools => "no_pools",
            Self::DuplicatePool(_) => "duplicate_pool",
            Self::UnknownUpstream { .. } => "unknown_upstream",
            Self::ZeroLimit(_) => "zero_limit",
            Self::TooSmall { .. } => "too_small",
            Self::AdminNotLocal => "admin_not_local",
            Self::AdminNeedsPassword => "admin_needs_password",
            Self::HttpNeedsPassword => "http_needs_password",
            Self::PoolLargerThanUpstream { .. } => "pool_larger_than_upstream",
            Self::Syntax { .. } => "syntax",
            Self::Setting { .. } => "invalid_setting",
            Self::Password { .. } => "password",
            Self::Internal(_) => "internal",
        }
    }

    /// The setting that is wrong.
    pub fn field(&self) -> Option<&str> {
        match self {
            Self::Unreadable { named_by, .. } => named_by.as_deref(),
            Self::NoPools | Self::DuplicatePool(_) => Some("pools"),
            Self::UnknownUpstream { .. } => Some("pools.upstream"),
            Self::ZeroLimit(name) | Self::TooSmall { name, .. } => Some(name),
            Self::AdminNotLocal => Some(ADMIN_LISTEN),
            Self::AdminNeedsPassword => Some("admin.password"),
            Self::HttpNeedsPassword => Some("http.password"),
            Self::PoolLargerThanUpstream { .. } => Some("pool_size"),
            Self::Setting { field, .. } | Self::Password { field, .. } => Some(field),
            Self::Syntax { .. } | Self::Internal(_) => None,
        }
    }

    /// The pool that is wrong.
    pub fn pool(&self) -> Option<&PoolKey> {
        match self {
            Self::DuplicatePool(pool)
            | Self::UnknownUpstream { pool, .. }
            | Self::PoolLargerThanUpstream { pool } => Some(pool),
            _ => None,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable {
                named_by,
                kind,
                errno,
            } => {
                match named_by {
                    Some(field) => write!(f, "{field}: cannot read the file: {kind:?}")?,
                    None => write!(f, "cannot read the configuration file: {kind:?}")?,
                }
                errno.map_or(Ok(()), |n| write!(f, " (errno {n})"))
            }
            Self::NoPools => f.write_str("the configuration has no pools"),
            Self::DuplicatePool(k) => write!(f, "duplicate pool {}/{}", k.database, k.user),
            Self::UnknownUpstream { pool, upstream } => write!(
                f,
                "pool {}/{} refers to unknown upstream {upstream:?}",
                pool.database, pool.user
            ),
            Self::ZeroLimit(name) => write!(f, "{name} must be greater than zero"),
            Self::TooSmall { name, min } => write!(f, "{name} must be at least {min}"),
            Self::AdminNotLocal => {
                f.write_str("admin.listen must be a Unix socket or a loopback address")
            }
            Self::AdminNeedsPassword => {
                f.write_str("admin.password is required when admin.listen is not a Unix socket")
            }
            Self::HttpNeedsPassword => {
                f.write_str("http.password is required when http.listen is not a loopback address")
            }
            Self::PoolLargerThanUpstream { pool } => write!(
                f,
                "pool_size of {}/{} is larger than upstream_max of its upstream",
                pool.database, pool.user
            ),
            Self::Syntax { problem, .. } => write!(f, "invalid configuration: {problem}"),
            Self::Setting { field, problem } => {
                write!(f, "invalid configuration: {field}: {problem}")
            }
            Self::Password { field, problem } => {
                write!(f, "cannot read password: {field}: {problem}")
            }
            Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Whether the proxy can serve with it, at the start or after a reload: [`Self::validate`], at least one pool, and CA
    /// files that can be used. They are only needed when a connection is opened, which would be too late to refuse them.
    pub fn check(&self) -> Result<(), ConfigError> {
        self.validate()?;
        if self.pools.is_empty() {
            return Err(ConfigError::NoPools);
        }
        for (name, upstream) in &self.upstreams {
            if let UpstreamTls::VerifyFull {
                extra_ca_pem: Some(pem),
            } = &upstream.tls
            {
                check_extra_ca(pem)
                    .map_err(|e| ConfigError::setting(format!("upstreams.{name}.ca_file"), e))?;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.node.max_clients == 0 {
            return Err(ConfigError::ZeroLimit("max_clients"));
        }
        // 0 would mean preparing and closing every statement in each batch; not supported.
        if self.node.prepared_cache_size == 0 {
            return Err(ConfigError::ZeroLimit("prepared_cache_size"));
        }
        self.node.check_bounds()?;
        if let Some(AdminConfig {
            listen: AdminListen::Tcp(addr),
            password,
        }) = &self.admin
        {
            if !addr.ip().is_loopback() {
                return Err(ConfigError::AdminNotLocal);
            }
            // Every user of the machine can connect there; the permissions of a socket file are a door of their own.
            if password.as_ref().is_none_or(|p| p.expose().is_empty()) {
                return Err(ConfigError::AdminNeedsPassword);
            }
        }
        if let Some(http) = &self.http
            && !http.listen.ip().is_loopback()
            && http.password.as_ref().is_none_or(|p| p.expose().is_empty())
        {
            return Err(ConfigError::HttpNeedsPassword);
        }
        for up in self.upstreams.values() {
            if up.upstream_max == 0 {
                return Err(ConfigError::ZeroLimit("upstream_max"));
            }
        }
        let mut seen = std::collections::HashSet::new();
        for pool in &self.pools {
            if !seen.insert(&pool.key) {
                return Err(ConfigError::DuplicatePool(pool.key.clone()));
            }
            if pool.pool_size == 0 {
                return Err(ConfigError::ZeroLimit("pool_size"));
            }
            // Above the node's it does nothing, which is no error.
            if pool.max_clients == Some(0) {
                return Err(ConfigError::ZeroLimit("pools.max_clients"));
            }
            let Some(up) = self.upstreams.get(&pool.upstream) else {
                return Err(ConfigError::UnknownUpstream {
                    pool: pool.key.clone(),
                    upstream: pool.upstream.clone(),
                });
            };
            if pool.pool_size > up.upstream_max {
                return Err(ConfigError::PoolLargerThanUpstream {
                    pool: pool.key.clone(),
                });
            }
        }
        Ok(())
    }
}

impl Config {
    /// What changes if `new` takes the place of `self`. Secrets are compared and not shown.
    pub fn diff(&self, new: &Config) -> ConfigDiff {
        fn by_key(c: &Config) -> BTreeMap<&PoolKey, &PoolConfig> {
            c.pools.iter().map(|p| (&p.key, p)).collect()
        }
        fn missing(from: &BTreeMap<&PoolKey, &PoolConfig>, of: &Config) -> Vec<PoolKey> {
            by_key(of)
                .into_keys()
                .filter(|k| !from.contains_key(k))
                .cloned()
                .collect()
        }
        let (old_pools, new_pools) = (by_key(self), by_key(new));
        let changed = old_pools
            .iter()
            .filter_map(|(key, old)| {
                let pool = new_pools.get(key)?;
                let change = PoolChange {
                    size: old.pool_size != pool.pool_size,
                    password: !old.password.same(&pool.password),
                    target: self.target(old) != new.target(pool),
                    clients: old.max_clients != pool.max_clients,
                };
                (change != PoolChange::default()).then(|| ((*key).clone(), change))
            })
            .collect();
        let restart_required = self.restart_required(new);
        ConfigDiff {
            added: missing(&old_pools, new),
            removed: missing(&new_pools, self),
            changed,
            node: self.node_change(new, &restart_required),
            restart_required,
        }
    }

    /// Everything that says where the connections of `pool` go.
    fn target<'a>(&'a self, pool: &'a PoolConfig) -> impl PartialEq + use<'a> {
        let upstream = self.upstreams.get(&pool.upstream);
        (
            &pool.upstream,
            &pool.upstream_database,
            upstream.map(Upstream::target),
        )
    }

    fn admin_password(&self) -> Option<&Secret> {
        self.admin.as_ref()?.password.as_ref()
    }

    fn http_password(&self) -> Option<&Secret> {
        self.http.as_ref()?.password.as_ref()
    }

    fn status_page(&self) -> Option<bool> {
        self.http.as_ref().map(|h| h.status_page)
    }

    fn restart_required(&self, new: &Config) -> Vec<&'static str> {
        let same_tls = match (&self.node.client_tls, &new.node.client_tls) {
            (Some(a), Some(b)) => a.cert_pem == b.cert_pem && a.key_pem.same(&b.key_pem),
            (a, b) => a.is_none() && b.is_none(),
        };
        let listen = |c: &Config| {
            let admin = c.admin.as_ref().map(|a| a.listen.clone());
            (admin, c.http.as_ref().map(|h| h.listen))
        };
        let ((admin, http), (new_admin, new_http)) = (listen(self), listen(new));
        let (admin_moved, http_moved) = (admin != new_admin, http != new_http);
        // Whoever changes a password must learn that the old one stays. Only if there was a section and still is.
        let admin_kept = admin_moved && admin.is_some() && new_admin.is_some();
        let http_kept = http_moved && http.is_some() && new_http.is_some();
        let same = same_password;
        names_of([
            (LISTEN, self.node.listen != new.node.listen),
            (TLS, !same_tls),
            (ADMIN_LISTEN, admin_moved),
            (HTTP_LISTEN, http_moved),
            (
                ADMIN_PASSWORD,
                admin_kept && !same(self.admin_password(), new.admin_password()),
            ),
            (
                HTTP_PASSWORD,
                http_kept && !same(self.http_password(), new.http_password()),
            ),
            (
                STATUS_PAGE,
                http_kept && self.status_page() != new.status_page(),
            ),
        ])
    }

    /// The settings that differ, without the sections that keep their old content.
    fn node_change(&self, new: &Config, restart: &[&'static str]) -> NodeChange {
        let (a, b) = (&self.node, &new.node);
        let live = |section, changed: bool| changed && !restart.contains(&section);
        let tls_required = |c: &Config| c.node.client_tls.as_ref().map(|t| t.required);
        let same = same_password;
        let upstream_max = self.upstreams.iter().any(|(name, old)| {
            let new = new.upstreams.get(name);
            new.is_some_and(|new| new.upstream_max != old.upstream_max)
        });
        let settings = names_of([
            ("max_clients", a.max_clients != b.max_clients),
            (
                "query_wait_timeout",
                a.query_wait_timeout != b.query_wait_timeout,
            ),
            (
                "server_idle_timeout",
                a.server_idle_timeout != b.server_idle_timeout,
            ),
            ("server_lifetime", a.server_lifetime != b.server_lifetime),
            ("connect_timeout", a.connect_timeout != b.connect_timeout),
            (
                "client_write_timeout",
                a.client_write_timeout != b.client_write_timeout,
            ),
            (
                "idle_in_transaction_timeout",
                a.idle_in_transaction_timeout != b.idle_in_transaction_timeout,
            ),
            (
                "client_idle_timeout",
                a.client_idle_timeout != b.client_idle_timeout,
            ),
            ("startup_timeout", a.startup_timeout != b.startup_timeout),
            (
                "max_unauthenticated",
                a.max_unauthenticated != b.max_unauthenticated,
            ),
            ("shutdown_grace", a.shutdown_grace != b.shutdown_grace),
            ("memory_limit", a.memory_limit != b.memory_limit),
            (
                "max_server_message",
                a.max_server_message != b.max_server_message,
            ),
            (
                "cancel_permits_per_pool",
                a.cancel_permits_per_pool != b.cancel_permits_per_pool,
            ),
            ("upstream_max", upstream_max),
            (
                "tls.required",
                live(TLS, tls_required(self) != tls_required(new)),
            ),
            (
                ADMIN_PASSWORD,
                live(
                    ADMIN_LISTEN,
                    !same(self.admin_password(), new.admin_password()),
                ),
            ),
            (
                HTTP_PASSWORD,
                live(
                    HTTP_LISTEN,
                    !same(self.http_password(), new.http_password()),
                ),
            ),
            (
                STATUS_PAGE,
                live(HTTP_LISTEN, self.status_page() != new.status_page()),
            ),
        ]);
        let new_connections = names_of([(
            "prepared_cache_size",
            a.prepared_cache_size != b.prepared_cache_size,
        )]);
        NodeChange {
            settings,
            new_connections,
        }
    }

    /// `self` with the sections of `restart` as `running` has them, each as a whole: a new password policy never meets
    /// an old address.
    pub(crate) fn keeping(
        self: Arc<Self>,
        running: &Config,
        restart: &[&'static str],
    ) -> Arc<Self> {
        if restart.is_empty() {
            return self;
        }
        let mut config = Config::clone(&self);
        for section in restart {
            match *section {
                LISTEN => config.node.listen = running.node.listen,
                TLS => config.node.client_tls = running.node.client_tls.clone(),
                ADMIN_LISTEN => config.admin = running.admin.clone(),
                HTTP_LISTEN => config.http = running.http.clone(),
                _ => {}
            }
        }
        Arc::new(config)
    }
}

fn same_password(a: Option<&Secret>, b: Option<&Secret>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.same(b),
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// The names of what changed.
fn names_of<const N: usize>(items: [(&'static str, bool); N]) -> Vec<&'static str> {
    items
        .into_iter()
        .filter_map(|(name, changed)| changed.then_some(name))
        .collect()
}

impl Upstream {
    /// Everything that says where its connections go.
    pub(crate) fn target(&self) -> (&str, u16, &UpstreamTls) {
        (&self.host, self.port, &self.tls)
    }
}

impl NodeConfig {
    /// The lower bounds, and the upper one of `max_server_message`. An idle timeout that is off (`None`) has none; `shutdown_grace` may be zero.
    fn check_bounds(&self) -> Result<(), ConfigError> {
        let too_small = |name, min| Err(ConfigError::TooSmall { name, min });
        const MS: fn(u64) -> Duration = Duration::from_millis;
        for (name, value, min, bound) in [
            (
                "client_write_timeout",
                Some(self.client_write_timeout),
                "1s",
                MS(1_000),
            ),
            (
                "idle_in_transaction_timeout",
                self.idle_in_transaction_timeout,
                "1s",
                MS(1_000),
            ),
            (
                "client_idle_timeout",
                self.client_idle_timeout,
                "10s",
                MS(10_000),
            ),
            (
                "startup_timeout",
                Some(self.startup_timeout),
                "1s",
                MS(1_000),
            ),
            (
                "query_wait_timeout",
                Some(self.query_wait_timeout),
                "100ms",
                MS(100),
            ),
            (
                "connect_timeout",
                Some(self.connect_timeout),
                "1s",
                MS(1_000),
            ),
            (
                "server_idle_timeout",
                Some(self.server_idle_timeout),
                "1s",
                MS(1_000),
            ),
            (
                "server_lifetime",
                Some(self.server_lifetime),
                "10s",
                MS(10_000),
            ),
        ] {
            if value.is_some_and(|v| v < bound) {
                return too_small(name, min);
            }
        }
        if self.max_unauthenticated < 1 {
            return too_small("max_unauthenticated", "1");
        }
        if self.memory_limit < 64 * 1024 * 1024 {
            return too_small("memory_limit", "64MiB");
        }
        if self.max_server_message < 64 * 1024 {
            return too_small("max_server_message", "64KiB");
        }
        if self.max_server_message > MAX_MESSAGE_LEN {
            return Err(ConfigError::setting(
                "node.max_server_message",
                "must be at most 64MiB",
            ));
        }
        if self.cancel_permits_per_pool < 1 {
            return too_small("cancel_permits_per_pool", "1");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(db: &str) -> PoolKey {
        PoolKey {
            database: db.into(),
            user: "u".into(),
        }
    }

    fn pool(db: &str, upstream: &str, size: usize) -> PoolConfig {
        PoolConfig {
            key: key(db),
            upstream: upstream.into(),
            upstream_database: db.into(),
            password: Secret::new("pw".into()),
            pool_size: size,
            max_clients: None,
        }
    }

    fn config(pools: Vec<PoolConfig>) -> Config {
        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "main".to_string(),
            Upstream {
                host: "db".into(),
                port: 5432,
                upstream_max: 10,
                tls: UpstreamTls::default(),
            },
        );
        Config {
            node: NodeConfig::default(),
            upstreams,
            pools,
            admin: None,
            http: None,
        }
    }

    #[test]
    fn valid_config_passes() {
        assert!(
            config(vec![pool("a", "main", 10), pool("b", "main", 1)])
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn duplicate_pool_key_is_rejected() {
        let c = config(vec![pool("a", "main", 1), pool("a", "main", 2)]);
        assert!(matches!(c.validate(), Err(ConfigError::DuplicatePool(k)) if k == key("a")));
    }

    #[test]
    fn unknown_upstream_is_rejected() {
        let c = config(vec![pool("a", "nope", 1)]);
        assert!(
            matches!(c.validate(), Err(ConfigError::UnknownUpstream { upstream, .. }) if upstream == "nope")
        );
    }

    #[test]
    fn pool_size_over_upstream_max_is_rejected() {
        let c = config(vec![pool("a", "main", 11)]);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::PoolLargerThanUpstream { .. })
        ));
    }

    #[test]
    fn zero_pool_size_is_rejected() {
        let c = config(vec![pool("a", "main", 0)]);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::ZeroLimit("pool_size"))
        ));
    }

    #[test]
    fn a_pool_limit_of_zero_is_refused() {
        let mut c = config(vec![pool("a", "main", 1)]);
        c.pools[0].max_clients = Some(0);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::ZeroLimit("pools.max_clients"))
        ));
        c.pools[0].max_clients = Some(1);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn above_the_node_is_allowed() {
        let mut c = config(vec![pool("a", "main", 1), pool("b", "main", 1)]);
        c.node.max_clients = 10;
        c.pools[0].max_clients = Some(11);
        c.pools[1].max_clients = Some(usize::MAX);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn a_changed_limit_is_a_change() {
        let mut old = config(vec![pool("a", "main", 1), pool("same", "main", 1)]);
        let only_clients = PoolChange {
            clients: true,
            ..PoolChange::default()
        };
        for limit in [Some(5), Some(3), None] {
            let mut new = old.clone();
            new.pools[0].max_clients = limit;
            let diff = old.diff(&new);
            let changed = vec![(key("a"), only_clients)];
            assert_eq!(
                diff,
                ConfigDiff {
                    changed,
                    ..ConfigDiff::default()
                }
            );
            old = new;
        }
    }

    #[test]
    fn zero_max_clients_and_upstream_max_are_rejected() {
        let mut c = config(vec![]);
        c.node.max_clients = 0;
        assert!(matches!(
            c.validate(),
            Err(ConfigError::ZeroLimit("max_clients"))
        ));
        let mut c = config(vec![]);
        c.upstreams.get_mut("main").unwrap().upstream_max = 0;
        assert!(matches!(
            c.validate(),
            Err(ConfigError::ZeroLimit("upstream_max"))
        ));
    }

    #[test]
    fn zero_prepared_cache_size_is_rejected() {
        let mut c = config(vec![]);
        c.node.prepared_cache_size = 0;
        let e = c.validate().unwrap_err();
        assert!(matches!(e, ConfigError::ZeroLimit("prepared_cache_size")));
        assert_eq!(
            e.to_string(),
            "prepared_cache_size must be greater than zero"
        );
    }

    #[test]
    fn defaults_match_the_constraints() {
        let n = NodeConfig::default();
        assert_eq!(n.listen.port(), 5432);
        assert_eq!(n.query_wait_timeout, Duration::from_secs(30));
        assert_eq!(n.server_idle_timeout, Duration::from_secs(60));
        assert_eq!(n.server_lifetime, Duration::from_secs(3600));
        assert_eq!(n.connect_timeout, Duration::from_secs(120));
        assert_eq!(n.prepared_cache_size, 200);
        assert!(n.client_tls.is_none());
    }

    #[test]
    fn defaults_match_the_table() {
        let n = NodeConfig::default();
        assert_eq!(n.client_write_timeout, Duration::from_secs(30));
        assert_eq!(n.idle_in_transaction_timeout, Some(Duration::from_secs(60)));
        assert_eq!(n.client_idle_timeout, Some(Duration::from_secs(30 * 60)));
        assert_eq!(n.startup_timeout, Duration::from_secs(10));
        assert_eq!(n.max_unauthenticated, 2000);
        assert_eq!(n.shutdown_grace, Duration::from_secs(30));
        assert_eq!(n.memory_limit, 256 * 1024 * 1024);
        assert_eq!(n.max_server_message, 64 * 1024 * 1024);
        assert_eq!(n.cancel_permits_per_pool, 4);
    }

    #[test]
    fn values_below_the_bound_are_refused() {
        type Set = fn(&mut NodeConfig, Duration);
        let durations: [(&str, &str, u64, Set); 8] = [
            ("client_write_timeout", "1s", 1000, |n, d| {
                n.client_write_timeout = d
            }),
            ("idle_in_transaction_timeout", "1s", 1000, |n, d| {
                n.idle_in_transaction_timeout = Some(d)
            }),
            ("client_idle_timeout", "10s", 10_000, |n, d| {
                n.client_idle_timeout = Some(d)
            }),
            ("startup_timeout", "1s", 1000, |n, d| n.startup_timeout = d),
            ("query_wait_timeout", "100ms", 100, |n, d| {
                n.query_wait_timeout = d
            }),
            ("connect_timeout", "1s", 1000, |n, d| n.connect_timeout = d),
            ("server_idle_timeout", "1s", 1000, |n, d| {
                n.server_idle_timeout = d
            }),
            ("server_lifetime", "10s", 10_000, |n, d| {
                n.server_lifetime = d
            }),
        ];
        for (name, min, ms, set) in durations {
            let mut c = config(vec![]);
            set(&mut c.node, Duration::from_millis(ms));
            assert!(c.validate().is_ok(), "{name} at the bound");
            set(&mut c.node, Duration::from_millis(ms - 1));
            assert_too_small(&c, name, min);
        }

        type SetSize = fn(&mut NodeConfig, usize);
        let sizes: [(&str, &str, usize, SetSize); 4] = [
            ("max_unauthenticated", "1", 1, |n, v| {
                n.max_unauthenticated = v
            }),
            ("memory_limit", "64MiB", 64 * 1024 * 1024, |n, v| {
                n.memory_limit = v
            }),
            ("max_server_message", "64KiB", 64 * 1024, |n, v| {
                n.max_server_message = v
            }),
            ("cancel_permits_per_pool", "1", 1, |n, v| {
                n.cancel_permits_per_pool = v
            }),
        ];
        for (name, min, bound, set) in sizes {
            let mut c = config(vec![]);
            set(&mut c.node, bound);
            assert!(c.validate().is_ok(), "{name} at the bound");
            set(&mut c.node, bound - 1);
            assert_too_small(&c, name, min);
        }

        let mut c = config(vec![]);
        c.node.max_server_message = 64 * 1024 * 1024 + 1;
        let e = c.validate().unwrap_err();
        assert_eq!(e.field(), Some("node.max_server_message"));

        let mut c = config(vec![]);
        c.node.shutdown_grace = Duration::ZERO;
        assert!(c.validate().is_ok());
        c.node.idle_in_transaction_timeout = None;
        c.node.client_idle_timeout = None;
        assert!(c.validate().is_ok());
    }

    fn assert_too_small(c: &Config, name: &str, min: &str) {
        let e = c.validate().unwrap_err();
        assert!(
            matches!(e, ConfigError::TooSmall { name: n, min: m } if n == name && m == min),
            "{name}: {e:?}"
        );
        assert_eq!(e.to_string(), format!("{name} must be at least {min}"));
    }

    #[test]
    fn admin_must_be_unix_or_loopback() {
        let with = |listen: AdminListen, password: Option<&str>| {
            let mut c = config(vec![]);
            c.admin = Some(AdminConfig {
                listen,
                password: password.map(|p| Secret::new(p.into())),
            });
            c.validate()
        };
        let tcp = |a: &str| AdminListen::Tcp(a.parse().unwrap());
        for a in [
            "0.0.0.0:6432",
            "[::]:6432",
            "203.0.113.7:6432",
            "10.0.0.1:6432",
        ] {
            assert!(
                matches!(with(tcp(a), Some("x")), Err(ConfigError::AdminNotLocal)),
                "{a}"
            );
        }
        for a in ["127.0.0.1:6432", "[::1]:6432"] {
            assert!(with(tcp(a), Some("x")).is_ok(), "{a}");
            for none in [None, Some("")] {
                let refused = with(tcp(a), none);
                assert!(
                    matches!(refused, Err(ConfigError::AdminNeedsPassword)),
                    "{a}"
                );
            }
        }
        assert!(with(AdminListen::Unix("/run/arco-proxy/admin.sock".into()), None).is_ok());
    }

    #[test]
    fn http_off_loopback_needs_a_password() {
        let with = |listen: &str, password: Option<&str>| {
            let mut c = config(vec![]);
            c.http = Some(HttpConfig {
                listen: listen.parse().unwrap(),
                password: password.map(|p| Secret::new(p.into())),
                status_page: true,
            });
            c.validate()
        };
        for a in ["0.0.0.0:9187", "[::]:9187", "203.0.113.7:9187"] {
            for password in [None, Some("")] {
                assert!(
                    matches!(with(a, password), Err(ConfigError::HttpNeedsPassword)),
                    "{a}"
                );
            }
            assert!(with(a, Some("hunter2")).is_ok(), "{a}");
        }
        for a in ["127.0.0.1:9187", "[::1]:9187"] {
            assert!(with(a, None).is_ok(), "{a}");
        }
    }

    #[test]
    fn debug_of_the_listeners_has_no_secret() {
        let mut c = config(vec![]);
        c.admin = Some(AdminConfig {
            listen: AdminListen::Unix("/tmp/a.sock".into()),
            password: Some(Secret::new("hunter2".into())),
        });
        c.http = Some(HttpConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 9187)),
            password: Some(Secret::new("hunter2".into())),
            status_page: true,
        });
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    fn tls(cert: &str, key: &str, required: bool) -> Option<ClientTls> {
        Some(ClientTls {
            cert_pem: cert.into(),
            key_pem: Secret::new(key.into()),
            required,
        })
    }

    #[test]
    fn diff_of_equal_configurations_is_empty() {
        let mut c = config(vec![pool("a", "main", 1)]);
        c.node.client_tls = tls("cert", "key", true);
        assert_eq!(c.diff(&c.clone()), ConfigDiff::default());
    }

    #[test]
    fn diff_names_pools_and_kinds_of_change() {
        let names = ["gone", "same", "size", "password", "db", "moved", "host"];
        let mut old = config(names.map(|n| pool(n, "main", 1)).into());
        let other = Upstream {
            host: "other".into(),
            ..old.upstreams["main"].clone()
        };
        old.upstreams.insert("other".into(), other);
        old.pools[6].upstream = "other".into();
        let mut new = old.clone();
        new.pools.remove(0);
        new.pools[1].pool_size = 2;
        new.pools[2].password = Secret::new("marker-new".into());
        new.pools[3].upstream_database = "elsewhere".into();
        new.pools[4].upstream = "other".into();
        new.upstreams.get_mut("other").unwrap().host = "failover".into();
        new.pools.push(pool("fresh", "main", 1));

        let diff = old.diff(&new);
        assert_eq!(diff.added, [key("fresh")]);
        assert_eq!(diff.removed, [key("gone")]);
        let kind = |size, password, target| PoolChange {
            size,
            password,
            target,
            clients: false,
        };
        let mut changed = diff.changed.clone();
        changed.sort_by_key(|(k, _)| names.iter().position(|n| *n == k.database));
        assert_eq!(
            changed,
            [
                (key("size"), kind(true, false, false)),
                (key("password"), kind(false, true, false)),
                (key("db"), kind(false, false, true)),
                (key("moved"), kind(false, false, true)),
                (key("host"), kind(false, false, true)),
            ]
        );
        assert!(diff.restart_required.is_empty());
        let shown = format!("{diff:?}");
        assert!(!shown.contains("marker-new") && !shown.contains("pw"));

        for change in [
            |u: &mut Upstream| u.port = 1,
            |u: &mut Upstream| u.tls = UpstreamTls::Require,
        ] {
            let mut new = old.clone();
            change(new.upstreams.get_mut("other").unwrap());
            assert_eq!(
                old.diff(&new).changed,
                [(key("host"), kind(false, false, true))]
            );
        }
    }

    #[test]
    fn diff_reports_restart_required_for_listen_and_tls() {
        let old = config(vec![]);
        let admin = |port| {
            Some(AdminConfig {
                listen: AdminListen::Tcp(SocketAddr::from(([127, 0, 0, 1], port))),
                password: Some(Secret::new("marker-admin".into())),
            })
        };
        let http = |port| {
            Some(HttpConfig {
                listen: SocketAddr::from(([127, 0, 0, 1], port)),
                password: None,
                status_page: true,
            })
        };
        let mut new = old.clone();
        new.node.listen.set_port(1);
        new.node.client_tls = tls("cert", "marker-key", false);
        new.admin = admin(2);
        new.http = http(3);
        new.node.max_clients = 7;
        let diff = old.diff(&new);
        assert_eq!(
            diff.restart_required,
            ["node.listen", "node.tls", "admin.listen", "http.listen"]
        );
        // A section left as it is has no settings that changed.
        assert_eq!(diff.node.settings, ["max_clients"]);
        assert!(!format!("{diff:?}").contains("marker"));

        // What stays in force is the old sections with the new settings.
        let kept = Arc::new(new.clone()).keeping(&old, &diff.restart_required);
        assert_eq!(kept.node.listen, old.node.listen);
        assert!(kept.node.client_tls.is_none() && kept.admin.is_none() && kept.http.is_none());
        assert_eq!(kept.node.max_clients, 7);

        // What is kept with an address that both have is named: the old password stays in force.
        let mut moved = new.clone();
        moved.admin = admin(4);
        moved.http = http(5);
        let kept = ["admin.listen", "http.listen"];
        assert_eq!(new.diff(&moved).restart_required, kept);
        moved.admin.as_mut().unwrap().password = Some(Secret::new("marker-moved".into()));
        moved.http.as_mut().unwrap().password = Some(Secret::new("marker-moved".into()));
        moved.http.as_mut().unwrap().status_page = false;
        let diff = new.diff(&moved);
        let kept = [
            "admin.listen",
            "http.listen",
            "admin.password",
            "http.password",
            "http.status_page",
        ];
        assert_eq!(diff.restart_required, kept);
        assert!(diff.node.settings.is_empty());

        // Another key needs a restart; what does not concern the listeners takes effect.
        let mut newer = new.clone();
        newer.node.client_tls = tls("cert", "marker-other", false);
        assert_eq!(new.diff(&newer).restart_required, ["node.tls"]);
        newer.node.client_tls = tls("cert", "marker-key", true);
        newer.admin.as_mut().unwrap().password = None;
        newer.http.as_mut().unwrap().status_page = false;
        let diff = new.diff(&newer);
        assert!(diff.restart_required.is_empty());
        assert_eq!(
            diff.node.settings,
            ["tls.required", "admin.password", "http.status_page"]
        );
    }

    #[test]
    fn diff_names_the_settings_that_changed() {
        let old = config(vec![]);
        let mut new = old.clone();
        new.node.query_wait_timeout = Duration::from_secs(1);
        new.node.client_idle_timeout = None;
        new.node.max_server_message = 1024 * 1024;
        new.node.prepared_cache_size = 7;
        new.upstreams.get_mut("main").unwrap().upstream_max = 11;
        assert_eq!(
            old.diff(&new).node.settings,
            [
                "query_wait_timeout",
                "client_idle_timeout",
                "max_server_message",
                "upstream_max"
            ]
        );
        assert_eq!(old.diff(&new).node.new_connections, ["prepared_cache_size"]);
    }

    #[test]
    fn display_has_no_secret() {
        let e = ConfigError::UnknownUpstream {
            pool: key("a"),
            upstream: "x".into(),
        };
        assert!(!e.to_string().contains("pw"));
    }
}
