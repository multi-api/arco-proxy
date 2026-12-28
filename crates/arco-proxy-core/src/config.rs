//! Configuration types and their validation. Loading from a file lives in the binary crate.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::secret::Secret;

#[derive(Debug)]
pub struct Config {
    pub node: NodeConfig,
    pub upstreams: BTreeMap<String, Upstream>,
    pub pools: Vec<PoolConfig>,
    /// The admin console. `None`: not served.
    pub admin: Option<AdminConfig>,
    /// The HTTP endpoint. `None`: not served.
    pub http: Option<HttpConfig>,
}

#[derive(Debug)]
pub struct AdminConfig {
    pub listen: AdminListen,
    pub password: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminListen {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

#[derive(Debug)]
pub struct HttpConfig {
    pub listen: SocketAddr,
    pub password: Option<Secret>,
    pub status_page: bool,
}

#[derive(Debug)]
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
            cancel_permits_per_pool: 4,
        }
    }
}

#[derive(Debug)]
pub struct ClientTls {
    pub cert_pem: Vec<u8>,
    pub key_pem: Secret,
    pub required: bool,
}

#[derive(Debug)]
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

#[derive(Debug)]
pub struct PoolConfig {
    pub key: PoolKey,
    pub upstream: String,
    pub upstream_database: String,
    pub password: Secret,
    pub pool_size: usize,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct PoolKey {
    pub database: String,
    pub user: String,
}

/// Never carries a password: `Parse` and `Password` hold messages built by the loader.
#[derive(Debug)]
pub enum ConfigError {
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
    HttpNeedsPassword,
    PoolLargerThanUpstream {
        pool: PoolKey,
    },
    Parse(String),
    Password(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
            Self::HttpNeedsPassword => {
                f.write_str("http.password is required when http.listen is not a loopback address")
            }
            Self::PoolLargerThanUpstream { pool } => write!(
                f,
                "pool_size of {}/{} is larger than upstream_max of its upstream",
                pool.database, pool.user
            ),
            Self::Parse(m) => write!(f, "invalid configuration: {m}"),
            Self::Password(m) => write!(f, "cannot read password: {m}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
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
            ..
        }) = &self.admin
            && !addr.ip().is_loopback()
        {
            return Err(ConfigError::AdminNotLocal);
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

impl NodeConfig {
    /// The lower bounds. An idle timeout that is off (`None`) has none; `shutdown_grace` may be zero.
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
        let sizes: [(&str, &str, usize, SetSize); 3] = [
            ("max_unauthenticated", "1", 1, |n, v| {
                n.max_unauthenticated = v
            }),
            ("memory_limit", "64MiB", 64 * 1024 * 1024, |n, v| {
                n.memory_limit = v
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
        let with = |listen: AdminListen| {
            let mut c = config(vec![]);
            c.admin = Some(AdminConfig {
                listen,
                password: None,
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
                matches!(with(tcp(a)), Err(ConfigError::AdminNotLocal)),
                "{a}"
            );
        }
        for a in ["127.0.0.1:6432", "[::1]:6432"] {
            assert!(with(tcp(a)).is_ok(), "{a}");
        }
        assert!(with(AdminListen::Unix("/run/arco-proxy/admin.sock".into())).is_ok());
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

    #[test]
    fn display_has_no_secret() {
        let e = ConfigError::UnknownUpstream {
            pool: key("a"),
            upstream: "x".into(),
        };
        assert!(!e.to_string().contains("pw"));
    }
}
