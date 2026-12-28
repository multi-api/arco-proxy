//! Configuration types and their validation. Loading from a file lives in the binary crate.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use crate::secret::Secret;

#[derive(Debug)]
pub struct Config {
    pub node: NodeConfig,
    pub upstreams: BTreeMap<String, Upstream>,
    pub pools: Vec<PoolConfig>,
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
    UnknownUpstream { pool: PoolKey, upstream: String },
    ZeroLimit(&'static str),
    PoolLargerThanUpstream { pool: PoolKey },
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
    fn display_has_no_secret() {
        let e = ConfigError::UnknownUpstream {
            pool: key("a"),
            upstream: "x".into(),
        };
        assert!(!e.to_string().contains("pw"));
    }
}
