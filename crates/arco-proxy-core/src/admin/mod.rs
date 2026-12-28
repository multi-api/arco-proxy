//! The admin console: a listener of its own that speaks enough of the PostgreSQL protocol for `psql`.
//!
//! It shares the login code with client sessions and nothing else: there is no way from here to a server connection.
//! What is typed is compared with a fixed list of commands and the names of the configured databases, and then dropped:
//! it is not sent, logged or shown again. The rows show what [`Shared::snapshot`] and the configuration have, without
//! passwords and keys.
//!
//! Everything a connection can take is bounded: their number, the size of a message, the time of the login, of a write,
//! of a `PAUSE` and between commands. Rows are made from a copy, so a client that reads them slowly holds nothing a session needs.

mod command;
mod console;
mod listener;
mod tables;

pub(crate) use command::parse_any;
pub use console::{run, serve};
pub use listener::Listener;
pub(crate) use listener::State;

#[cfg(doc)]
use crate::session::Shared;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::config::{
        AdminConfig, AdminListen, Config, NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls,
    };
    use crate::secret::Secret;

    pub(super) fn config() -> Config {
        let upstream = Upstream {
            host: "127.0.0.1".into(),
            port: 1,
            upstream_max: 2,
            tls: UpstreamTls::Disable,
        };
        Config {
            node: NodeConfig::default(),
            upstreams: BTreeMap::from([("main".to_string(), upstream)]),
            pools: vec![PoolConfig {
                key: PoolKey {
                    database: "d".into(),
                    user: "u".into(),
                },
                upstream: "main".into(),
                upstream_database: "d".into(),
                password: Secret::new("marker-pool".into()),
                pool_size: 1,
                max_clients: None,
            }],
            admin: Some(AdminConfig {
                listen: AdminListen::Unix("/run/a.sock".into()),
                password: Some(Secret::new("marker-admin".into())),
            }),
            http: None,
        }
    }
}
