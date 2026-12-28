//! The production [`Connector`]: opens [`ServerConn`]s to the upstream a pool points at.

use crate::config::{Config, PoolConfig, PoolKey};
use crate::pool::Connector;
use crate::server::{ServerConn, ServerError};

/// Opens server connections with the pool's own credentials, bounded by `NodeConfig.connect_timeout`.
pub struct UpstreamConnector;

impl Connector for UpstreamConnector {
    type Conn = ServerConn;

    fn belongs_to(conn: &ServerConn, key: &PoolKey) -> bool {
        conn.pool() == key
    }

    fn is_usable(conn: &mut ServerConn) -> bool {
        conn.is_usable()
    }

    fn close(conn: ServerConn) {
        conn.close();
    }

    fn backend_pid(conn: &ServerConn) -> i32 {
        conn.backend_pid
    }

    fn statements(conn: &ServerConn) -> usize {
        conn.statements().len()
    }

    async fn connect(&self, config: &Config, pool: &PoolConfig) -> Result<ServerConn, ServerError> {
        // The registry validated the config, so the upstream exists.
        let upstream = config
            .upstreams
            .get(&pool.upstream)
            .ok_or(ServerError::Protocol("pool refers to an unknown upstream"))?;
        let conn = ServerConn::connect(upstream, pool, &[], config.node.connect_timeout).await?;
        Ok(conn.with_statement_cache(config.node.prepared_cache_size))
    }
}
