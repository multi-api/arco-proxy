//! The production [`Connector`]: opens [`ServerConn`]s to the upstream a pool points at.

use crate::config::{PoolConfig, PoolKey, Upstream};
use crate::pool::{Connector, ServerSettings};
use crate::server::{ServerConn, ServerError};

/// Opens server connections with the pool's own credentials, bounded by `connect_timeout`.
pub struct UpstreamConnector;

impl Connector for UpstreamConnector {
    type Conn = ServerConn;

    fn belongs_to(conn: &ServerConn, key: &PoolKey) -> bool {
        conn.pool() == key
    }

    fn is_usable(conn: &mut ServerConn) -> bool {
        conn.is_usable()
    }

    fn close(conn: ServerConn, goodbye: bool) -> impl Future<Output = ()> + Send + 'static {
        conn.close(goodbye)
    }

    fn backend_pid(conn: &ServerConn) -> i32 {
        conn.backend_pid
    }

    fn statements(conn: &ServerConn) -> usize {
        conn.statements().len()
    }

    async fn connect(
        &self,
        upstream: &Upstream,
        pool: &PoolConfig,
        settings: ServerSettings,
    ) -> Result<ServerConn, ServerError> {
        let conn = ServerConn::connect(upstream, pool, &[], settings.connect_timeout).await?;
        Ok(conn.with_statement_cache(settings.prepared_cache_size))
    }
}
