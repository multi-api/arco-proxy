use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::pool::Connector;
use crate::protocol::error_response;
use crate::server::ServerConn;

use super::error::SessionError;
use super::stream::Late;
use super::{
    CLIENT_IDLE_TIMEOUT, CLIENT_WRITE_TIMEOUT, CUT_TIMEOUT, FAREWELL_TIMEOUT, FLUSH_AT,
    IDLE_IN_TRANSACTION, IDLE_IN_TRANSACTION_TIMEOUT, IDLE_SESSION, LINGER, MESSAGE_ARRIVAL,
    MESSAGE_LATE, SHUTTING_DOWN, Session,
};

/// Reads and drops what a client that was sent away still sends, until it closes the connection or for [`LINGER`]. A
/// socket closed with unread bytes is reset, and then the client may never get the end of what it was sent: the reply to
/// its last transaction.
pub(crate) async fn linger<S: AsyncRead + Unpin>(mut stream: S) {
    let mut sink = [0; 4096];
    let gone = async { while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {} };
    let _ = tokio::time::timeout(LINGER, gone).await;
}

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// The end of the shutdown came first: whatever the session was doing was dropped, and may have been anything. The
    /// server connection is closed. The client is told if nothing was being written to it, and closed without a word if
    /// it was in the middle of a message.
    pub(super) async fn cut(&mut self) {
        if let Some(conn) = self.end_transaction() {
            drop(self.shared.cancels.unlink(self.cancel_pid));
            conn.close();
        }
        if self.mid_message || self.out.is_empty() {
            let told = self.farewell("57P01", SHUTTING_DOWN);
            let _ = tokio::time::timeout(CUT_TIMEOUT, told).await;
        }
    }

    /// Writes what waits for the client. With a connection held, a client that does not accept a whole chunk of
    /// [`FLUSH_AT`] bytes (or what is left) within `client_write_timeout` loses it, even if it accepted a part: the
    /// connection is closed, as the rest of its reply is unread. Without one, the client only occupies its slot and
    /// `client_idle_timeout` applies. After either the client must not be written to again, since it may have got half
    /// a message.
    pub(super) async fn flush(&mut self) -> Result<(), SessionError> {
        let (limit, setting) = {
            let config = self.shared.config();
            if self.checkout.is_some() {
                let limit = config.node.client_write_timeout;
                (Some(limit), CLIENT_WRITE_TIMEOUT)
            } else {
                (config.node.client_idle_timeout, CLIENT_IDLE_TIMEOUT)
            }
        };
        let written = self.write_out(limit, setting).await;
        if matches!(written, Err(SessionError::ClientTimeout(_))) {
            self.drop_connection();
        }
        written
    }

    /// The write behind [`Self::flush`]. `limit` bounds the wait for each [`FLUSH_AT`] bytes, so a very large message
    /// is not cut short for a client that keeps reading it.
    pub(super) async fn write_out(
        &mut self,
        limit: Option<Duration>,
        setting: &'static str,
    ) -> Result<(), SessionError> {
        // What the client was sent cannot be taken back.
        self.end_retry();
        for chunk in self.out.chunks(FLUSH_AT) {
            within(limit, setting, self.stream.write_all(chunk)).await?;
        }
        self.out.clear();
        within(limit, setting, self.stream.flush()).await?;
        if self.out.capacity() > 4 * FLUSH_AT {
            self.out = BytesMut::new();
        }
        Ok(())
    }

    /// The client sent nothing for as long as it may: FATAL, then the session ends.
    pub(super) async fn client_late(&mut self, late: Late) -> Result<(), SessionError> {
        let (sqlstate, message, setting) = if self.checkout.is_some() {
            ("25P03", IDLE_IN_TRANSACTION, IDLE_IN_TRANSACTION_TIMEOUT)
        } else {
            ("57P05", IDLE_SESSION, CLIENT_IDLE_TIMEOUT)
        };
        let (message, setting) = why_late(late, (message, setting));
        self.farewell(sqlstate, message).await;
        Err(SessionError::ClientTimeout(setting))
    }

    /// The one place that says whether the proxy may write a message of its own to the client. Not while one is partly
    /// sent: the client would read it as part of that one. Then what waits in `out` is dropped too, and the client's
    /// connection is to be closed without a word.
    pub(super) fn may_speak(&mut self) -> bool {
        if self.mid_message {
            self.out = BytesMut::new();
        }
        !self.mid_message
    }

    /// Adds a message of the proxy's own to what waits for a client that goes on. While a message is partly sent there
    /// is no going on: the session ends, and the client is closed without a word.
    pub(super) fn say(&mut self, message: &[u8]) -> Result<(), SessionError> {
        if !self.may_speak() {
            return Err(SessionError::Server(
                "a message to the client was cut short",
            ));
        }
        self.out.extend_from_slice(message);
        Ok(())
    }

    /// Sends a FATAL error, unless the client [may not be spoken to](Self::may_speak), and closes the client side, best
    /// effort and bounded by [`FAREWELL_TIMEOUT`], or by `client_write_timeout` if that is shorter and a server
    /// connection waits for it.
    pub(super) async fn farewell(&mut self, sqlstate: &str, message: &str) {
        let mut limit = FAREWELL_TIMEOUT;
        if self.checkout.is_some() {
            limit = limit.min(self.shared.config().node.client_write_timeout);
        }
        if self.may_speak() {
            self.out
                .extend_from_slice(&error_response("FATAL", sqlstate, message));
        }
        let _ = tokio::time::timeout(limit, async {
            let _ = self.write_out(None, "").await;
            let _ = self.stream.shutdown().await;
        })
        .await;
    }
}

/// Runs a write to the client for at most `limit` (`None`: no limit), which `setting` configures.
async fn within(
    limit: Option<Duration>,
    setting: &'static str,
    write: impl Future<Output = std::io::Result<()>>,
) -> Result<(), SessionError> {
    match limit {
        None => Ok(write.await?),
        Some(limit) => match tokio::time::timeout(limit, write).await {
            Ok(r) => Ok(r?),
            Err(_) => Err(SessionError::ClientTimeout(setting)),
        },
    }
}

/// What the client is told and the setting that ended its session: `silent` if it was that.
pub(super) fn why_late(
    late: Late,
    silent: (&'static str, &'static str),
) -> (&'static str, &'static str) {
    match late {
        Late::Silent => silent,
        Late::Message => (MESSAGE_LATE, MESSAGE_ARRIVAL),
    }
}
