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
    ///
    /// A whole chunk or more is a part of a result that goes on: one chunk of the buffer stays for what follows. Less is
    /// the end of what there is to say, and a buffer of a chunk or more is given back. So an idle client keeps less than a
    /// chunk, or exactly one if the end of its last result, ReadyForQuery included, filled it: until the next flush.
    pub(super) async fn write_out(
        &mut self,
        limit: Option<Duration>,
        setting: &'static str,
    ) -> Result<(), SessionError> {
        // What the client was sent cannot be taken back.
        self.end_retry();
        #[cfg(test)]
        {
            self.most_out = self.most_out.max(self.out.capacity());
        }
        let goes_on = self.out.len() >= FLUSH_AT;
        for chunk in self.out.chunks(FLUSH_AT) {
            within(limit, setting, self.stream.write_all(chunk)).await?;
        }
        self.out.clear();
        within(limit, setting, self.stream.flush()).await?;
        let room = self.out.capacity();
        if room > FLUSH_AT || (room == FLUSH_AT && !goes_on) {
            // The new one is made before the old one is freed: the other way round was clearly slower on
            // long rows with glibc, whose allocator seems to give the memory back to the system and ask for it again.
            self.out = BytesMut::with_capacity(if goes_on { FLUSH_AT } else { 0 });
        }
        Ok(())
    }

    /// Makes room in `out` for a server's message with `payload` bytes. It is flushed as soon as it has [`FLUSH_AT`]
    /// bytes, and a message that is not streamed is hardly longer than that, so what waits for the client fits in two
    /// chunks. Growing by doubling would take more.
    pub(super) fn make_room(&mut self, payload: usize) {
        let more = 5 + payload;
        let needed = self.out.len() + more;
        // Below a chunk, doubling stays within two; past it only the few messages that cannot be flushed yet come here.
        if self.out.len() >= FLUSH_AT || needed <= FLUSH_AT || self.out.try_reclaim(more) {
            return;
        }
        let mut out = BytesMut::with_capacity(needed);
        out.extend_from_slice(&self.out);
        self.out = out;
    }

    /// Writes a part of a message, at most [`FLUSH_AT`] bytes, for no longer than `client_write_timeout`.
    pub(super) async fn write_part(&mut self, part: &[u8]) -> Result<(), SessionError> {
        let limit = self.shared.config().node.client_write_timeout;
        let write = self.stream.write_all(part);
        within(Some(limit), CLIENT_WRITE_TIMEOUT, write).await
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

    /// The one place that decides whether the proxy writes a message of its own to the client: adds it to what waits in
    /// `out`, unless one is partly sent, since the client would read it as part of that one. Then it returns false, all that
    /// waits is dropped as well, and the client's connection is to be closed without a word.
    fn add_or_silence(&mut self, message: &[u8]) -> bool {
        if self.mid_message {
            self.out = BytesMut::new();
            return false;
        }
        self.out.extend_from_slice(message);
        true
    }

    /// Adds messages of the proxy's own to what waits for a client that goes on. While a message is partly sent there is no
    /// going on: the client is closed without a word, and the session ends.
    pub(super) async fn say(&mut self, messages: &[u8]) -> Result<(), SessionError> {
        if self.add_or_silence(messages) {
            return Ok(());
        }
        self.close_client().await;
        Err(SessionError::CutShort)
    }

    /// Sends a FATAL error, unless a message is partly sent ([`Self::add_or_silence`]), and closes the client side.
    pub(super) async fn farewell(&mut self, sqlstate: &str, message: &str) {
        self.add_or_silence(&error_response("FATAL", sqlstate, message));
        self.close_client().await;
    }

    /// Writes what waits for the client and closes its side, best effort and bounded by [`FAREWELL_TIMEOUT`], or by
    /// `client_write_timeout` if that is shorter and a server connection waits for it.
    async fn close_client(&mut self) {
        let mut limit = FAREWELL_TIMEOUT;
        if self.checkout.is_some() {
            limit = limit.min(self.shared.config().node.client_write_timeout);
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
