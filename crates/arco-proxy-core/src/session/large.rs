//! Server messages longer than 64 KiB, which are passed on in parts and never held whole.
//!
//! Whether the client is owed the message is decided before any of it is sent. Then it goes to its last byte before the
//! session does anything else: what the proxy adds of its own, and what it reads next, comes after it.

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::pool::Connector;
use crate::protocol::Message;
use crate::server::{LargeReply, ServerConn};

use super::Session;
use super::batch::is_fatal;
use super::error::SessionError;
use super::extended::sqlstate;

/// What the session has to know of a large message once it was passed on or dropped: its kind, and of an error the
/// SQLSTATE, which is in the first part.
pub(super) fn summary(large: &LargeReply) -> Message {
    let payload = match sqlstate(&large.first) {
        Some(code) if large.tag == b'E' => Bytes::from([b"C", code, b"\0\0"].concat()),
        _ => Bytes::new(),
    };
    Message {
        tag: large.tag,
        payload,
    }
}

/// An error after which the server closes the connection.
pub(super) fn is_last(large: &LargeReply) -> bool {
    large.tag == b'E' && is_fatal(&large.first)
}

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// Passes a large message on to the client: what waits for it first (which ends the watch for a stale statement, as
    /// any write does), then the header and each part as it comes from the server. No more than a part is held. The server
    /// is not read while the client does not take what it is sent, for `client_write_timeout` at most.
    ///
    /// If it fails, the rest of the message is unread and the server connection is closed.
    pub(super) async fn stream(&mut self, large: LargeReply) -> Result<(), SessionError> {
        self.flush_or_drop().await?;
        let mut start = BytesMut::with_capacity(5 + large.first.len());
        start.extend_from_slice(&[large.tag]);
        start.extend_from_slice(&(large.len as u32).to_be_bytes());
        start.extend_from_slice(&large.first);
        drop(large);
        self.mid_message = true;
        let mut part = Some(start.freeze());
        while let Some(bytes) = part {
            if let Err(e) = self.write_part(&bytes).await {
                self.drop_connection();
                return Err(e);
            }
            drop(bytes);
            let conn = self.checkout.as_mut().expect("a reply needs a connection");
            part = match conn.next_part().await {
                Ok(part) => part,
                Err(e) => return self.server_failed(&e).await,
            };
        }
        self.mid_message = false;
        self.flush_or_drop().await
    }

    /// Reads a large message that is not for the client to its end.
    pub(super) async fn skip(&mut self) -> Result<(), SessionError> {
        let conn = self.checkout.as_mut().expect("a reply needs a connection");
        match conn.skip_parts().await {
            Ok(()) => Ok(()),
            Err(e) => self.server_failed(&e).await,
        }
    }
}
