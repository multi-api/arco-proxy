use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::pool::Connector;
use crate::protocol::{MAX_MESSAGE_LEN, error_response, ready_for_query, write_message};
use crate::server::ServerConn;

use super::client_io::why_late;
use super::error::SessionError;
use super::stream::{Admission, Incoming};
use super::{
    COPY_BOTH_UNSUPPORTED, COPY_END_TOO_LONG, FLUSH_AT, IDLE_IN_TRANSACTION,
    IDLE_IN_TRANSACTION_TIMEOUT, Session,
};

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// COPY FROM STDIN: forwards CopyData until CopyDone or CopyFail. The server sends nothing in between. The boundaries
    /// of CopyData mean nothing to it, so a large one is passed on in pieces as they come, and none is held whole.
    pub(super) async fn copy_in(&mut self) -> Result<(), SessionError> {
        let admit = |tag, _| match tag {
            b'd' => Admission::Pieces,
            _ => Admission::Drop(None),
        };
        loop {
            let silence = self.shared.config().node.idle_in_transaction_timeout;
            let read = self
                .reader
                .read_within(&mut self.stream, MAX_MESSAGE_LEN, silence, admit)
                .await;
            let read = match read {
                Ok(read) => read,
                Err(late) => {
                    // In the middle of a COPY the connection cannot be reused: closed, which also aborts the COPY.
                    self.drop_connection();
                    let silent = (IDLE_IN_TRANSACTION, IDLE_IN_TRANSACTION_TIMEOUT);
                    let (message, setting) = why_late(late, silent);
                    self.farewell("25P03", message).await;
                    return Err(SessionError::ClientTimeout(setting));
                }
            };
            let first = match read {
                Ok(Some(m)) => m,
                Ok(None) => {
                    self.drop_connection();
                    return Err(SessionError::Client(std::io::ErrorKind::UnexpectedEof));
                }
                Err(e) => {
                    self.drop_connection();
                    return Err(e.into());
                }
            };
            // Forward everything already buffered in one write.
            let mut batch = BytesMut::new();
            let mut msg = Some(first);
            let mut done = false;
            while let Some(Incoming {
                msg: m, dropped, ..
            }) = msg.take()
            {
                match m.tag {
                    // The COPY ends as the client wants, or with an error it gets, but not with this message.
                    b'c' | b'f' if dropped => {
                        let why = [COPY_END_TOO_LONG.as_bytes(), &[0]].concat();
                        write_message(&mut batch, b'f', &why);
                        done = true;
                        break;
                    }
                    b'd' => write_message(&mut batch, m.tag, &m.payload),
                    b'c' | b'f' => {
                        write_message(&mut batch, m.tag, &m.payload);
                        done = true;
                        break;
                    }
                    // Ignored by the server during copy-in.
                    b'H' | b'S' => {}
                    _ => {
                        self.drop_connection();
                        self.farewell("08P01", "unexpected message during COPY")
                            .await;
                        return Err(SessionError::Protocol("unexpected message during COPY"));
                    }
                }
                if batch.len() < FLUSH_AT {
                    msg = match self.reader.try_incoming(MAX_MESSAGE_LEN, admit) {
                        Ok(m) => m,
                        Err(e) => {
                            self.drop_connection();
                            return Err(e.into());
                        }
                    };
                }
            }
            let conn = self.checkout.as_mut().expect("copy needs a connection");
            if conn.send(&batch).await.is_err() {
                return self.server_lost().await;
            }
            if done {
                return Ok(());
            }
        }
    }

    /// CopyBothResponse (replication streaming) cannot be relayed one side at a time: the server connection, now
    /// in COPY BOTH mode, is closed. A client that was outside a transaction lost nothing and gets `ERROR 0A000`
    /// and ReadyForQuery(I) (true: no transaction survives the closed connection). A client that was inside one
    /// has lost it, so it gets `FATAL 0A000` and is closed rather than be told it is idle.
    pub(super) async fn refuse_copy_both(
        &mut self,
        in_transaction: bool,
    ) -> Result<(), SessionError> {
        self.shared
            .events
            .server_lost(self.pool.counters(), "copy_both");
        self.drop_connection();
        if in_transaction {
            self.farewell("0A000", COPY_BOTH_UNSUPPORTED).await;
            return Err(SessionError::Server("COPY BOTH mode is not supported"));
        }
        self.out
            .extend_from_slice(&error_response("ERROR", "0A000", COPY_BOTH_UNSUPPORTED));
        self.out.extend_from_slice(&ready_for_query(b'I'));
        self.flush().await
    }
}
