use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::pool::Connector;
use crate::protocol::{MAX_MESSAGE_LEN, error_response, ready_for_query, write_message};
use crate::server::{Outgoing, Received, ServerConn, WritePos};

use super::batch::is_fatal;
use super::client_io::why_late;
use super::error::SessionError;
use super::stream::{Admission, Incoming};
use super::{
    COPY_BOTH_UNSUPPORTED, COPY_END_TOO_LONG, FLUSH_AT, IDLE_IN_TRANSACTION,
    IDLE_IN_TRANSACTION_TIMEOUT, ROLLBACK_TIMEOUT, Session,
};

/// The payload of a `Close` that closes nothing. The name has the shape of the proxy's own
/// ([`StatementId::server_name`](super::statements::StatementId::server_name)), so no client can have a statement under it: SQL
/// that names one is refused, and the names of the protocol are never those of the client.
const NO_STATEMENT: &[u8] = b"SARCO_0000000000000000\0";

/// What a COPY is part of: who takes what the server sends meanwhile.
#[derive(Clone, Copy)]
pub(super) enum CopyOf {
    /// A simple Query. `in_transaction`: as for `Session::relay`.
    Query { in_transaction: bool },
    /// An extended batch.
    Batch,
}

/// What became of data written for a COPY.
enum Fed {
    /// The server has it, and the COPY goes on.
    Taken,
    /// The COPY ended with an error, which was passed on.
    Failed,
    /// And so was the ReadyForQuery after it.
    Ready,
}

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// COPY FROM STDIN: forwards CopyData until CopyDone or CopyFail, or until the server gives the COPY up. The boundaries
    /// of CopyData mean nothing to it, so a large one is passed on in pieces as they come, and none is held whole.
    ///
    /// The server can have something to say meanwhile, such as the notices of a trigger, and takes no more data once nobody
    /// reads that. So it is read as well, while the client is waited for and while the data is written ([`Self::feed`]).
    ///
    /// Returns whether the client was given the ReadyForQuery that ends the query. If the COPY failed, what the client
    /// still sends for it is ignored by [`Session::serve`], as PostgreSQL does.
    pub(super) async fn copy_in(&mut self, of: CopyOf) -> Result<bool, SessionError> {
        let admit = |tag, _| match tag {
            b'd' => Admission::Pieces,
            _ => Admission::Drop(None),
        };
        loop {
            let silence = self.shared.config().node.idle_in_transaction_timeout;
            let conn = self.checkout.as_mut().expect("copy needs a connection");
            // Both can be dropped halfway: what was read is there for the next call.
            let read = tokio::select! {
                biased;
                read = self.reader.read_within(&mut self.stream, MAX_MESSAGE_LEN, silence, admit) => read,
                received = conn.receive() => {
                    let received = match received {
                        Ok(received) => received,
                        Err(e) => return self.server_failed(&e).await.map(|()| false),
                    };
                    let failed = received.tag() == b'E';
                    self.on_copy_reply(received, of, false).await?;
                    if failed {
                        return Ok(false);
                    }
                    continue;
                }
            };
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
            let mut data = Outgoing::new();
            data.bytes(batch.freeze());
            match self.feed(data.finish(), of).await? {
                Fed::Taken if done => return Ok(false),
                Fed::Taken => {}
                Fed::Failed => return Ok(false),
                Fed::Ready => return Ok(true),
            }
        }
    }

    /// Writes `data` of a COPY to the server. What the server sends while the write is blocked is passed on to the client as
    /// any of its messages: nothing more is read before the client took it, for which it has `client_write_timeout`.
    ///
    /// An error ends the COPY. `data` is written to its end all the same, so that the connection is left between two
    /// messages: the server reads on and ignores it.
    async fn feed(&mut self, data: Outgoing, of: CopyOf) -> Result<Fed, SessionError> {
        let mut pos = WritePos::default();
        let mut failed = false;
        loop {
            let conn = self.checkout.as_mut().expect("copy needs a connection");
            let received = match conn.send_or_recv(&data, &mut pos).await {
                Ok(Some(received)) => received,
                Ok(None) if failed => return Ok(Fed::Failed),
                Ok(None) => return Ok(Fed::Taken),
                Err(e) => return self.server_failed(&e).await.map(|()| Fed::Failed),
            };
            let tag = received.tag();
            if tag == b'Z' && failed {
                // It may give the connection back to the pool. The server waits for a query now, and says nothing.
                if let Err(e) = conn.send_rest(&data, &mut pos).await {
                    return self.server_failed(&e).await.map(|()| Fed::Failed);
                }
            }
            self.on_copy_reply(received, of, failed).await?;
            failed |= tag == b'E';
            if tag == b'Z' {
                return Ok(Fed::Ready);
            }
        }
    }

    /// Passes on what the server sends before the client has ended the COPY. `failed`: it has sent the error that ended it.
    /// Anything but an error, and then a ReadyForQuery, or what can come at any time, is out of step.
    async fn on_copy_reply(
        &mut self,
        received: Received,
        of: CopyOf,
        failed: bool,
    ) -> Result<(), SessionError> {
        match received.tag() {
            b'N' | b'A' | b'S' => {}
            b'E' if !failed => {}
            b'Z' if failed => {}
            _ => return self.desync().await,
        }
        match of {
            CopyOf::Query { in_transaction } => {
                let next = self.on_query_reply(received, in_transaction).await;
                next.map(drop)
            }
            CopyOf::Batch => self.on_received(received).await.map(drop),
        }
    }

    /// Finds out how a COPY that failed left the server, and gives the client what it is owed.
    ///
    /// Clients send a `Sync` right behind the `Execute` of a COPY. A server that reads data for the COPY reads that `Sync` as
    /// well, and ignores it. If the COPY fails before that, as with a trigger for the whole statement, the server answers
    /// it. Its error is the same in both cases, and it says nothing more in the first. So it is asked something that it
    /// answers in every state, a failed transaction included: `Sync`, a `Close` of a statement that does not exist, and
    /// another `Sync`, as the server may skip up to the first. What comes before the CloseComplete tells
    /// ([`Replies::settle`](super::extended::Replies::settle)).
    ///
    /// No COPY that did well comes here, nor does one sent as a simple Query or with a `Flush`. The client gets nothing of
    /// the replies to the question, but whatever else the server says meanwhile. If any of them is missing, or there is
    /// another, the connection is closed.
    pub(super) async fn settle_copy(&mut self) -> Result<(), SessionError> {
        // The client need not wait for this to have the error.
        self.flush_or_drop().await?;
        let mut question = Outgoing::new();
        let mut bytes = BytesMut::new();
        write_message(&mut bytes, b'S', b"");
        write_message(&mut bytes, b'C', NO_STATEMENT);
        write_message(&mut bytes, b'S', b"");
        question.bytes(bytes.freeze());
        let question = question.finish();
        let mut pos = WritePos::default();
        let mut closed = false;
        let end = loop {
            let conn = self.checkout.as_mut().expect("a COPY has a connection");
            let next = async {
                match conn.send_or_recv(&question, &mut pos).await? {
                    Some(received) => Ok(received),
                    None => conn.receive().await,
                }
            };
            let received = match tokio::time::timeout(ROLLBACK_TIMEOUT, next).await {
                Ok(Ok(received)) => received,
                Ok(Err(e)) => return self.server_failed(&e).await,
                Err(_) => return self.server_lost().await,
            };
            match received {
                Received::Whole(msg) if msg.tag == b'3' && !closed => closed = true,
                Received::Whole(msg) if msg.tag == b'Z' && closed => break msg,
                Received::Whole(msg) if msg.tag == b'E' && is_fatal(&msg.payload) => {
                    return self.server_lost().await;
                }
                received if matches!(received.tag(), b'N' | b'A' | b'S' | b'Z') => {
                    self.on_received(received).await?;
                }
                _ => return self.desync().await,
            }
        };
        let Ok(mut ready) = self.replies.settle(&end) else {
            return self.desync().await;
        };
        let last = ready.pop();
        for msg in ready {
            write_message(&mut self.out, msg.tag, &msg.payload);
        }
        match last {
            Some(msg) => self.on_server(msg).await.map(drop),
            None => Ok(()),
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
        self.say(&error_response("ERROR", "0A000", COPY_BOTH_UNSUPPORTED))
            .await?;
        self.say(&ready_for_query(b'I')).await?;
        self.flush().await
    }
}
