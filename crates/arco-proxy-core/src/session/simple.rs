use tokio::io::{AsyncRead, AsyncWrite};

use crate::pool::Connector;
use crate::protocol::{Message, command_complete, error_response, ready_for_query, write_message};
use crate::server::{Outgoing, Received, ServerConn};

use super::batch::is_fatal;
use super::copy::CopyOf;
use super::error::SessionError;
use super::extended::{IN_FAILED_TRANSACTION, RESERVED_NAME};
use super::large::{is_last, summary};
use super::statements::{Deallocate, parse_deallocate, touches_server_names};
use super::stream::Incoming;
use super::{FLUSH_AT, Session, extended};

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// A simple Query: check out a connection if none is held, forward, relay the reply. A query that is exactly a
    /// `DEALLOCATE` is answered here unless it is about what SQL prepared, and SQL that would touch the proxy's shared
    /// statement names is refused. The text is there once, up to where it has been written to the server.
    pub(super) async fn query(&mut self, incoming: Incoming) -> Result<(), SessionError> {
        let Incoming { msg, memory, .. } = incoming;
        let sql = extended::query_text(&msg);
        if touches_server_names(sql) {
            return self.refuse("42939", RESERVED_NAME).await;
        }
        if let Some(d) = parse_deallocate(sql)
            && !self.is_for_the_server(&d)
        {
            return self.deallocate(d).await;
        }
        let in_transaction = self.checkout.is_some();
        if self.checkout.is_none() && !self.checkout().await? {
            self.say(&ready_for_query(b'I')).await?;
            return self.flush().await;
        }
        self.params.start_query(sql);
        let mut out = Outgoing::new();
        out.message(b'Q', &msg.payload);
        let out = out.finish();
        drop(msg);
        self.pool.counters().queries.inc();
        let conn = self.checkout.as_mut().expect("checked out above");
        conn.session_mut().forget_unnamed();
        if conn.send_out(&out).await.is_err() {
            return self.server_lost().await;
        }
        drop((out, memory));
        self.relay(in_transaction).await
    }

    /// Whether `d` can be about a statement that SQL `PREPARE` made: within a transaction those are on the connection
    /// the client holds, and only the server knows them. `ALL` frees the shared statements of the connection too: its
    /// record is cleared with the reply, and what is missing is prepared again when it is used.
    fn is_for_the_server(&self, d: &Deallocate) -> bool {
        self.checkout.is_some()
            && match d {
                Deallocate::All => true,
                Deallocate::Name(name) => !self.statements.contains(name),
            }
    }

    /// Answers `DEALLOCATE name` and `DEALLOCATE ALL` without forwarding them, as PostgreSQL would: the client's
    /// statements are all the proxy's (prepared statements are not transactional). An unknown name is an error, and
    /// in a failed transaction every `DEALLOCATE` is.
    async fn deallocate(&mut self, d: Deallocate) -> Result<(), SessionError> {
        let status = self.tx_status();
        if status == b'E' {
            return self.refuse("25P02", IN_FAILED_TRANSACTION).await;
        }
        let tag = match d {
            Deallocate::All => {
                self.statements.clear();
                "DEALLOCATE ALL"
            }
            Deallocate::Name(name) if self.statements.remove(&name) => "DEALLOCATE",
            Deallocate::Name(name) => {
                let message = format!(
                    "prepared statement \"{}\" does not exist",
                    extended::shown(&name)
                );
                return self.refuse("26000", &message).await;
            }
        };
        self.say(&command_complete(tag)).await?;
        self.say(&ready_for_query(status)).await?;
        self.flush().await
    }

    /// Fails a simple Query with `ERROR sqlstate message` without running it. Outside a transaction that is answered
    /// here; inside one the server must fail too (the transaction is aborted, as for any error), so a probe is sent
    /// in its place.
    pub(super) async fn refuse(
        &mut self,
        sqlstate: &str,
        message: &str,
    ) -> Result<(), SessionError> {
        if self.checkout.is_none() {
            self.say(&error_response("ERROR", sqlstate, message))
                .await?;
            self.say(&ready_for_query(b'I')).await?;
            return self.flush().await;
        }
        let plan = extended::refuse_query(sqlstate, message);
        self.send_plan(plan, None).await
    }

    /// Relays server messages to the client up to ReadyForQuery. Releases the connection there if the server is
    /// outside a transaction. `in_transaction`: the connection was already pinned when this query started.
    async fn relay(&mut self, in_transaction: bool) -> Result<(), SessionError> {
        loop {
            let conn = self.checkout.as_mut().expect("relay needs a connection");
            let received = match conn.receive().await {
                Ok(received) => received,
                Err(e) => return self.server_failed(&e).await,
            };
            let over = match self.on_query_reply(received, in_transaction).await? {
                Relayed::More => false,
                Relayed::CopyIn => self.copy_in(CopyOf::Query { in_transaction }).await?,
                Relayed::Ready => true,
            };
            if over {
                return Ok(());
            }
        }
    }

    /// Passes one message of the reply to a simple Query on, a large one to its last part.
    pub(super) async fn on_query_reply(
        &mut self,
        received: Received,
        in_transaction: bool,
    ) -> Result<Relayed, SessionError> {
        let (msg, sent) = match received {
            Received::Whole(msg) => (msg, false),
            Received::Large(large) if is_last(&large) => {
                return self.server_lost().await.map(|()| Relayed::Ready);
            }
            Received::Large(large) => {
                let msg = summary(&large);
                // Refused below, with nothing of it sent.
                if msg.tag != b'W' {
                    self.stream(large).await?;
                }
                (msg, true)
            }
        };
        debug_assert!(!self.mid_message);
        if !sent {
            self.make_room(msg.payload.len());
        }
        let conn = self.checkout.as_mut().expect("a reply needs a connection");
        if clears_statements(&msg) {
            self.statements.clear();
            conn.statements_mut().clear();
        }
        if msg.tag == b'E' && is_fatal(&msg.payload) {
            // The server is closing this connection; its text is not passed on.
            return self.server_lost().await.map(|()| Relayed::Ready);
        }
        self.params.on_query_reply(&msg, conn.session_mut());
        if msg.tag == b'S' {
            self.params.relay_status(&msg, &mut self.out);
            // What a client is slow to read keeps the connection, and `client_write_timeout` runs.
            if self.out.len() >= FLUSH_AT {
                self.flush_or_drop().await?;
            }
            return Ok(Relayed::More);
        }
        if msg.tag == b'W' {
            let refused = self.refuse_copy_both(in_transaction).await;
            return refused.map(|()| Relayed::Ready);
        }
        let idle = msg.tag == b'Z' && conn.tx_status() == b'I';
        if idle {
            self.settle_params().await?;
        }
        if !sent {
            write_message(&mut self.out, msg.tag, &msg.payload);
        }
        match msg.tag {
            b'Z' => {
                if idle {
                    self.release_and_flush().await?;
                } else {
                    self.client.in_transaction();
                    self.flush_or_drop().await?;
                }
                return Ok(Relayed::Ready);
            }
            b'G' => {
                self.flush_or_drop().await?;
                return Ok(Relayed::CopyIn);
            }
            b'N' | b'A' => self.flush_or_drop().await?,
            _ if self.out.len() >= FLUSH_AT => self.flush_or_drop().await?,
            _ => {}
        }
        Ok(Relayed::More)
    }
}

/// What follows a message of the reply to a simple Query.
pub(super) enum Relayed {
    More,
    /// The data of a COPY must now come from the client.
    CopyIn,
    /// Nothing: the query is answered.
    Ready,
}

/// CommandComplete of a statement after which the server has no prepared statements left.
pub(super) fn clears_statements(msg: &Message) -> bool {
    msg.tag == b'C' && matches!(&msg.payload[..], b"DISCARD ALL\0" | b"DEALLOCATE ALL\0")
}
