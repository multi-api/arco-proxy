use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::memory::{Full, OUT_OF_MEMORY, Reservation};
use crate::pool::Connector;
use crate::protocol::{Message, error_response, ready_for_query, write_message};
use crate::server::{LargeReply, Outgoing, Received, ServerConn, ServerError, WritePos};

use super::copy::CopyOf;
use super::error::SessionError;
use super::extended::{Event, Plan, Request, Start, memory_cost};
use super::large::{is_last, summary};
use super::params::Tags;
use super::simple::clears_statements;
use super::statements::StatementId;
use super::stream::Incoming;
use super::{
    BATCH_TOO_LARGE, FLUSH_AT, LONG_BATCH, MAX_BATCH_BYTES, MESSAGE_OVERHEAD, SERVER_LOST, Session,
    extended,
};

/// A batch that was sent and may be sent once more: nothing of it has run yet as far as the replies tell, and none of
/// its replies was written to the client. Dropped as soon as that is no longer so.
pub(super) struct Retry {
    reqs: Vec<Request>,
    /// What each `Execute` does.
    tags: Tags,
    /// Shared with [`Session::exchange`], which holds the messages as well until they are written: the bytes are given
    /// back when both are done.
    memory: Option<Arc<Reservation>>,
    /// Where the batch's replies start in `Session::out`.
    start: usize,
    stale: Option<Stale>,
}

/// The bytes in the node's memory budget of what is held of batches until they are answered.
pub(super) struct ReplyMemory {
    /// Of their named statements, which the slots can keep when the client has none of that name any more. Shared with the
    /// client's entries for them, which keep them when the batch is done.
    statements: Vec<Arc<Reservation>>,
    /// Of the reply slots.
    rest: Reservation,
}

/// The error that found a shared statement stale, withheld from the client.
struct Stale {
    statement: StatementId,
    error: Message,
    /// Where the error belongs in `Session::out`: the batch's earlier replies end here.
    at: usize,
    /// The ReadyForQuery that ended the failed batch, once it came.
    ready: Option<Message>,
}

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// Adds an extended-protocol message to the batch, unless the batch already failed here or at the server: then
    /// everything up to `Sync` is skipped, and only the `Sync` is kept.
    pub(super) async fn buffer(&mut self, incoming: Incoming) -> Result<(), SessionError> {
        let Incoming {
            mut msg,
            memory,
            dropped,
            full,
        } = incoming;
        if self.replies.discarding() && msg.tag != b'S' {
            return Ok(());
        }
        if dropped {
            return self.refuse_for_memory(msg.tag, full).await;
        }
        self.batch_bytes += batch_cost(&msg);
        if self.batch_bytes > MAX_BATCH_BYTES {
            self.batch = Vec::new();
            // A transaction the client believes intact cannot go on without these messages: close the session.
            self.farewell("54000", BATCH_TOO_LARGE).await;
            return Err(SessionError::Protocol("extended query batch too large"));
        }
        // A bare Sync or Flush sends the batch at once and holds nothing: never refused for memory.
        if !(matches!(msg.tag, b'S' | b'H') && msg.payload.is_empty()) {
            // What was reserved to read it counts.
            let read = memory.as_ref().map_or(0, Reservation::bytes);
            let large = memory.is_some();
            let more = memory_cost(&msg) - read;
            let more = match self.shared.reserve(self.pool.counters(), more) {
                Ok(more) => more,
                Err(full) => {
                    let tag = msg.tag;
                    drop((msg, memory));
                    return self.refuse_for_memory(tag, Some(full)).await;
                }
            };
            for memory in memory.into_iter().chain([more]) {
                Reservation::add(&mut self.batch_memory, memory);
            }
            if !large {
                msg = extended::detached(msg);
            }
        }
        self.batch.push(msg);
        Ok(())
    }

    /// The message `tag`, or a batch that ends with it, does not fit in `memory_limit`: the batch is dropped and
    /// `ERROR 53200` reported. A simple Query ends with ReadyForQuery, as any failed one, and so does a batch that ended
    /// with Sync; otherwise what follows is skipped up to `Sync`. A held connection is made to fail as well, so that its
    /// transaction is aborted. `full`: what had no room.
    pub(super) async fn refuse_for_memory(
        &mut self,
        tag: u8,
        full: Option<Full>,
    ) -> Result<(), SessionError> {
        let events = &self.shared.events;
        events.memory_limit(self.pool.counters(), full);
        self.batch = Vec::new();
        self.batch_bytes = 0;
        self.batch_memory = None;
        if matches!(tag, b'Q' | b'S') {
            if self.checkout.is_none() {
                self.replies.synced();
            }
            return self.refuse("53200", OUT_OF_MEMORY).await;
        }
        if self.checkout.is_some() {
            let plan = extended::refuse_batch("53200", OUT_OF_MEMORY);
            return self.send_plan(plan, None).await;
        }
        self.say(&error_response("ERROR", "53200", OUT_OF_MEMORY))
            .await?;
        self.replies.start_discarding();
        self.flush().await
    }

    /// Sends the buffered batch (it ends with Sync, Flush or Query) and relays the replies.
    pub(super) async fn flush_batch(&mut self) -> Result<(), SessionError> {
        // Nothing was kept: the message that ends the batch was skipped or refused.
        if self.batch.is_empty() {
            return self.flush().await;
        }
        self.batch_bytes = 0;
        // Only a connection checked out for this batch is known to have no transaction, explicit or implicit.
        let fresh = self.checkout.is_none();
        // Kept until the batch is written to the server and will not be sent again, or dropped on the way.
        let mut memory = self.batch_memory.take();
        let mut statements = Vec::new();
        let mut reqs = Vec::with_capacity(self.batch.len());
        let last = self.batch.last().expect("not empty").tag;
        let key = &self.shared.statement_key;
        let held = self.checkout.as_ref().map(|conn| conn.session());
        let mut path = self.params.batch_path(key, held);
        let mut refused = None;
        for msg in std::mem::take(&mut self.batch) {
            match extended::decode(msg, &self.shared.statement_key, path.now()) {
                Ok(mut r) => {
                    if let Some(batch) = &mut memory {
                        let more = r.effect_cost();
                        if more > 0 {
                            match self.shared.reserve(self.pool.counters(), more) {
                                Ok(more) => batch.absorb(more),
                                Err(full) => {
                                    refused = Some(full);
                                    break;
                                }
                            }
                        }
                        statements.extend(r.take_memory(batch));
                    }
                    reqs.push(r);
                }
                Err(_) => {
                    self.farewell("08P01", "invalid message from the client")
                        .await;
                    return Err(SessionError::Protocol("malformed extended query message"));
                }
            }
        }
        if refused.is_some() {
            drop((reqs, statements, memory));
            return self.refuse_for_memory(last, refused).await;
        }
        let mut unanswered = extended::unanswered_cost(&reqs);
        if reqs.len() > LONG_BATCH {
            let cache = self.shared.smallest_cache.load(Ordering::Relaxed);
            let unsettled = self.params.may_unsettle();
            let more = extended::repreparing_cost(&reqs, &self.statements, cache, unsettled);
            unanswered += more.unanswered;
            let more = match self.shared.reserve(self.pool.counters(), more.all) {
                Ok(more) => more,
                Err(full) => {
                    drop((reqs, statements, memory));
                    return self.refuse_for_memory(last, Some(full)).await;
                }
            };
            Reservation::add(&mut memory, more);
        }
        let mut owed = memory.as_mut().map(|m| ReplyMemory {
            statements,
            rest: m.split(unanswered),
        });
        let memory = memory.map(Arc::new);
        if self.checkout.is_none() {
            if self.replies.discarding() {
                // An earlier batch failed before reaching a server: skip to the Sync, as PostgreSQL would.
                if reqs.iter().any(Request::is_sync) {
                    self.replies.synced();
                    self.say(&ready_for_query(b'I')).await?;
                }
                return self.flush().await;
            }
            let mut answers = BytesMut::new();
            if extended::answer_locally(&reqs, &mut self.statements, &mut answers) {
                self.say(&answers).await?;
                return self.flush().await;
            }
            if !self.checkout().await? {
                // The error stands at the first message; the rest is skipped up to Sync.
                if reqs.iter().any(Request::is_sync) {
                    self.say(&ready_for_query(b'I')).await?;
                } else {
                    self.replies.start_discarding();
                }
                return self.flush().await;
            }
        }
        let conn = self.checkout.as_mut().expect("checked out above");
        // The status is of the last ReadyForQuery, and a Flush brings none.
        let failed_tx = conn.tx_status() == b'E' && !self.replies.block_ended();
        if fresh {
            path.runs_on(conn.session());
        }
        // Without room they wait for another batch.
        let waiting = conn.statements().closing() * extended::WAITING_CLOSE_COST;
        let closes = waiting > 0
            && owed.as_mut().is_some_and(|owed| {
                let more = self.shared.reserve(self.pool.counters(), waiting);
                more.map(|more| owed.rest.absorb(more)).is_ok()
            });
        let start = Start {
            failed_tx,
            key: &self.shared.statement_key,
            path,
            closes,
        };
        let tags = {
            let server = conn.session_mut();
            self.params.tag_batch(&reqs, &self.statements, server)
        };
        let may_repeat = fresh && extended::repeatable(&reqs);
        let mut plan = extended::plan(
            &reqs,
            &mut self.statements,
            conn.statements_mut(),
            start,
            &tags,
            may_repeat,
        );
        if let Some(mut owed) = owed {
            // One that was refused is held by its request only, besides here. What an `Execute` keeps of its `SET` is
            // bounded for each batch, not counted.
            owed.statements.retain(|s| Arc::strong_count(s) > 2);
            match &mut self.replies_memory {
                Some(held) => {
                    held.statements.append(&mut owed.statements);
                    held.rest.absorb(owed.rest);
                }
                None => self.replies_memory = Some(owed),
            }
        }
        // Here and not where a batch is sent: it may be sent twice.
        self.pool.counters().queries.add(plan.queries);
        if plan.described.is_empty() {
            plan.tag_executes(tags.sets);
            drop(reqs);
            return self.send_plan(plan, memory).await;
        }
        plan.tag_executes(tags.sets.iter().cloned());
        self.replies.arm(std::mem::take(&mut plan.described));
        self.retry = Some(Retry {
            reqs,
            tags,
            memory: memory.clone(),
            start: self.out.len(),
            stale: None,
        });
        self.send_plan(plan, memory).await?;
        match self.retry.take() {
            Some(retry) => self.send_again(retry).await,
            None => Ok(()),
        }
    }

    /// The batch being answered will not be sent again.
    pub(super) fn end_retry(&mut self) {
        self.replies.disarm();
        self.retry = None;
    }

    /// The first send of the batch failed on a stale statement and was answered to ReadyForQuery: closes the statement
    /// on the server and sends the batch once more on the same connection, this time without a way back. If that
    /// cannot be done the client gets the error.
    async fn send_again(&mut self, retry: Retry) -> Result<(), SessionError> {
        let Retry {
            reqs,
            tags,
            memory,
            start,
            stale,
        } = retry;
        let Some(Stale {
            statement,
            error,
            at,
            ready: Some(ready),
        }) = stale
        else {
            return self.desync().await;
        };
        let idle = ready.payload.first() == Some(&b'I');
        if !idle || !self.close_statement(statement).await? {
            drop((reqs, memory));
            return self.give_up(error, at, ready).await;
        }
        let conn = self.checkout.as_mut().expect("a retry needs a connection");
        let key = &self.shared.statement_key;
        // As the first time: nothing has run.
        let path = self.params.batch_path(key, Some(conn.session()));
        let server = conn.statements_mut();
        server.remove(statement);
        if self.replies.rewind(&mut self.statements, server).is_err() {
            return self.desync().await;
        }
        // The first send's replies go; notices and parameter values that came after them stay.
        let later = self.out.split_off(at);
        self.out.truncate(start);
        self.out.unsplit(later);
        let start = Start {
            failed_tx: false,
            key,
            path,
            // They went with the first send.
            closes: false,
        };
        let (client, server) = (&mut self.statements, conn.statements_mut());
        let mut plan = extended::plan(&reqs, client, server, start, &tags, false);
        plan.tag_executes(tags.sets);
        drop(reqs);
        self.pool.counters().reprepared.inc();
        self.send_plan(plan, memory).await
    }

    /// Closes a server-side statement between two batches. Returns false if the server answered with an error. A notice too
    /// long to be received whole is not passed on: PostgreSQL has none to say about a `Close`.
    async fn close_statement(&mut self, statement: StatementId) -> Result<bool, SessionError> {
        let mut target = vec![b'S'];
        target.extend_from_slice(statement.server_name().as_bytes());
        target.push(0);
        let mut close = BytesMut::new();
        write_message(&mut close, b'C', &target);
        write_message(&mut close, b'S', &[]);
        let conn = self.checkout.as_mut().expect("a retry needs a connection");
        if conn.send(&close).await.is_err() {
            return self.server_lost().await.map(|()| false);
        }
        let mut closed = false;
        loop {
            let received = match conn.receive().await {
                Ok(r) => r,
                Err(e) => return self.server_failed(&e).await.map(|()| false),
            };
            let (msg, long) = match received {
                Received::Whole(msg) => (msg, false),
                Received::Large(LargeReply { tag, first, .. }) => (
                    Message {
                        tag,
                        payload: first,
                    },
                    true,
                ),
            };
            if let Err(e) = conn.skip_parts().await {
                return self.server_failed(&e).await.map(|()| false);
            }
            match msg.tag {
                b'3' => closed = true,
                b'E' if is_fatal(&msg.payload) => {
                    return self.server_lost().await.map(|()| false);
                }
                b'E' => closed = false,
                b'S' => self.params.relay_status(&msg, &mut self.out),
                b'N' | b'A' if long => {}
                b'N' | b'A' => write_message(&mut self.out, msg.tag, &msg.payload),
                b'Z' if conn.tx_status() == b'I' => return Ok(closed),
                _ => return self.desync().await.map(|()| false),
            }
        }
    }

    /// The batch cannot be sent again: the client gets the withheld `error` in its place, as if no second send had
    /// been considered, and the connection is closed when its transaction ends.
    async fn give_up(
        &mut self,
        error: Message,
        at: usize,
        ready: Message,
    ) -> Result<(), SessionError> {
        self.report_stale(error, at);
        self.on_server(ready).await.map(drop)
    }

    /// Puts the withheld `error` in its place among what waits for the client.
    fn report_stale(&mut self, error: Message, at: usize) {
        self.replies.disarm();
        self.poisoned = true;
        let later = self.out.split_off(at);
        write_message(&mut self.out, error.tag, &error.payload);
        self.out.unsplit(later);
        let conn = self.checkout.as_mut().expect("a retry needs a connection");
        self.params
            .on_batch_reply(&error, conn.session_mut(), &self.replies);
    }

    /// Sends a planned batch on the held connection and relays the replies. `memory`: the budget held by the client
    /// messages in the plan.
    pub(super) async fn send_plan(
        &mut self,
        plan: Plan,
        memory: Option<Arc<Reservation>>,
    ) -> Result<(), SessionError> {
        let conn = self.checkout.as_mut().expect("a plan needs a connection");
        self.unsynced = true;
        self.replies.push(plan.slots);
        self.replies
            .advance(&mut self.out, &mut self.statements, conn.statements_mut());
        self.exchange(plan.out, memory).await
    }

    /// Writes `batch` to the server while relaying its replies, then relays the rest of them. If the batch failed on a
    /// stale statement and may be sent again, returns at its ReadyForQuery with `retry` still set.
    async fn exchange(
        &mut self,
        batch: Outgoing,
        memory: Option<Arc<Reservation>>,
    ) -> Result<(), SessionError> {
        let mut pos = WritePos::default();
        let mut client_copy = false;
        // A ReadyForQuery that releases the connection can only follow the last byte, but stop if it did.
        while let Some(conn) = self.checkout.as_mut() {
            match conn.send_or_recv(&batch, &mut pos).await {
                Ok(Some(received)) => client_copy |= self.on_received(received).await?,
                Ok(None) => break,
                Err(e) => return self.server_failed(&e).await,
            }
        }
        // Written: the client's messages are freed now, however long the replies take.
        drop(batch);
        drop(memory);
        loop {
            // Not if it has failed meanwhile: then the client is not waited for.
            if std::mem::take(&mut client_copy) && !self.replies.discarding() {
                self.copy_in(CopyOf::Batch).await?;
            }
            if self.replies.unsettled() {
                self.settle_copy().await?;
            }
            if let Some(Retry {
                stale: Some(Stale { ready: Some(_), .. }),
                ..
            }) = &self.retry
            {
                return Ok(());
            }
            // The server sends nothing more before the client's next Sync or Flush (after a COPY fed by the client).
            if !self.replies.awaiting() {
                if self.replies.is_empty() {
                    self.answered();
                }
                return self.flush_or_drop().await;
            }
            let Some(conn) = self.checkout.as_mut() else {
                return self.desync().await;
            };
            let received = match conn.receive().await {
                Ok(received) => received,
                Err(e) => return self.server_failed(&e).await,
            };
            client_copy |= self.on_received(received).await?;
        }
    }

    /// Takes one server message, a large one to its last part. Returns what [`Self::on_server`] does.
    pub(super) async fn on_received(&mut self, received: Received) -> Result<bool, SessionError> {
        match received {
            Received::Whole(msg) => self.on_server(msg).await,
            Received::Large(large) => self.on_large(large).await,
        }
    }

    /// [`Self::on_server`] for a large message, which goes straight to the client if it is owed to it. Only then is it taken
    /// by the reply slots: what they add of the proxy's own comes after it.
    ///
    /// An error is not withheld for a second send, whatever it says, as it would have to be held.
    async fn on_large(&mut self, large: LargeReply) -> Result<bool, SessionError> {
        if is_last(&large) {
            return self.server_lost().await.map(|()| false);
        }
        if let Some(Retry {
            stale: Some(stale), ..
        }) = self.retry.take_if(|r| r.stale.is_some())
        {
            // Of a batch that failed only notices still come. One that is not to be held gives the second send up.
            if !matches!(large.tag, b'N' | b'A') {
                return self.desync().await.map(|()| false);
            }
            self.report_stale(stale.error, stale.at);
            self.stream(large).await?;
            return match stale.ready {
                Some(ready) => self.on_server(ready).await,
                None => Ok(false),
            };
        }
        let msg = summary(&large);
        match self.replies.forwards(msg.tag) {
            Ok(true) => self.stream(large).await?,
            Ok(false) => {
                drop(large);
                self.skip().await?;
            }
            Err(_) => return self.desync().await.map(|()| false),
        }
        self.on_reply(msg, true).await
    }

    /// Passes one server message through the reply slots, unless it belongs to a batch that is to be sent again. Returns
    /// whether COPY data must now come from the client.
    pub(super) async fn on_server(&mut self, msg: Message) -> Result<bool, SessionError> {
        debug_assert!(!self.mid_message);
        if msg.tag == b'E' && is_fatal(&msg.payload) {
            return self.server_lost().await.map(|()| false);
        }
        if msg.tag == b'S' {
            // As for a simple Query; the reply slots let ParameterStatus through anywhere. It is not part of the
            // batch's replies, so the client must get it even if they are taken back.
            if self.retry.as_ref().is_some_and(|r| r.stale.is_none()) {
                self.end_retry();
            }
            self.make_room(msg.payload.len());
            self.params.relay_status(&msg, &mut self.out);
            // Not between a batch's failure and its second send.
            if self.out.len() >= FLUSH_AT && self.retry.is_none() {
                self.flush_or_drop().await?;
            }
            return Ok(false);
        }
        if let Some(stale) = self.retry.as_mut().and_then(|r| r.stale.as_mut()) {
            // The failed batch runs out: nothing but its ReadyForQuery is left.
            match msg.tag {
                b'N' | b'A' => write_message(&mut self.out, msg.tag, &msg.payload),
                b'Z' if stale.ready.is_none() => stale.ready = Some(msg),
                _ => return self.desync().await.map(|()| false),
            }
            return Ok(false);
        }
        if msg.tag == b'Z' && self.replies.unsettled() {
            return match self.replies.keep_ready(msg) {
                Ok(()) => Ok(false),
                Err(_) => self.desync().await.map(|()| false),
            };
        }
        let conn = self.checkout.as_mut().expect("a reply needs a connection");
        if let Some(retry) = &mut self.retry {
            let server = conn.statements_mut();
            if let Some(statement) = self.replies.stale(&msg, &mut self.statements, server) {
                self.pool.counters().stale_statements.inc();
                retry.stale = Some(Stale {
                    statement,
                    error: msg,
                    at: self.out.len(),
                    ready: None,
                });
                return Ok(false);
            }
        }
        self.on_reply(msg, false).await
    }

    /// Passes a message through the reply slots. `large`: only its [`summary`] is left, and the client has it already if it
    /// is to have it.
    async fn on_reply(&mut self, msg: Message, large: bool) -> Result<bool, SessionError> {
        if !large {
            self.make_room(msg.payload.len());
        }
        let conn = self.checkout.as_mut().expect("a reply needs a connection");
        if matches!(msg.tag, b'C' | b'I' | b's') {
            let (cleared, server) = (clears_statements(&msg), conn.statements_mut());
            self.replies
                .check_clear(cleared, &mut self.statements, server);
        }
        self.params
            .on_batch_reply(&msg, conn.session_mut(), &self.replies);
        let event = self.replies.on_server(
            &msg,
            large,
            &mut self.out,
            &mut self.statements,
            conn.statements_mut(),
        );
        if self.replies.take_poisoned() {
            self.poisoned = true;
        }
        if self.replies.take_stale_reported() {
            self.pool.counters().stale_statements.inc();
        }
        if !self.replies.armed() {
            self.retry = None;
        }
        match event {
            Err(_) => self.desync().await.map(|()| false),
            Ok(Event::Relayed) => {
                if self.out.len() >= FLUSH_AT || matches!(msg.tag, b'N' | b'A') {
                    self.flush_or_drop().await?;
                }
                Ok(false)
            }
            Ok(Event::CopyIn) => {
                self.flush_or_drop().await?;
                match self.replies.copy_in_started() {
                    Ok(from_client) => Ok(from_client),
                    Err(_) => {
                        self.drop_connection();
                        self.farewell("08P01", "unexpected message during COPY")
                            .await;
                        Err(SessionError::Protocol("unexpected message during COPY"))
                    }
                }
            }
            // The client may be inside a batch it believes intact: close the session.
            Ok(Event::CopyBoth) => self.refuse_copy_both(true).await.map(|()| false),
            Ok(Event::Ready(_)) => {
                self.unsynced = false;
                if !self.replies.is_empty() {
                    return self.desync().await.map(|()| false);
                }
                debug_assert!(!self.replies.may_owe_ready());
                let idle = conn.tx_status() == b'I';
                self.answered();
                if idle {
                    // It was written last, and nothing more is owed: what is still to be told goes before it.
                    let ready = self.out.split_off(self.out.len() - 5 - msg.payload.len());
                    self.settle_params().await?;
                    self.out.unsplit(ready);
                    self.release_and_flush().await?;
                } else {
                    self.client.in_transaction();
                    self.flush_or_drop().await?;
                }
                Ok(false)
            }
        }
    }

    /// Nothing is owed any more for what was sent. Whether the server skips to the next `Sync` stays known.
    pub(super) fn answered(&mut self) {
        self.replies.free();
        self.replies_memory = None;
    }

    /// The server sent a reply the batch does not allow: the connection is out of step and is closed.
    pub(super) async fn desync(&mut self) -> Result<(), SessionError> {
        self.lose_server("unexpected_reply", SERVER_LOST).await
    }
}

/// What a buffered extended-protocol message counts against [`MAX_BATCH_BYTES`]: its size on the wire plus
/// [`MESSAGE_OVERHEAD`]. What it counts against `memory_limit` is [`memory_cost`].
pub(super) fn batch_cost(msg: &Message) -> usize {
    5 + msg.payload.len() + MESSAGE_OVERHEAD
}

/// Sends Sync and reads up to ReadyForQuery.
pub(super) async fn sync(conn: &mut ServerConn) -> Result<(), ServerError> {
    let mut out = BytesMut::new();
    write_message(&mut out, b'S', &[]);
    conn.send(&out).await?;
    loop {
        match conn.receive().await? {
            Received::Whole(msg) if msg.tag == b'Z' => return Ok(()),
            _ => conn.skip_parts().await?,
        }
    }
}

/// Whether an ErrorResponse has severity FATAL or PANIC (the server closes the connection after it).
pub(super) fn is_fatal(payload: &[u8]) -> bool {
    let mut severity: Option<&[u8]> = None;
    for field in payload.split(|b| *b == 0) {
        match field.split_first() {
            // `V` (never localized) wins over `S`.
            Some((b'V', v)) => {
                severity = Some(v);
                break;
            }
            Some((b'S', v)) if severity.is_none() => severity = Some(v),
            _ => {}
        }
    }
    matches!(severity, Some(b"FATAL") | Some(b"PANIC"))
}
