use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use crate::pool::{Checkout, CheckoutError, Connector, Pool};
use crate::protocol::error_response;
use crate::server::{ServerConn, ServerError};
use crate::stats::Refusal;

use super::batch::sync;
use super::error::SessionError;
use super::params::{MAX_ANSWER_BYTES, PARAMS_REJECTED, RESET_SESSION, SessionParams, question};
use super::shared::{Phase, reached};
use super::{
    CLIENT_WRITE_TIMEOUT, NO_CONNECTION, POOL_REMOVED, REPLY_TOO_LARGE, RESET_FLUSH_TIMEOUT,
    ROLLBACK_TIMEOUT, SERVER_LOST, SHUTTING_DOWN, Session, UPSTREAM_UNAVAILABLE,
};

impl<S, C> Session<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector<Conn = ServerConn>,
{
    /// Takes a connection from the pool. The client is shown as waiting meanwhile, and then as holding it: whoever
    /// gives it back says when the client is idle again. A shutdown ends the wait.
    async fn take_connection(&mut self) -> Result<Checkout<C>, CheckoutError> {
        let limit = self.shared.config().node.query_wait_timeout;
        let start = Instant::now();
        self.client.waiting(start);
        let mut taken = tokio::select! {
            biased;
            taken = self.pool.checkout_from(start, limit) => taken,
            () = reached(&mut self.shutdown, Phase::Draining) => Err(CheckoutError::ShuttingDown),
        };
        match &mut taken {
            Ok(conn) => {
                // Each time: a reload changes it for the connections that are open as well, and cuts no transaction.
                conn.set_max_message(self.shared.config().node.max_server_message);
                self.client.active(conn.since());
            }
            Err(_) => self.client.idle(Instant::now()),
        }
        taken
    }

    /// The ParameterStatus values to show a new client that sets none. If none are known of the server the pool connects
    /// to now (it has never connected, or only elsewhere), one connection is checked out (and opened) to learn them, then
    /// released.
    pub(super) async fn pool_params(&mut self) -> Result<Vec<(String, String)>, CheckoutError> {
        if let Some(p) = self.pool.cached_params() {
            return Ok(p);
        }
        let conn = self.take_connection().await?;
        note_params(&self.pool, &conn);
        let params = reported(&conn);
        self.client.idle(conn.release());
        Ok(params)
    }

    /// The held connection, whose transaction is over or will be with the connection. Replies still owed will not come:
    /// their slots go with the bytes counted for them, and not when the client has read why.
    pub(super) fn end_transaction(&mut self) -> Option<Checkout<C>> {
        let conn = self.checkout.take()?;
        self.answered();
        self.pool.counters().transactions.inc();
        Some(conn)
    }

    /// Takes a connection from the pool. On a wait timeout writes `ERROR 53300` (nothing else) and returns false.
    pub(super) async fn checkout(&mut self) -> Result<bool, SessionError> {
        match self.take_connection().await {
            Ok(conn) => {
                note_params(&self.pool, &conn);
                self.checkout = Some(conn);
                self.replay_params().await?;
                // Linked once the client's own statements are next: a cancel cannot hit the replay.
                let target = self.checkout.as_ref().expect("checked out").cancel_target();
                self.shared.cancels.link(self.cancel_pid, target);
                Ok(true)
            }
            Err(CheckoutError::WaitTimeout) => {
                self.shared.events.wait_timeout(self.pool.counters());
                self.say(&error_response("ERROR", "53300", NO_CONNECTION))
                    .await?;
                Ok(false)
            }
            Err(CheckoutError::Connect(e)) => {
                self.connect_failed(&e);
                self.farewell("08006", UPSTREAM_UNAVAILABLE).await;
                Err(SessionError::Server("could not open a server connection"))
            }
            Err(CheckoutError::Removed) => self.pool_removed().await.map(|()| false),
            Err(CheckoutError::ShuttingDown) => self.shutting_down().await.map(|()| false),
        }
    }

    /// Brings the connection just checked out to the client's session parameters, before anything of the client's
    /// runs on it: one simple query whose replies are not relayed. If the server rejects it (a startup parameter it
    /// does not accept), the client is closed with FATAL and the server's SQLSTATE, as PostgreSQL refuses such a
    /// startup packet; the connection is reset before it goes back to its pool.
    /// The client is then told every reported value of the connection that differs from what it was told.
    async fn replay_params(&mut self) -> Result<(), SessionError> {
        let conn = self.checkout.as_mut().expect("replay needs a connection");
        match replay(&self.params, conn).await {
            Ok(()) => {
                self.params.report_differences(&conn.params, &mut self.out);
                Ok(())
            }
            Err(e) => {
                let conn = self.checkout.take().expect("replay needs a connection");
                self.replay_failed(conn, e).await
            }
        }
    }

    /// Login of a client whose startup packet sets parameters: a connection is checked out and brought to them, and
    /// its reported values are what the client is told at login. A rejected replay closes the client as at
    /// checkout. No client statement runs here, so no cancel link is needed.
    pub(super) async fn login_params(&mut self) -> Result<Vec<(String, String)>, SessionError> {
        let mut conn = match self.take_connection().await {
            Ok(c) => c,
            Err(e) => return Err(self.login_checkout_failed(e).await),
        };
        note_params(&self.pool, &conn);
        match replay(&self.params, &mut conn).await {
            Ok(()) => {
                let reported = reported(&conn);
                self.client.idle(put_back(conn).await);
                Ok(reported)
            }
            Err(e) => self.replay_failed(conn, e).await.map(|()| Vec::new()),
        }
    }

    /// No connection could be had at login: FATAL, as for the first ParameterStatus set.
    pub(super) async fn login_checkout_failed(&mut self, e: CheckoutError) -> SessionError {
        match e {
            CheckoutError::WaitTimeout => {
                self.shared.events.wait_timeout(self.pool.counters());
                self.farewell("53300", NO_CONNECTION).await;
                SessionError::Server("no server connection available")
            }
            CheckoutError::Connect(e) => {
                self.connect_failed(&e);
                self.farewell("08006", UPSTREAM_UNAVAILABLE).await;
                SessionError::Server("could not open a server connection")
            }
            CheckoutError::Removed => {
                self.farewell("57P01", POOL_REMOVED).await;
                SessionError::PoolRemoved
            }
            CheckoutError::ShuttingDown => {
                self.farewell("57P01", SHUTTING_DOWN).await;
                SessionError::ShuttingDown
            }
        }
    }

    fn connect_failed(&self, e: &ServerError) {
        let config = self.pool.config();
        self.shared
            .events
            .connect_failed(self.pool.counters(), &config.upstream, e);
    }

    /// The replay failed on `conn` (no longer held): always an error. A server that rejected it gets the
    /// connection back after a reset; the client gets FATAL with the server's SQLSTATE and fixed text.
    async fn replay_failed(
        &mut self,
        mut conn: Checkout<C>,
        e: ServerError,
    ) -> Result<(), SessionError> {
        let sqlstate = match e {
            ServerError::Fatal { sqlstate } => sqlstate,
            e => {
                conn.discard();
                self.client.idle(Instant::now());
                return self.server_failed(&e).await;
            }
        };
        conn.session_mut().mark_dirty();
        self.client.idle(put_back(conn).await);
        self.shared.events.refused(Refusal::Protocol, self.peer);
        let valid = sqlstate.len() == 5 && sqlstate.bytes().all(|c| c.is_ascii_alphanumeric());
        self.farewell(if valid { &sqlstate } else { "XX000" }, PARAMS_REJECTED)
            .await;
        Err(SessionError::Server(PARAMS_REJECTED))
    }

    /// Settles the client's record at the end of a transaction and tells it what its next statement will find. To be called
    /// before a ReadyForQuery `I` is written, by `relay` and `on_server` alike, with everything else that is owed to the
    /// client in its output buffer already.
    ///
    /// Where the proxy cannot be certain of the record, the server is asked. The client's transaction was answered, so it
    /// never gets an error for that: without an answer its record goes back to what it was before the transaction. The
    /// connection may be gone afterwards. If it is not, it is marked, and reset on its way back to its pool.
    pub(super) async fn settle_params(&mut self) -> Result<(), SessionError> {
        let Some(conn) = self.checkout.as_mut() else {
            return Ok(());
        };
        let names = conn.compare_session();
        self.params.compared(&names, &conn.params);
        if !self.params.in_doubt(&conn.params) {
            self.params.transaction_over();
            self.params.tell_restored(&mut self.out);
            return Ok(());
        }
        debug_assert!(conn.session().is_dirty());
        let usable = self.ask_params().await;
        self.params.tell_restored(&mut self.out);
        if !usable {
            let counters = self.pool.counters();
            self.shared
                .events
                .server_lost(counters, "settings_unanswered");
            self.drop_connection();
        }
        Ok(())
    }

    /// Asks the server for the settings the client's record is made of. Returns whether the connection can go on: not if
    /// a cancel of the client may still land on it, or if the server did not answer in time or not to the end.
    async fn ask_params(&mut self) -> bool {
        let conn = self.checkout.as_mut().expect("a connection to ask");
        let names = self.params.names_in_question(&conn.params);
        let asked = names.and_then(|n| question(&n, conn.max_message()).map(|sql| (n, sql)));
        // If it is poisoned its replies were not those planned for. It is closed anyway.
        let may_ask = !self.poisoned && self.params.may_ask();
        let Some((names, sql)) = asked.filter(|_| may_ask) else {
            self.params.unanswered();
            return true;
        };
        // From here on a cancel request finds nothing to cancel, and one under way must not hit the question.
        if !self.shared.cancels.unlink(self.cancel_pid).settled().await {
            self.params.unanswered();
            return false;
        }
        let rows = conn.rows(&sql, MAX_ANSWER_BYTES);
        let (rows, usable) = match tokio::time::timeout(ROLLBACK_TIMEOUT, rows).await {
            Ok(Ok(rows)) => (Some(rows), true),
            // Read to ReadyForQuery all the same.
            Ok(Err(ServerError::Fatal { .. } | ServerError::QueryReplyTooLarge { .. })) => {
                (None, true)
            }
            _ => (None, false),
        };
        let usable = usable && conn.tx_status() == b'I';
        let record = rows.and_then(|rows| self.params.record_of(&names, rows, &conn.params));
        match record {
            Some(record) if usable => self.params.answered(record),
            _ => self.params.unanswered(),
        }
        usable
    }

    /// Flushes to the client. If that fails while a connection is held (the server may be mid-reply), the
    /// connection is closed rather than reused.
    pub(super) async fn flush_or_drop(&mut self) -> Result<(), SessionError> {
        let r = self.flush().await;
        if r.is_err() {
            self.drop_connection();
        }
        r
    }

    pub(super) fn drop_connection(&mut self) {
        self.poisoned = false;
        self.params.forget_transaction();
        if let Some(c) = self.end_transaction() {
            // Closed, so no one else can get this backend: no need to wait for cancels in flight.
            drop(self.shared.cancels.unlink(self.cancel_pid));
            c.discard();
            self.client.idle(Instant::now());
        }
    }

    /// Ends a cycle that left the connection idle. A connection that needs no reset goes back to its pool whether or not
    /// the client takes its reply, so one that does not read never holds it, and the reply is written whether or not the
    /// connection can go back yet: a cancel in flight to it may take a while. A dirty one is reset only once the client has
    /// its reply (ParameterStatus included), and that flush is bounded by [`RESET_FLUSH_TIMEOUT`], or by
    /// `client_write_timeout` if that is shorter: if it fails or expires the client is closed, and the connection is
    /// still reset and returned. Either way the reply, with the ParameterStatus values told, is already in the
    /// client's output buffer.
    pub(super) async fn release_and_flush(&mut self) -> Result<(), SessionError> {
        let dirty = self.checkout.as_mut().is_some_and(|conn| {
            conn.compare_session();
            conn.session().is_dirty()
        });
        if !dirty {
            let released = self.release();
            return tokio::join!(released, self.flush()).1;
        }
        // Not `flush`: its timeout would close the connection, whose reply is read to the end here.
        let limit = RESET_FLUSH_TIMEOUT.min(self.shared.config().node.client_write_timeout);
        let flushed = match tokio::time::timeout(limit, self.write_out(None, "")).await {
            Ok(r) => r,
            Err(_) => Err(SessionError::ClientTimeout(CLIENT_WRITE_TIMEOUT)),
        };
        self.release().await;
        flushed
    }

    /// Returns the held connection to its pool at the end of a transaction (see [`put_back`]) once the client's cancels
    /// in flight to it have completed, or closes it if they do not within 2 s or if its prepared statements are out of
    /// step with the proxy's record or went stale.
    ///
    /// The session no longer has the connection when this returns; the future does the rest.
    fn release(&mut self) -> impl Future<Output = ()> + Send + use<S, C> {
        let held = self.end_transaction().map(|conn| {
            let poisoned = std::mem::take(&mut self.poisoned);
            if poisoned {
                self.shared
                    .events
                    .server_lost(self.pool.counters(), "statements_changed");
            }
            (conn, self.shared.cancels.unlink(self.cancel_pid), poisoned)
        });
        let client = self.client.clone();
        async move {
            let Some((conn, unlinked, poisoned)) = held else {
                return;
            };
            if !poisoned && unlinked.settled().await {
                client.idle(put_back(conn).await);
                return;
            }
            // If not poisoned, a cancel of this client may still land on it: nobody else may get it.
            conn.discard();
            client.idle(Instant::now());
        }
    }

    pub(super) async fn server_lost(&mut self) -> Result<(), SessionError> {
        self.lose_server("connection_failed", SERVER_LOST).await
    }

    /// Reading from the held connection failed, or a batch could not be written to it.
    pub(super) async fn server_failed(&mut self, e: &ServerError) -> Result<(), SessionError> {
        match e {
            ServerError::ReplyTooLarge => {
                self.lose_server("reply_too_large", REPLY_TOO_LARGE).await
            }
            _ => self.server_lost().await,
        }
    }

    /// Closes the held connection for `reason`; the client gets FATAL with `message` and its session ends.
    pub(super) async fn lose_server(
        &mut self,
        reason: &'static str,
        message: &str,
    ) -> Result<(), SessionError> {
        self.shared.events.server_lost(self.pool.counters(), reason);
        self.drop_connection();
        self.farewell("08006", message).await;
        Err(SessionError::Server("the server connection was lost"))
    }

    /// The client is gone (Terminate, EOF or an error). Its cancels in flight are waited for as in [`Self::release`].
    /// A connection still in a transaction is rolled back and returned only if that brings it back to idle; otherwise
    /// it is closed. So is one that may still get a ReadyForQuery for the `Sync` of a COPY ([`Session::settle_copy`]): it
    /// would be taken for the reply to what is sent here, and the next client would get the one to that.
    pub(super) async fn end(&mut self) {
        let may_owe_ready = self.replies.may_owe_ready();
        let Some(mut conn) = self.end_transaction() else {
            return;
        };
        self.params.abandon(conn.session_mut());
        let unlinked = self.shared.cancels.unlink(self.cancel_pid);
        if std::mem::take(&mut self.poisoned) {
            self.shared
                .events
                .server_lost(self.pool.counters(), "statements_changed");
            conn.discard();
            return;
        }
        if may_owe_ready || !unlinked.settled().await {
            conn.discard();
            return;
        }
        if self.unsynced {
            // Extended-protocol messages ran without a Sync: their implicit transaction is still open (a Sync now
            // would commit it). ROLLBACK aborts it; after an error the server only listens for Sync, which then
            // ends the already failed transaction.
            let discarding = self.replies.discarding();
            let settled = tokio::time::timeout(ROLLBACK_TIMEOUT, async {
                if discarding {
                    sync(&mut conn).await
                } else {
                    conn.simple("ROLLBACK").await
                }
            })
            .await;
            if !matches!(settled, Ok(Ok(()))) {
                conn.discard();
                return;
            }
        }
        if conn.tx_status() == b'I' {
            self.client.idle(put_back(conn).await);
            return;
        }
        match tokio::time::timeout(ROLLBACK_TIMEOUT, conn.simple("ROLLBACK")).await {
            Ok(Ok(())) if conn.tx_status() == b'I' => self.client.idle(put_back(conn).await),
            _ => conn.discard(),
        }
    }
}

/// The parameters the server has reported on `conn`.
fn reported(conn: &ServerConn) -> Vec<(String, String)> {
    let params = conn.params.iter();
    params.map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Records the parameters `conn` was opened with for the clients of its pool that log in next. To be called at each
/// checkout, before anything is run on it.
fn note_params<C: Connector<Conn = ServerConn>>(pool: &Pool<C>, conn: &Checkout<C>) {
    pool.note_params(conn.target(), conn.created_at, || conn.params.clone());
}

/// Brings `conn` to the client's session parameters: [`SessionParams::diff_sql`] as one simple query whose replies
/// are read and dropped (ParameterStatus values stay recorded on the connection).
async fn replay(params: &SessionParams, conn: &mut ServerConn) -> Result<(), ServerError> {
    if let Some(sql) = params.diff_sql(conn.session()) {
        conn.simple(&sql).await?;
        params.replayed(conn.session_mut());
    }
    Ok(())
}

/// Returns an idle connection to its pool, the only way back for one that anything was run on. One whose session
/// parameters the proxy lost track of (dirty), or whose reported values are not those of its record, runs
/// [`RESET_SESSION`] first, in one round trip, and is closed if that fails. Returns when it was given back.
async fn put_back<C: Connector<Conn = ServerConn>>(mut conn: Checkout<C>) -> Instant {
    conn.compare_session();
    if conn.session().is_dirty() {
        match tokio::time::timeout(ROLLBACK_TIMEOUT, conn.reset(RESET_SESSION)).await {
            Ok(Ok(())) if conn.tx_status() == b'I' => conn.session_mut().clear(),
            _ => {
                conn.discard();
                return Instant::now();
            }
        }
    }
    let target = conn.target();
    if let Some((at, value)) = conn.take_standby_report() {
        let value = value.to_string();
        conn.pool().note_standby(target, at, &value);
    }
    conn.release()
}
