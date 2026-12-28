use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::books::{Closing, Entry, Grant, Seat, lock};
use super::{
    CheckoutError, Connecting, Connector, Pool, abandon, close_all, close_one, is_expired,
};
use crate::server::ServerError;

/// A reserved slot and budget unit for a connection being opened. Dropping it returns both.
struct SlotGuard<C: Connector> {
    pool: Option<Arc<Pool<C>>>,
    seat: Seat<C::Conn>,
}

impl<C: Connector> SlotGuard<C> {
    fn new(pool: &Arc<Pool<C>>, seat: Seat<C::Conn>) -> Self {
        Self {
            pool: Some(pool.clone()),
            seat,
        }
    }

    /// The slot now belongs to a live connection.
    fn disarm(mut self) -> Seat<C::Conn> {
        self.pool = None;
        self.seat.clone()
    }
}

impl<C: Connector> Drop for SlotGuard<C> {
    fn drop(&mut self) {
        if let Some(pool) = &self.pool {
            pool.free_slot(&self.seat);
        }
    }
}

/// A connection being opened in a slot. Dropping it before [`Self::done`] gives the opening up, for whatever reason: the
/// server may go on with it, so the place is free only once that is over (see [`abandon`]).
struct Opening<C: Connector> {
    connect: Option<Connecting<C>>,
    /// `None` once the opening has ended or was given up.
    slot: Option<SlotGuard<C>>,
}

impl<C: Connector> Opening<C> {
    /// Waits for the end of the opening, whose slot is then the caller's.
    async fn done(&mut self) -> (Result<C::Conn, ServerError>, SlotGuard<C>) {
        let connect = self.connect.as_mut().expect("asked until it has ended");
        let result = connect.await;
        self.connect = None;
        (result, self.slot.take().expect("held until now"))
    }
}

impl<C: Connector> Drop for Opening<C> {
    fn drop(&mut self) {
        if let (Some(connect), Some(slot)) = (self.connect.take(), self.slot.take()) {
            let counters = slot.pool.as_ref().map(|p| p.counters.clone());
            let counters = counters.expect("a slot not yet disarmed has its pool");
            abandon::<C>(connect, slot.disarm(), counters);
        }
    }
}

/// The receiving end of a queued checkout. Dropping it returns anything already sent to it.
pub(super) struct Waiting<C: Connector> {
    rx: Option<oneshot::Receiver<Grant<C::Conn>>>,
    pool: Arc<Pool<C>>,
}

impl<C: Connector> Waiting<C> {
    async fn recv(&mut self, deadline: Instant) -> Result<Grant<C::Conn>, CheckoutError> {
        let rx = self.rx.as_mut().ok_or(CheckoutError::WaitTimeout)?;
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(granted) => {
                self.rx = None;
                // The queue is only ever dropped by `retire`: a pool that moves takes it along.
                granted.map_err(|_| CheckoutError::Removed)
            }
            Err(_) => Err(CheckoutError::WaitTimeout),
        }
    }
}

impl<C: Connector> Drop for Waiting<C> {
    fn drop(&mut self) {
        if let Some(mut rx) = self.rx.take() {
            // After close() no new grant can arrive (senders get it back); one sent earlier is still readable.
            rx.close();
            match rx.try_recv() {
                Ok(Grant::Conn(entry, seat)) => self.pool.give_back(entry, &seat, Instant::now()),
                Ok(Grant::Slot(seat)) => self.pool.free_slot(&seat),
                Err(_) => {}
            }
        }
    }
}

/// How an attempt to open a connection ended.
enum Opened<C: Connector> {
    Conn(Checkout<C>),
    /// The pool changed since the attempt began: what it led to does not count.
    Superseded(Unfit<C>),
}

/// What a checkout got before the pool changed.
enum Unfit<C: Connector> {
    Slot(SlotGuard<C>),
    Opening(Opening<C>),
    Conn(Checkout<C>),
}

impl<C: Connector> Unfit<C> {
    /// Returns the place: at once if the server has nothing of it, or when it has let go.
    fn give_up(self) {
        match self {
            Self::Slot(slot) => drop(slot),
            Self::Opening(opening) => drop(opening),
            Self::Conn(conn) => conn.close(),
        }
    }
}

impl<C: Connector> Pool<C> {
    /// Takes an idle connection, opens one if the pool and the upstream have room, or queues (FIFO). An idle
    /// connection that is no longer usable is closed and the checkout goes on as if it had not been there.
    ///
    /// `wait` is one deadline for the whole checkout: time queued for a slot or budget unit plus the connect
    /// (the spec binds a client waiting on a connection being opened to `query_wait_timeout`). On expiry it ends at once
    /// with `WaitTimeout`; the slot and budget unit of an opening are returned and dispatched once the server is done
    /// with it. Safe to drop at any await point.
    ///
    /// If the pool's password or target changes meanwhile, a connection of before is not returned: the checkout goes on
    /// with the new ones, in the place in the queue that it had. If the pool is removed it ends with `Removed` at once.
    pub async fn checkout(self: &Arc<Self>, wait: Duration) -> Result<Checkout<C>, CheckoutError> {
        self.checkout_from(Instant::now(), wait).await
    }

    /// [`Self::checkout`] of a caller that has read the clock: `start` is now.
    pub(crate) async fn checkout_from(
        self: &Arc<Self>,
        start: Instant,
        wait: Duration,
    ) -> Result<Checkout<C>, CheckoutError> {
        let taken = self.take(start + wait).await;
        // One that was served carries the time at which it was.
        let end = taken
            .as_ref()
            .map_or_else(|_| Instant::now(), Checkout::since);
        let waited = end.saturating_duration_since(start);
        self.counters.wait.observe(waited);
        taken
    }

    /// The checkout itself.
    async fn take(self: &Arc<Self>, deadline: Instant) -> Result<Checkout<C>, CheckoutError> {
        let ticket = self.tickets.fetch_add(1, Ordering::Relaxed);
        let mut step = self.next_step(ticket);
        loop {
            let slot = match step {
                Step::Removed => return Err(CheckoutError::Removed),
                Step::Ready(e, seat, now) => {
                    // Checked without the lock; the connection counts as checked out meanwhile.
                    let mut conn = self.checked_out(e, seat, now);
                    if C::is_usable(&mut *conn) {
                        return Ok(conn);
                    }
                    conn.discard();
                    step = self.next_step(ticket);
                    continue;
                }
                Step::Open(seat) => SlotGuard::new(self, seat),
                Step::Wait(rx) => {
                    let mut waiting = Waiting {
                        rx: Some(rx),
                        pool: self.clone(),
                    };
                    let grant = waiting.recv(deadline).await?;
                    let now = Instant::now();
                    match grant {
                        // A connection already owns its slot and budget unit.
                        Grant::Conn(e, seat) if self.is_current(&seat, e.epoch) => {
                            return Ok(self.checked_out(e, seat, now));
                        }
                        // The pool changed after this was sent.
                        Grant::Conn(e, seat) => {
                            let unfit = Unfit::Conn(self.checked_out(e, seat, now));
                            step = self.queue_again(unfit, ticket);
                            continue;
                        }
                        Grant::Slot(seat) => SlotGuard::new(self, seat),
                    }
                }
            };
            match self.open(slot, deadline).await? {
                Opened::Conn(conn) => return Ok(conn),
                Opened::Superseded(unfit) => step = self.queue_again(unfit, ticket),
            }
        }
    }

    /// Whether `seat` and `epoch` are still the pool's.
    fn is_current(&self, seat: &Seat<C::Conn>, epoch: u64) -> bool {
        self.with_books(|st, i, setup| setup.seat == *seat && st.pools[i].epoch == epoch)
            .unwrap_or(false)
    }

    /// Opens a connection in `slot`. An attempt under settings that are replaced meanwhile is given up at once: the old
    /// upstream may be the one that does not answer.
    async fn open(
        self: &Arc<Self>,
        slot: SlotGuard<C>,
        deadline: Instant,
    ) -> Result<Opened<C>, CheckoutError> {
        let mut changes = self.setup.subscribe();
        let setup = changes.borrow_and_update().clone();
        if setup.retired || setup.seat != slot.seat {
            return Ok(Opened::Superseded(Unfit::Slot(slot)));
        }
        let superseded = async {
            let _ = changes.wait_for(|s| s.epoch != setup.epoch).await;
        };
        let settings = self.settings();
        let connect_by = Instant::now() + settings.connect_timeout;
        let connect = {
            let (connector, setup) = (self.connector.clone(), setup.clone());
            async move {
                let (upstream, pool) = (&setup.upstream, &setup.pool);
                connector.connect(upstream, pool, settings).await
            }
        };
        let mut opening = Opening {
            connect: Some(Box::pin(connect)),
            slot: Some(slot),
        };
        let opened = tokio::select! {
            biased;
            opened = tokio::time::timeout_at(deadline.min(connect_by), opening.done()) => Some(opened),
            _ = superseded => None,
        };
        let (result, slot) = match opened {
            Some(Ok(ended)) => ended,
            Some(Err(_)) if deadline < connect_by => {
                // Given up here and not by `connect_timeout`, but the server did not answer: the client is told of the
                // wait only, so nobody else counts it.
                self.counters.server_connect_errors.inc();
                return Err(CheckoutError::WaitTimeout);
            }
            Some(Err(_)) if setup.epoch == self.setup().epoch => {
                return Err(CheckoutError::Connect(ServerError::Timeout));
            }
            _ => return Ok(Opened::Superseded(Unfit::Opening(opening))),
        };
        let now = Instant::now();
        let opened = result.map(|conn| Entry {
            server: self.opened(&conn, now),
            counters: self.counters.clone(),
            conn,
            created: now,
            released: now,
            epoch: setup.epoch,
            target: setup.target,
        });
        // Asked last: neither a connection nor an error of settings no longer in force reaches the client.
        let current = self.is_current(&slot.seat, setup.epoch);
        match opened {
            Ok(entry) if current => {
                let seat = slot.disarm();
                Ok(Opened::Conn(self.checked_out(entry, seat, now)))
            }
            Ok(entry) => {
                let conn = self.checked_out(entry, slot.disarm(), now);
                Ok(Opened::Superseded(Unfit::Conn(conn)))
            }
            Err(_) if !current => Ok(Opened::Superseded(Unfit::Slot(slot))),
            Err(e) => Err(CheckoutError::Connect(e)),
        }
    }

    /// What a checkout does next: use an idle connection, open one in the slot it was given, or wait in the queue.
    fn next_step(&self, ticket: u64) -> Step<C::Conn> {
        let settings = self.settings();
        let mut closing = Vec::new();
        let step = self.with_books(|st, i, _| {
            let now = Instant::now();
            let mut found = None;
            while let Some(e) = st.pools[i].idle.pop() {
                if is_expired(settings, &e, now) {
                    closing.push(st.begin_close(i, e, true));
                } else {
                    found = Some(e);
                    break;
                }
            }
            if let Some(e) = found {
                Step::Ready(e, st.seat(i), now)
            } else if st.pools[i].has_room() && st.used < st.max && !st.has_live_waiter(i) {
                st.take_budget(i);
                Step::Open(st.seat(i))
            } else {
                st.pools[i].waiters.retain(|w| !w.tx.is_closed());
                let rx = st.enqueue(i, ticket);
                // If only the upstream budget limits us, idle connections of pools above their share must not make
                // us wait.
                closing.extend(st.rebalance());
                Step::Wait(rx)
            }
        });
        close_all::<C>(closing);
        step.unwrap_or(Step::Removed)
    }

    /// Gives up `unfit`, which cannot be used because the pool changed, and queues again: ahead of those that began after
    /// this checkout.
    fn queue_again(&self, unfit: Unfit<C>, ticket: u64) -> Step<C::Conn> {
        let queued = self.with_books(|st, i, _| {
            let rx = st.enqueue(i, ticket);
            (rx, st.redistribute())
        });
        // After queueing, so that a unit that goes back to this pool finds this checkout.
        unfit.give_up();
        match queued {
            Some((rx, evicted)) => {
                close_all::<C>(evicted);
                Step::Wait(rx)
            }
            None => Step::Removed,
        }
    }

    fn checked_out(
        self: &Arc<Self>,
        entry: Entry<C::Conn>,
        seat: Seat<C::Conn>,
        now: Instant,
    ) -> Checkout<C> {
        entry.server.active();
        Checkout {
            entry: Some(entry),
            seat,
            pool: self.clone(),
            since: now,
        }
    }

    /// Frees a slot and budget unit that no connection has and offers the budget to waiting pools.
    fn free_slot(&self, seat: &Seat<C::Conn>) {
        let evicted = {
            let mut st = lock(&seat.upstream);
            let i = st.index(seat.id);
            st.free_one(i);
            let evicted = st.redistribute();
            st.leave(i);
            evicted
        };
        close_all::<C>(evicted);
    }

    /// Returns a connection to this pool: to the first waiter, else to the idle list. A connection past its
    /// lifetime, or that the pool has no use for since it changed, is closed instead.
    fn give_back(self: &Arc<Self>, mut entry: Entry<C::Conn>, seat: &Seat<C::Conn>, now: Instant) {
        if !C::belongs_to(&entry.conn, &self.key) {
            // Not this pool's connection (swapped through DerefMut): same as discard.
            return take_out::<C>(entry, seat, false);
        }
        entry.server.has_statements(C::statements(&entry.conn));
        let lifetime = self.settings().lifetime;
        let mut closing = None;
        let mut start_reaper = false;
        {
            let mut st = lock(&seat.upstream);
            let i = st.index(seat.id);
            if entry.created + lifetime <= now || st.is_unwanted(i, entry.epoch) {
                closing = Some(st.begin_close(i, entry, true));
            } else if st.should_yield(i) {
                // Another pool is starved of budget: give this unit back instead of keeping it.
                closing = Some(Closing {
                    yielded: true,
                    ..st.begin_close(i, entry, true)
                });
            } else {
                entry.released = now;
                if let Some(e) = st.hand_conn(i, entry) {
                    let p = &mut st.pools[i];
                    e.server.idle(now);
                    p.idle.push(e);
                    if !p.reaper {
                        p.reaper = true;
                        start_reaper = true;
                    }
                }
            }
        }
        close_all::<C>(closing);
        if start_reaper {
            self.spawn_reaper();
        }
    }
}

/// Closes a connection that is checked out in `seat`.
fn take_out<C: Connector>(entry: Entry<C::Conn>, seat: &Seat<C::Conn>, goodbye: bool) {
    let closing = {
        let mut st = lock(&seat.upstream);
        let i = st.index(seat.id);
        st.begin_close(i, entry, goodbye)
    };
    close_one::<C>(closing);
}

enum Step<T> {
    /// The connection, where it is counted, and the time the step was taken.
    Ready(Entry<T>, Seat<T>, Instant),
    Open(Seat<T>),
    Wait(oneshot::Receiver<Grant<T>>),
    /// The pool is retired.
    Removed,
}

/// A server connection on loan from exactly one pool. There is no constructor outside this module and no way to
/// give the connection to another pool.
pub struct Checkout<C: Connector> {
    pub(super) entry: Option<Entry<C::Conn>>,
    seat: Seat<C::Conn>,
    pool: Arc<Pool<C>>,
    since: Instant,
}

impl<C: Connector> Checkout<C> {
    /// When the connection was checked out.
    pub(crate) fn since(&self) -> Instant {
        self.since
    }

    pub(crate) fn pool(&self) -> &Pool<C> {
        &self.pool
    }

    /// What the connection was opened for, as [`Pool::note_params`] and [`Pool::note_standby`] want it.
    pub(crate) fn target(&self) -> u64 {
        self.entry
            .as_ref()
            .expect("checkout holds a connection")
            .target
    }

    /// Returns the connection to the idle list of its own pool (or to the first waiter). Returns the time.
    pub fn release(mut self) -> Instant {
        let now = Instant::now();
        if let Some(entry) = self.entry.take() {
            self.pool.give_back(entry, &self.seat, now);
        }
        now
    }

    /// Closes the connection. Its slot and upstream budget are free once the server has let go of it, which this does not
    /// wait for.
    pub fn discard(self) {}

    /// [`Self::discard`], but the server is told, as for a connection the pool closes.
    pub(crate) fn close(mut self) {
        if let Some(entry) = self.entry.take() {
            take_out::<C>(entry, &self.seat, true);
        }
    }
}

impl<C: Connector> Drop for Checkout<C> {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            take_out::<C>(entry, &self.seat, false);
        }
    }
}

impl<C: Connector> Deref for Checkout<C> {
    type Target = C::Conn;
    fn deref(&self) -> &C::Conn {
        &self
            .entry
            .as_ref()
            .expect("checkout holds a connection")
            .conn
    }
}

impl<C: Connector> DerefMut for Checkout<C> {
    fn deref_mut(&mut self) -> &mut C::Conn {
        &mut self
            .entry
            .as_mut()
            .expect("checkout holds a connection")
            .conn
    }
}
