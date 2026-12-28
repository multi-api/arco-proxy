//! Connection pools: one per (database, user), a wait queue per pool, and one connection budget per upstream that
//! the pools of that upstream share fairly.
//!
//! The module is generic over the connection type and does no network I/O: a [`Connector`] opens connections.
//! All bookkeeping of one upstream (its budget and the state of all its pools) lives behind a single mutex, which
//! is never held across an await and never while a connection is dropped or opened.
//!
//! Hand-off to waiters goes through one-shot channels. If the waiting future is dropped (client gone, timeout), the
//! [`Waiting`] guard takes back whatever was sent to it and returns it, so no slot, budget unit or connection leaks.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::config::{Config, ConfigError, PoolConfig, PoolKey};
use crate::secret::Secret;
use crate::server::ServerError;
use crate::stats::{self, UpstreamSnapshot};

/// Opens server connections. The production implementation wraps `ServerConn::connect`.
pub trait Connector: Send + Sync + 'static {
    type Conn: Send + 'static;

    /// Whether `conn` was opened for the pool `key`. `Checkout` derefs mutably, so a caller could swap two
    /// checkouts' connections; on release a connection that fails this check is closed, never pooled.
    fn belongs_to(conn: &Self::Conn, key: &PoolKey) -> bool;

    /// Whether a connection that sat in the idle list can still serve a client. Asked at checkout, so it must not
    /// wait nor send anything. One that cannot is dropped and the checkout goes on without it.
    fn is_usable(_conn: &mut Self::Conn) -> bool {
        true
    }

    /// Closes a healthy connection the pool no longer wants (expired or given up to another pool). Must not wait. A
    /// discarded connection is just dropped.
    fn close(conn: Self::Conn) {
        drop(conn);
    }

    /// The process id of the server's backend, for snapshots.
    fn backend_pid(_conn: &Self::Conn) -> i32 {
        0
    }

    /// Prepared statements the proxy keeps on the connection, for snapshots.
    fn statements(_conn: &Self::Conn) -> usize {
        0
    }

    fn connect(
        &self,
        pool: &PoolConfig,
    ) -> impl Future<Output = Result<Self::Conn, ServerError>> + Send;
}

#[derive(Debug)]
pub enum CheckoutError {
    WaitTimeout,
    Connect(ServerError),
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WaitTimeout => f.write_str("timed out waiting for a server connection"),
            Self::Connect(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CheckoutError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) => Some(e),
            Self::WaitTimeout => None,
        }
    }
}

/// Snapshot of a pool. `active` counts every connection that is not idle, including one being opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub idle: usize,
    pub active: usize,
    pub waiting: usize,
}

struct Entry<T> {
    conn: T,
    created: Instant,
    released: Instant,
    /// What snapshots show of it: listed in [`Pool::servers`] until this is dropped.
    server: Arc<stats::Server>,
}

/// What a waiter is given: a ready connection, or permission to open one (slot and budget unit already counted).
enum Grant<T> {
    Conn(Entry<T>),
    Slot,
}

struct PoolState<T> {
    size: usize,
    /// Idle + checked out + being opened.
    total: usize,
    /// Oldest first; reuse pops the newest (LIFO) so surplus connections age out.
    idle: Vec<Entry<T>>,
    waiters: VecDeque<oneshot::Sender<Grant<T>>>,
    reaper: bool,
}

struct UpstreamState<T> {
    max: usize,
    used: usize,
    pools: Vec<PoolState<T>>,
    /// Round-robin position: the pool after the one that last received budget is served first.
    cursor: usize,
}

impl<T> UpstreamState<T> {
    fn take_budget(&mut self, pool: usize) {
        self.pools[pool].total += 1;
        self.used += 1;
        self.cursor = (pool + 1) % self.pools.len();
    }

    fn free_one(&mut self, pool: usize) {
        self.pools[pool].total -= 1;
        self.used -= 1;
    }

    fn has_live_waiter(&mut self, pool: usize) -> bool {
        let w = &mut self.pools[pool].waiters;
        while w.front().is_some_and(|tx| tx.is_closed()) {
            w.pop_front();
        }
        !w.is_empty()
    }

    /// Give a connection to the first live waiter of the pool (FIFO); hands it back if nobody is waiting.
    fn hand_conn(&mut self, pool: usize, mut entry: Entry<T>) -> Option<Entry<T>> {
        while let Some(tx) = self.pools[pool].waiters.pop_front() {
            match tx.send(Grant::Conn(entry)) {
                Ok(()) => return None,
                Err(Grant::Conn(e)) => entry = e,
                Err(Grant::Slot) => unreachable!("sent a connection"),
            }
        }
        Some(entry)
    }

    /// Share of the budget a pool may keep when others want units: `max / D`, D being the pools that hold a
    /// connection (idle, checked out or being opened) or have a live waiter. An idle connection keeps its pool's
    /// claim until it expires. Can be 0 when there are more pools than units; "below share" then means holding
    /// fewer than one connection (see `cap`). Leftover units of an uneven split are nobody's to take.
    fn share(&mut self) -> usize {
        let mut d = 0;
        for p in 0..self.pools.len() {
            if self.has_live_waiter(p) || self.pools[p].total > 0 {
                d += 1;
            }
        }
        self.max / d.max(1)
    }

    /// Hands free budget to the waiting pools below the share (round-robin, never `skip`); what they do not take
    /// anyone, including `skip`, may have.
    fn hand_out(&mut self, skip: Option<usize>, share: usize) {
        self.dispatch_budget(skip, Some(share.max(1)));
        if self.used < self.max {
            self.dispatch_budget(None, None);
        }
    }

    /// Whether some pool is owed a unit: the budget is exhausted and the pool has a live waiter and room, and holds
    /// fewer than the share. Such a pool never holds more than the share, so it is never one that must give.
    fn someone_is_owed(&mut self, share: usize) -> bool {
        self.used >= self.max
            && (0..self.pools.len()).any(|p| {
                self.pools[p].total < self.pools[p].size.min(share.max(1))
                    && self.has_live_waiter(p)
            })
    }

    /// Moves units from idle connections to the pools that are owed one, as many as there are of both: each time
    /// the oldest idle connection of the pool furthest above the share. A pool at or below its share gives nothing.
    /// Returns the connections for the caller to close outside the lock.
    ///
    /// Called whenever a waiter is queued or a unit is freed, so that no waiter of a pool below the share is left
    /// behind an idle connection of a pool above it.
    fn rebalance(&mut self) -> Vec<Entry<T>> {
        let mut evicted = Vec::new();
        loop {
            let share = self.share();
            if !self.someone_is_owed(share) {
                return evicted;
            }
            let from = (0..self.pools.len())
                .filter(|&p| !self.pools[p].idle.is_empty() && self.pools[p].total > share)
                .max_by_key(|&p| self.pools[p].total);
            let Some(from) = from else {
                return evicted;
            };
            evicted.push(self.pools[from].idle.remove(0));
            self.free_one(from);
            self.hand_out(None, share);
        }
    }

    /// Offers free budget to the waiting pools, those below their share first, then settles what is still owed (see
    /// [`Self::rebalance`]).
    fn redistribute(&mut self) -> Vec<Entry<T>> {
        let share = self.share();
        self.hand_out(None, share);
        self.rebalance()
    }

    /// Whether releasing a connection of pool `me` should give its budget unit back instead of keeping it: `me`
    /// holds more than the share and another pool is owed a unit. Whether `me` has waiters of its own does not
    /// matter. Requiring the taker to be below the share keeps leftover units from bouncing between pools.
    fn should_yield(&mut self, me: usize) -> bool {
        if self.used < self.max {
            return false;
        }
        let share = self.share();
        self.pools[me].total > share && self.someone_is_owed(share)
    }

    /// Frees the unit of a yielding pool `me` and hands it to a pool below its share (never `me` first).
    fn yield_unit(&mut self, me: usize) {
        let share = self.share();
        self.free_one(me);
        self.hand_out(Some(me), share);
    }

    /// Give free budget to waiting pools in round-robin order, FIFO within a pool. `skip` is a pool that just
    /// gave a unit up on purpose and must not get it straight back.
    fn dispatch_budget(&mut self, skip: Option<usize>, cap: Option<usize>) {
        let n = self.pools.len();
        'outer: while self.used < self.max {
            for k in 0..n {
                let p = (self.cursor + k) % n;
                if Some(p) == skip
                    || self.pools[p].total >= self.pools[p].size
                    || cap.is_some_and(|c| self.pools[p].total >= c)
                {
                    continue;
                }
                while self.has_live_waiter(p) {
                    let tx = self.pools[p].waiters.pop_front().expect("live waiter");
                    if tx.send(Grant::Slot).is_ok() {
                        self.take_budget(p);
                        continue 'outer;
                    }
                }
            }
            break;
        }
    }
}

type Shared<T> = Arc<Mutex<UpstreamState<T>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// All pools of a configuration, and the budget of each upstream.
pub struct Registry<C: Connector> {
    pools: BTreeMap<PoolKey, Arc<Pool<C>>>,
    upstreams: BTreeMap<String, Shared<C::Conn>>,
}

impl<C: Connector> Registry<C> {
    /// Builds the pools after validating `config`. Nothing is opened until a checkout asks for it.
    pub fn new(config: &Config, connector: C) -> Result<Self, ConfigError> {
        config.validate()?;
        let connector = Arc::new(connector);
        let mut pools = BTreeMap::new();
        let mut upstreams = BTreeMap::new();
        for (name, upstream) in &config.upstreams {
            let configs: Vec<&PoolConfig> = config
                .pools
                .iter()
                .filter(|p| &p.upstream == name)
                .collect();
            let shared: Shared<C::Conn> = Arc::new(Mutex::new(UpstreamState {
                max: upstream.upstream_max,
                used: 0,
                pools: configs
                    .iter()
                    .map(|p| PoolState {
                        size: p.pool_size,
                        total: 0,
                        idle: Vec::new(),
                        waiters: VecDeque::new(),
                        reaper: false,
                    })
                    .collect(),
                cursor: 0,
            }));
            for (index, p) in configs.into_iter().enumerate() {
                let own = PoolConfig {
                    key: p.key.clone(),
                    upstream: p.upstream.clone(),
                    upstream_database: p.upstream_database.clone(),
                    password: Secret::new(p.password.expose().to_string()),
                    pool_size: p.pool_size,
                };
                pools.insert(
                    p.key.clone(),
                    Arc::new(Pool {
                        config: own,
                        connector: connector.clone(),
                        shared: shared.clone(),
                        index,
                        idle_timeout: config.node.server_idle_timeout,
                        lifetime: config.node.server_lifetime,
                        counters: Arc::new(stats::Pool::new(p.key.clone())),
                        servers: Mutex::default(),
                    }),
                );
            }
            upstreams.insert(name.clone(), shared);
        }
        Ok(Self { pools, upstreams })
    }

    pub fn pool(&self, key: &PoolKey) -> Option<Arc<Pool<C>>> {
        self.pools.get(key).cloned()
    }

    /// Every pool, by key.
    pub(crate) fn pools(&self) -> impl Iterator<Item = &Arc<Pool<C>>> {
        self.pools.values()
    }

    /// The budget of every upstream, by name.
    pub(crate) fn upstreams(&self) -> Vec<UpstreamSnapshot> {
        self.upstreams
            .iter()
            .map(|(name, shared)| {
                let (servers, upstream_max) = {
                    let st = lock(shared);
                    (st.used, st.max)
                };
                UpstreamSnapshot {
                    name: name.clone(),
                    servers,
                    upstream_max,
                }
            })
            .collect()
    }
}

pub struct Pool<C: Connector> {
    config: PoolConfig,
    connector: Arc<C>,
    shared: Shared<C::Conn>,
    index: usize,
    idle_timeout: Duration,
    lifetime: Duration,
    counters: Arc<stats::Pool>,
    /// The open connections, idle or checked out. Locked only to add one and for snapshots.
    servers: Mutex<Vec<Weak<stats::Server>>>,
}

/// A reserved slot and budget unit for a connection being opened. Dropping it returns both.
struct SlotGuard<C: Connector> {
    pool: Option<Arc<Pool<C>>>,
}

impl<C: Connector> SlotGuard<C> {
    fn new(pool: &Arc<Pool<C>>) -> Self {
        Self {
            pool: Some(pool.clone()),
        }
    }

    /// The slot now belongs to a live connection.
    fn disarm(mut self) {
        self.pool = None;
    }
}

impl<C: Connector> Drop for SlotGuard<C> {
    fn drop(&mut self) {
        if let Some(pool) = &self.pool {
            pool.free_slot();
        }
    }
}

/// The receiving end of a queued checkout. Dropping it returns anything already sent to it.
struct Waiting<C: Connector> {
    rx: Option<oneshot::Receiver<Grant<C::Conn>>>,
    pool: Arc<Pool<C>>,
}

impl<C: Connector> Waiting<C> {
    async fn recv(&mut self, deadline: Instant) -> Option<Grant<C::Conn>> {
        let rx = self.rx.as_mut()?;
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(grant)) => {
                self.rx = None;
                Some(grant)
            }
            Ok(Err(_)) => {
                // The sender lives in the pool's waiter queue, which the pool (and so this guard's `Arc`) keeps
                // alive, and every path that removes it sends or checks `is_closed` first. Cannot happen.
                debug_assert!(false, "waiter sender dropped without a grant");
                None
            }
            Err(_) => None,
        }
    }
}

impl<C: Connector> Drop for Waiting<C> {
    fn drop(&mut self) {
        if let Some(mut rx) = self.rx.take() {
            // After close() no new grant can arrive (senders get it back); one sent earlier is still readable.
            rx.close();
            match rx.try_recv() {
                Ok(Grant::Conn(entry)) => self.pool.give_back(entry, Instant::now()),
                Ok(Grant::Slot) => self.pool.free_slot(),
                Err(_) => {}
            }
        }
    }
}

/// Closes healthy connections; never call it with the lock held.
fn close_all<C: Connector>(entries: impl IntoIterator<Item = Entry<C::Conn>>) {
    for e in entries {
        C::close(e.conn);
    }
}

impl<C: Connector> Pool<C> {
    pub fn key(&self) -> &PoolKey {
        &self.config.key
    }

    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    pub fn stats(&self) -> PoolStats {
        let st = lock(&self.shared);
        let p = &st.pools[self.index];
        PoolStats {
            idle: p.idle.len(),
            active: p.total - p.idle.len(),
            waiting: p.waiters.iter().filter(|tx| !tx.is_closed()).count(),
        }
    }

    pub(crate) fn counters(&self) -> &Arc<stats::Pool> {
        &self.counters
    }

    /// The open connections, idle or checked out.
    pub(crate) fn servers(&self) -> Vec<Arc<stats::Server>> {
        lock(&self.servers)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    /// Lists a connection just opened, in place of those closed since the last one.
    fn opened(&self, conn: &C::Conn, now: Instant) -> Arc<stats::Server> {
        self.counters.server_connects.inc();
        let server = Arc::new(stats::Server::new(C::backend_pid(conn), now));
        let mut servers = lock(&self.servers);
        servers.retain(|s| s.strong_count() > 0);
        servers.push(Arc::downgrade(&server));
        server
    }

    /// Takes an idle connection, opens one if the pool and the upstream have room, or queues (FIFO). An idle
    /// connection that is no longer usable is closed and the checkout goes on as if it had not been there.
    ///
    /// `wait` is one deadline for the whole checkout: time queued for a slot or budget unit plus the connect
    /// (the spec binds a client waiting on a connection being opened to `query_wait_timeout`). On expiry the
    /// connect future is dropped, its slot and budget unit are returned and dispatched, and `WaitTimeout` is
    /// returned. Safe to drop at any await point.
    pub async fn checkout(self: &Arc<Self>, wait: Duration) -> Result<Checkout<C>, CheckoutError> {
        self.checkout_from(Instant::now(), wait).await
    }

    /// [`Self::checkout`] of a caller that has read the clock: `start` is now.
    pub(crate) async fn checkout_from(
        self: &Arc<Self>,
        start: Instant,
        wait: Duration,
    ) -> Result<Checkout<C>, CheckoutError> {
        let deadline = start + wait;
        let slot = loop {
            match self.next_step() {
                Step::Ready(e, now) => {
                    // Checked without the lock; the connection counts as checked out meanwhile.
                    let mut conn = self.checked_out(e, now);
                    if C::is_usable(&mut *conn) {
                        self.counters.wait.observe(Duration::ZERO);
                        return Ok(conn);
                    }
                    conn.discard();
                }
                Step::Open => {
                    self.counters.wait.observe(Duration::ZERO);
                    break SlotGuard::new(self);
                }
                Step::Wait(rx) => {
                    let mut waiting = Waiting {
                        rx: Some(rx),
                        pool: self.clone(),
                    };
                    let grant = waiting.recv(deadline).await;
                    let now = Instant::now();
                    self.counters.wait.observe(now - start);
                    match grant {
                        // A connection already owns its slot and budget unit.
                        Some(Grant::Conn(e)) => return Ok(self.checked_out(e, now)),
                        Some(Grant::Slot) => break SlotGuard::new(self),
                        None => return Err(CheckoutError::WaitTimeout),
                    }
                }
            }
        };
        match tokio::time::timeout_at(deadline, self.connector.connect(&self.config)).await {
            Err(_) => Err(CheckoutError::WaitTimeout),
            Ok(Ok(conn)) => {
                slot.disarm();
                let now = Instant::now();
                let server = self.opened(&conn, now);
                let entry = Entry {
                    conn,
                    created: now,
                    released: now,
                    server,
                };
                Ok(self.checked_out(entry, now))
            }
            Ok(Err(e)) => Err(CheckoutError::Connect(e)),
        }
    }

    /// What a checkout does next: use an idle connection, open one in the slot it was given, or wait in the queue.
    fn next_step(&self) -> Step<C::Conn> {
        let mut closing = Vec::new();
        let step = {
            let mut st = lock(&self.shared);
            let now = Instant::now();
            let i = self.index;
            let mut found = None;
            while let Some(e) = st.pools[i].idle.pop() {
                if self.is_expired(&e, now) {
                    st.free_one(i);
                    closing.push(e);
                } else {
                    found = Some(e);
                    break;
                }
            }
            if !closing.is_empty() {
                // Budget freed by expired entries goes through the normal round-robin before this checkout
                // decides, so it cannot jump ahead of pools that were already waiting.
                closing.extend(st.redistribute());
            }
            if let Some(e) = found {
                Step::Ready(e, now)
            } else if st.pools[i].total < st.pools[i].size
                && st.used < st.max
                && !st.has_live_waiter(i)
            {
                st.take_budget(i);
                Step::Open
            } else {
                let (tx, rx) = oneshot::channel();
                st.pools[i].waiters.retain(|w| !w.is_closed());
                st.pools[i].waiters.push_back(tx);
                // If only the upstream budget limits us, idle connections of pools above their share must not make
                // us wait.
                closing.extend(st.rebalance());
                Step::Wait(rx)
            }
        };
        close_all::<C>(closing);
        step
    }

    fn checked_out(self: &Arc<Self>, entry: Entry<C::Conn>, now: Instant) -> Checkout<C> {
        entry.server.active();
        Checkout {
            entry: Some(entry),
            pool: self.clone(),
            since: now,
        }
    }

    fn is_expired(&self, e: &Entry<C::Conn>, now: Instant) -> bool {
        e.released + self.idle_timeout <= now || e.created + self.lifetime <= now
    }

    /// Frees a slot and budget unit and offers the budget to waiting pools.
    fn free_slot(&self) {
        let evicted = {
            let mut st = lock(&self.shared);
            st.free_one(self.index);
            st.redistribute()
        };
        close_all::<C>(evicted);
    }

    /// Returns a connection to this pool: to the first waiter, else to the idle list. A connection past its
    /// lifetime is closed instead.
    fn give_back(self: &Arc<Self>, mut entry: Entry<C::Conn>, now: Instant) {
        if !C::belongs_to(&entry.conn, &self.config.key) {
            // Not this pool's connection (swapped through DerefMut): same as discard.
            drop(entry);
            self.free_slot();
            return;
        }
        entry.server.has_statements(C::statements(&entry.conn));
        let mut closing = Vec::new();
        let mut start_reaper = false;
        {
            let mut st = lock(&self.shared);
            if entry.created + self.lifetime <= now {
                st.free_one(self.index);
                closing.push(entry);
                closing.extend(st.redistribute());
            } else if st.should_yield(self.index) {
                // Another pool is starved of budget: give this unit back instead of keeping it.
                st.yield_unit(self.index);
                closing.push(entry);
                closing.extend(st.rebalance());
            } else {
                entry.released = now;
                if let Some(e) = st.hand_conn(self.index, entry) {
                    let p = &mut st.pools[self.index];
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

    fn spawn_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(reap(weak));
            }
            Err(_) => lock(&self.shared).pools[self.index].reaper = false,
        }
    }

    /// Closes expired idle connections. Returns when to look again, or `None` (and clears the reaper flag) when
    /// no idle connection is left.
    fn sweep(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut closing = Vec::new();
        let next = {
            let mut st = lock(&self.shared);
            let i = self.index;
            let mut keep = Vec::new();
            for e in std::mem::take(&mut st.pools[i].idle) {
                if self.is_expired(&e, now) {
                    st.free_one(i);
                    closing.push(e);
                } else {
                    keep.push(e);
                }
            }
            st.pools[i].idle = keep;
            if !closing.is_empty() {
                closing.extend(st.redistribute());
            }
            let next = st.pools[i]
                .idle
                .iter()
                .map(|e| (e.released + self.idle_timeout).min(e.created + self.lifetime))
                .min();
            if next.is_none() {
                st.pools[i].reaper = false;
            }
            next
        };
        close_all::<C>(closing);
        next
    }

    /// (used budget, sum of the totals of all pools of the upstream)
    #[cfg(test)]
    fn books(&self) -> (usize, usize) {
        let st = lock(&self.shared);
        (st.used, st.pools.iter().map(|p| p.total).sum())
    }

    #[cfg(test)]
    fn reaper_running(&self) -> bool {
        lock(&self.shared).pools[self.index].reaper
    }
}

/// Holds only a weak reference between wake-ups, so it never keeps a pool alive.
async fn reap<C: Connector>(pool: Weak<Pool<C>>) {
    loop {
        let next = match pool.upgrade() {
            Some(p) => p.sweep(),
            None => return,
        };
        match next {
            Some(at) => tokio::time::sleep_until(at).await,
            None => return,
        }
    }
}

enum Step<T> {
    /// The connection, and the time the step was taken.
    Ready(Entry<T>, Instant),
    Open,
    Wait(oneshot::Receiver<Grant<T>>),
}

/// A server connection on loan from exactly one pool. There is no constructor outside this module and no way to
/// give the connection to another pool.
pub struct Checkout<C: Connector> {
    entry: Option<Entry<C::Conn>>,
    pool: Arc<Pool<C>>,
    since: Instant,
}

impl<C: Connector> Checkout<C> {
    /// When the connection was checked out.
    pub(crate) fn since(&self) -> Instant {
        self.since
    }

    /// Returns the connection to the idle list of its own pool (or to the first waiter). Returns the time.
    pub fn release(mut self) -> Instant {
        let now = Instant::now();
        if let Some(entry) = self.entry.take() {
            self.pool.give_back(entry, now);
        }
        now
    }

    /// Closes the connection and frees its slot and upstream budget.
    pub fn discard(self) {}
}

impl<C: Connector> Drop for Checkout<C> {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            drop(entry);
            self.pool.free_slot();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls};
    use crate::secret::Secret;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::task::{JoinHandle, yield_now};

    struct FakeConn {
        id: usize,
        key: PoolKey,
        drops: Arc<AtomicUsize>,
        a_drops: Arc<AtomicUsize>,
        dead: Arc<Mutex<Vec<usize>>>,
        closes: Arc<AtomicUsize>,
    }
    impl Drop for FakeConn {
        fn drop(&mut self) {
            self.drops.fetch_add(1, SeqCst);
            if self.key.database == "a" {
                self.a_drops.fetch_add(1, SeqCst);
            }
        }
    }

    #[derive(Clone, Default)]
    struct Fake {
        opens: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
        a_drops: Arc<AtomicUsize>,
        fail: Arc<AtomicBool>,
        gate: Option<Arc<Notify>>,
        delay_ms: Arc<std::sync::atomic::AtomicU64>,
        /// Ids of the connections that died.
        dead: Arc<Mutex<Vec<usize>>>,
        /// Connections closed on purpose (each is a drop as well).
        closes: Arc<AtomicUsize>,
    }
    impl Connector for Fake {
        type Conn = FakeConn;
        fn belongs_to(conn: &FakeConn, key: &PoolKey) -> bool {
            &conn.key == key
        }
        fn is_usable(conn: &mut FakeConn) -> bool {
            !conn.dead.lock().unwrap().contains(&conn.id)
        }
        fn close(conn: FakeConn) {
            conn.closes.fetch_add(1, SeqCst);
        }
        async fn connect(&self, pool: &PoolConfig) -> Result<FakeConn, ServerError> {
            if let Some(g) = &self.gate {
                g.notified().await;
            }
            let delay = self.delay_ms.load(SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.fail.load(SeqCst) {
                return Err(ServerError::Timeout);
            }
            let id = self.opens.fetch_add(1, SeqCst);
            Ok(FakeConn {
                id,
                key: pool.key.clone(),
                drops: self.drops.clone(),
                a_drops: self.a_drops.clone(),
                dead: self.dead.clone(),
                closes: self.closes.clone(),
            })
        }
    }

    fn key(db: &str) -> PoolKey {
        PoolKey {
            database: db.into(),
            user: "u".into(),
        }
    }

    fn config(pools: &[(&str, usize)], upstream_max: usize, node: NodeConfig) -> Config {
        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "up".to_string(),
            Upstream {
                host: "h".into(),
                port: 5432,
                upstream_max,
                tls: UpstreamTls::Disable,
            },
        );
        let pools = pools
            .iter()
            .map(|(db, size)| PoolConfig {
                key: key(db),
                upstream: "up".into(),
                upstream_database: db.to_string(),
                password: Secret::new("pw".into()),
                pool_size: *size,
            })
            .collect();
        Config {
            node,
            upstreams,
            pools,
            admin: None,
            http: None,
        }
    }

    fn setup(pools: &[(&str, usize)], upstream_max: usize) -> (Registry<Fake>, Fake) {
        let fake = Fake::default();
        let reg = Registry::new(
            &config(pools, upstream_max, NodeConfig::default()),
            fake.clone(),
        )
        .unwrap();
        (reg, fake)
    }

    fn one(size: usize) -> (Arc<Pool<Fake>>, Fake) {
        let (reg, fake) = setup(&[("a", size)], 100);
        (reg.pool(&key("a")).unwrap(), fake)
    }

    const W: Duration = Duration::from_secs(30);

    fn spawn_checkout(pool: &Arc<Pool<Fake>>) -> JoinHandle<Result<Checkout<Fake>, CheckoutError>> {
        let pool = pool.clone();
        tokio::spawn(async move { pool.checkout(W).await })
    }

    #[tokio::test(start_paused = true)]
    async fn reuses_idle_connection() {
        let (pool, fake) = one(2);
        let c = pool.checkout(W).await.unwrap();
        let id = c.id;
        c.release();
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 1,
                active: 0,
                waiting: 0
            }
        );
        let c = pool.checkout(W).await.unwrap();
        assert_eq!(c.id, id);
        assert_eq!(fake.opens.load(SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_is_reused_lifo() {
        let (pool, _fake) = one(2);
        let a = pool.checkout(W).await.unwrap();
        let b = pool.checkout(W).await.unwrap();
        let (ida, idb) = (a.id, b.id);
        a.release();
        b.release();
        assert_eq!(pool.checkout(W).await.unwrap().id, idb);
        assert_ne!(idb, ida);
    }

    #[tokio::test(start_paused = true)]
    async fn opens_up_to_pool_size_then_queues() {
        let (pool, fake) = one(2);
        let c1 = pool.checkout(W).await.unwrap();
        let _c2 = pool.checkout(W).await.unwrap();
        let third = spawn_checkout(&pool);
        yield_now().await;
        assert!(!third.is_finished());
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 2,
                waiting: 1
            }
        );
        c1.release();
        let c3 = third.await.unwrap().unwrap();
        assert_eq!(fake.opens.load(SeqCst), 2);
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 2,
                waiting: 0
            }
        );
        drop(c3);
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_are_fifo() {
        let (pool, _fake) = one(1);
        let held = pool.checkout(W).await.unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for n in 0..3 {
            let (pool, order) = (pool.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                let c = pool.checkout(W).await.unwrap();
                order.lock().unwrap().push(n);
                c.release();
            }));
            yield_now().await;
        }
        held.release();
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_timeout() {
        let (pool, _fake) = one(1);
        let held = pool.checkout(W).await.unwrap();
        let start = tokio::time::Instant::now();
        let r = pool.checkout(W).await;
        assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
        assert_eq!(start.elapsed(), W);
        assert_eq!(pool.stats().waiting, 0);
        held.release();
        assert!(pool.checkout(W).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_waiter_does_not_leak_slot() {
        // Dropped before a connection became available.
        let (pool, _fake) = one(1);
        let held = pool.checkout(W).await.unwrap();
        let w1 = spawn_checkout(&pool);
        yield_now().await;
        let w2 = spawn_checkout(&pool);
        yield_now().await;
        w1.abort();
        let _ = w1.await;
        assert_eq!(pool.stats().waiting, 1);
        held.release();
        let c = w2.await.unwrap().unwrap();
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 1,
                waiting: 0
            }
        );
        c.release();

        // Dropped after the connection was already handed to it, before it ran again.
        let held = pool.checkout(W).await.unwrap();
        let w1 = spawn_checkout(&pool);
        yield_now().await;
        let w2 = spawn_checkout(&pool);
        yield_now().await;
        held.release(); // goes to w1's channel
        w1.abort(); // w1 never polls it
        let _ = w1.await;
        let c = w2.await.unwrap().unwrap();
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 1,
                waiting: 0
            }
        );
        c.release();
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 1,
                active: 0,
                waiting: 0
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_waiter_holding_a_slot_returns_it() {
        // Slot granted by a discard, waiter cancelled before it ran.
        let (pool, _fake) = one(1);
        let held = pool.checkout(W).await.unwrap();
        let w1 = spawn_checkout(&pool);
        yield_now().await;
        let w2 = spawn_checkout(&pool);
        yield_now().await;
        held.discard(); // slot granted to w1
        w1.abort();
        let _ = w1.await;
        let c = w2.await.unwrap().unwrap();
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 1,
                waiting: 0
            }
        );
        drop(c);
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_mid_connect_returns_slot_and_budget() {
        let gate = Arc::new(Notify::new());
        let fake = Fake {
            gate: Some(gate.clone()),
            ..Fake::default()
        };
        let reg =
            Registry::new(&config(&[("a", 1)], 1, NodeConfig::default()), fake.clone()).unwrap();
        let pool = reg.pool(&key("a")).unwrap();
        let t = spawn_checkout(&pool);
        yield_now().await;
        assert_eq!(pool.stats().active, 1); // the connection being opened counts
        t.abort();
        let _ = t.await;
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        gate.notify_one();
        assert!(pool.checkout(W).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_max_is_shared_and_fair() {
        let (reg, _fake) = setup(&[("a", 4), ("b", 4)], 4);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let mut a_held = Vec::new();
        for _ in 0..4 {
            a_held.push(a.checkout(W).await.unwrap());
        }
        let bw = spawn_checkout(&b);
        yield_now().await;
        let aw = spawn_checkout(&a);
        yield_now().await;
        let check = |a_waits: bool, b_waits: bool| {
            let (sa, sb) = (a.stats(), b.stats());
            assert!(
                sa.active + sb.active <= 4,
                "sum {} {}",
                sa.active,
                sb.active
            );
            if b_waits {
                assert!(sa.active <= 3, "a holds {}", sa.active);
            }
            if a_waits {
                assert!(sb.active <= 3, "b holds {}", sb.active);
            }
        };
        // Freed budget goes to the other waiting pool first.
        a_held.pop().unwrap().discard();
        yield_now().await;
        let b1 = bw.await.unwrap().unwrap();
        assert_eq!((a.stats().active, b.stats().active), (3, 1));
        check(true, false);
        // Next freed unit goes to a's waiter (round robin), b is not waiting any more.
        a_held.pop().unwrap().discard();
        let a_new = aw.await.unwrap().unwrap();
        assert_eq!((a.stats().active, b.stats().active), (3, 1));
        // Both waiting again; the next freed unit alternates.
        let bw2 = spawn_checkout(&b);
        let aw2 = spawn_checkout(&a);
        yield_now().await;
        check(true, true);
        a_held.pop().unwrap().discard();
        let b2 = bw2.await.unwrap().unwrap();
        check(true, true);
        assert_eq!((a.stats().active, b.stats().active), (2, 2));
        drop(b1);
        let a2 = aw2.await.unwrap().unwrap();
        check(false, false);
        assert!(a.stats().active + b.stats().active <= 4);
        drop((a_new, a2, b2, a_held));
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_checkout_is_discarded() {
        let (pool, fake) = one(1);
        let c = pool.checkout(W).await.unwrap();
        drop(c);
        assert_eq!(fake.drops.load(SeqCst), 1);
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        let _c = pool.checkout(W).await.unwrap();
        assert_eq!(fake.opens.load(SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_close_after_timeout() {
        let (pool, fake) = one(2);
        pool.checkout(W).await.unwrap().release();
        assert_eq!(pool.stats().idle, 1);
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        assert_eq!(fake.drops.load(SeqCst), 1);
        assert!(
            !pool.reaper_running(),
            "reaper must exit when the pool is empty"
        );
        // Demand again works and restarts the reaper.
        pool.checkout(W).await.unwrap().release();
        assert!(pool.reaper_running());
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(fake.drops.load(SeqCst), 2);
        assert!(!pool.reaper_running());
    }

    #[tokio::test(start_paused = true)]
    async fn connection_older_than_lifetime_is_closed_at_release() {
        let node = NodeConfig {
            server_lifetime: Duration::from_secs(100),
            server_idle_timeout: Duration::from_secs(1000),
            ..NodeConfig::default()
        };
        let fake = Fake::default();
        let reg = Registry::new(&config(&[("a", 1)], 1, node), fake.clone()).unwrap();
        let pool = reg.pool(&key("a")).unwrap();
        let c = pool.checkout(W).await.unwrap();
        tokio::time::sleep(Duration::from_secs(101)).await;
        c.release();
        assert_eq!(fake.drops.load(SeqCst), 1);
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        // An idle connection reaching its lifetime is reaped too.
        pool.checkout(W).await.unwrap().release();
        tokio::time::sleep(Duration::from_secs(101)).await;
        assert_eq!(fake.drops.load(SeqCst), 2);
        assert_eq!(pool.stats().idle, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn no_connection_is_opened_without_demand() {
        let (reg, fake) = setup(&[("a", 2), ("b", 2)], 4);
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(fake.opens.load(SeqCst), 0);
        assert!(reg.pool(&key("a")).is_some());
        assert!(reg.pool(&key("zzz")).is_none());
        assert_eq!(
            reg.pool(&key("a")).unwrap().stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn connect_error_does_not_poison_pool() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let pool = reg.pool(&key("a")).unwrap();
        fake.fail.store(true, SeqCst);
        for _ in 0..3 {
            let r = pool.checkout(W).await;
            assert!(matches!(
                r,
                Err(CheckoutError::Connect(ServerError::Timeout))
            ));
            assert_eq!(
                pool.stats(),
                PoolStats {
                    idle: 0,
                    active: 0,
                    waiting: 0
                }
            );
        }
        fake.fail.store(false, SeqCst);
        assert!(pool.checkout(W).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn discarded_connection_budget_goes_to_other_pool() {
        let (reg, _fake) = setup(&[("a", 1), ("b", 1)], 1);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let held = a.checkout(W).await.unwrap();
        let bw = spawn_checkout(&b);
        yield_now().await;
        held.discard();
        assert!(bw.await.unwrap().is_ok());
    }

    /// Used budget and the sum of the pools' totals must both equal the number of live fake connections.
    fn assert_books(fake: &Fake, pool: &Arc<Pool<Fake>>) {
        let live = fake.opens.load(SeqCst) - fake.drops.load(SeqCst);
        assert_eq!(
            pool.books(),
            (live, live),
            "(used, sum of totals) vs live connections"
        );
    }

    fn churn(
        pool: &Arc<Pool<Fake>>,
        all: &[Arc<Pool<Fake>>],
        max: usize,
        cycles: usize,
    ) -> JoinHandle<()> {
        churn_counted(pool, all, max, cycles, Arc::new(AtomicUsize::new(0)))
    }

    fn churn_counted(
        pool: &Arc<Pool<Fake>>,
        all: &[Arc<Pool<Fake>>],
        max: usize,
        cycles: usize,
        done: Arc<AtomicUsize>,
    ) -> JoinHandle<()> {
        let (pool, all) = (pool.clone(), all.to_vec());
        tokio::spawn(async move {
            for _ in 0..cycles {
                let c = pool.checkout(W).await.expect("no waiter may starve");
                let sum: usize = all.iter().map(|p| p.stats().active).sum();
                assert!(sum <= max, "upstream budget exceeded: {sum}");
                yield_now().await;
                c.release();
                done.fetch_add(1, SeqCst);
            }
        })
    }

    /// Sustained demand on every pool through release() only. After `warmup` completed cycles no connection may
    /// be closed any more, every task must be served, and no pool with waiters may hold less than `min_hold`.
    async fn no_churn(sizes: &[&str], upstream_max: usize, min_hold: usize, holds: &[usize]) {
        let names: Vec<(&str, usize)> = sizes.iter().map(|n| (*n, upstream_max)).collect();
        let (reg, fake) = setup(&names, upstream_max);
        let all: Vec<_> = sizes.iter().map(|n| reg.pool(&key(n)).unwrap()).collect();
        let mut held = Vec::new();
        for (p, n) in all.iter().zip(holds) {
            for _ in 0..*n {
                held.push(p.checkout(W).await.unwrap());
            }
        }
        let done = Arc::new(AtomicUsize::new(0));
        let per_task = 40;
        let mut tasks = Vec::new();
        for p in &all {
            // Sustained demand: always more clients than the whole budget, so every pool keeps a queue.
            for _ in 0..upstream_max + 2 {
                tasks.push(churn_counted(p, &all, upstream_max, per_task, done.clone()));
            }
        }
        yield_now().await;
        for c in held {
            c.release();
        }
        let total = per_task * tasks.len();
        let warmup = 40;
        let mut baseline = None;
        while !tasks.iter().all(|t| t.is_finished()) {
            yield_now().await;
            let n = done.load(SeqCst);
            if n >= warmup && n < total / 2 {
                let b = *baseline.get_or_insert(fake.drops.load(SeqCst));
                assert_eq!(
                    fake.drops.load(SeqCst),
                    b,
                    "closed at steady state, n={n} {:?}",
                    all.iter().map(|p| p.stats()).collect::<Vec<_>>()
                );
                for p in &all {
                    let st = p.stats();
                    assert!(
                        st.waiting == 0 || st.active >= min_hold,
                        "{st:?} below {min_hold}; all {:?} n={n} drops={}",
                        all.iter().map(|p| p.stats()).collect::<Vec<_>>(),
                        fake.drops.load(SeqCst)
                    );
                }
            }
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert!(baseline.is_some());
        assert_books(&fake, &all[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn uneven_budget_does_not_churn() {
        no_churn(&["a", "b"], 3, 1, &[2, 1]).await;
    }

    #[tokio::test(start_paused = true)]
    async fn uneven_budget_three_pools_does_not_churn() {
        no_churn(&["a", "b", "c"], 8, 2, &[4, 2, 2]).await;
    }

    #[test]
    fn yielded_unit_returns_to_releaser_when_taker_vanished() {
        let pool = |total, waiters| PoolState::<u32> {
            size: 2,
            total,
            idle: Vec::new(),
            waiters,
            reaper: false,
        };
        let (a_tx, mut a_rx) = oneshot::channel();
        let (b_tx, b_rx) = oneshot::channel();
        let mut st = UpstreamState {
            max: 2,
            used: 2,
            pools: vec![
                pool(1, VecDeque::from([a_tx])),
                pool(1, VecDeque::from([b_tx])),
            ],
            cursor: 0,
        };
        // A holds 2 (over its share of 1) and has a waiter; B holds none and waits.
        st.pools[1].total = 0;
        st.max = 2;
        st.used = 2;
        st.pools[0].total = 2;
        assert!(st.should_yield(0));
        drop(b_rx); // the starved waiter is cancelled between the check and the hand-off
        st.yield_unit(0);
        assert!(
            matches!(a_rx.try_recv(), Ok(Grant::Slot)),
            "unit must go back to the releaser's waiter"
        );
        assert_eq!((st.used, st.pools[0].total), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_of_another_pool_do_not_block_budget() {
        let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(a.checkout(W).await.unwrap());
        }
        for c in held {
            c.release();
        }
        assert_eq!(a.stats().idle, 4);
        let start = tokio::time::Instant::now();
        // A holds 4, share is 2 once B has demand: B evicts from A until A is at its share.
        let b1 = b.checkout(W).await.unwrap();
        let b2 = b.checkout(W).await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(fake.drops.load(SeqCst), 2);
        assert_eq!((a.stats().idle, b.stats().active), (2, 2));
        // A is now at its share: B's third checkout waits for A's idle connections to expire.
        let p = b.clone();
        let third = tokio::spawn(async move { p.checkout(Duration::from_secs(120)).await });
        yield_now().await;
        assert!(!third.is_finished());
        assert_eq!(a.stats().idle, 2);
        let b3 = third.await.unwrap().unwrap();
        assert!(start.elapsed() >= Duration::from_secs(60));
        assert_eq!(fake.drops.load(SeqCst), 4);
        drop((b1, b2, b3));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_share_is_not_evicted() {
        let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let a1 = a.checkout(W).await.unwrap();
        let a2 = a.checkout(W).await.unwrap();
        a1.release();
        a2.release();
        let _b1 = b.checkout(W).await.unwrap();
        let _b2 = b.checkout(W).await.unwrap();
        let p = b.clone();
        let waiter = tokio::spawn(async move { p.checkout(Duration::from_secs(120)).await });
        yield_now().await;
        // A's two idle connections are its share (4 / 2): they are not evicted.
        assert_eq!((a.stats().idle, fake.drops.load(SeqCst)), (2, 0));
        assert!(!waiter.is_finished());
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(fake.drops.load(SeqCst), 2);
        assert!(waiter.await.unwrap().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn light_tenant_keeps_its_connection_under_contention() {
        let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let all = [a.clone(), b.clone()];
        a.checkout(W).await.unwrap().release();
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (b, stop, served, all) = (b.clone(), stop.clone(), served.clone(), all.clone());
            tasks.push(tokio::spawn(async move {
                while !stop.load(SeqCst) {
                    let c = b.checkout(W).await.expect("b is served");
                    let sum: usize = all.iter().map(|p| p.stats().active).sum();
                    assert!(sum <= 4);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    c.release();
                    served.fetch_add(1, SeqCst);
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await; // warm-up
        let a_drops = fake.a_drops.load(SeqCst);
        let b_before = served.load(SeqCst);
        for _ in 0..50 {
            let t = tokio::time::Instant::now();
            let c = a.checkout(W).await.unwrap();
            assert_eq!(t.elapsed(), Duration::ZERO, "a must not queue behind b");
            c.release();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            fake.a_drops.load(SeqCst),
            a_drops,
            "a's connection was closed"
        );
        assert!(served.load(SeqCst) > b_before + 100, "b keeps being served");
        stop.store(true, SeqCst);
        for t in tasks {
            t.await.unwrap();
        }
        assert_books(&fake, &a);
    }

    #[tokio::test(start_paused = true)]
    async fn busy_pool_yields_budget_on_release() {
        let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let all = [a.clone(), b.clone()];
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(a.checkout(W).await.unwrap());
        }
        let mut tasks = Vec::new();
        for _ in 0..4 {
            tasks.push(churn(&a, &all, 4, 25));
        }
        for _ in 0..4 {
            tasks.push(churn(&b, &all, 4, 25));
        }
        yield_now().await;
        assert_eq!((a.stats().waiting, b.stats().waiting), (4, 4));
        for c in held {
            c.release(); // release() only, never discard()
        }
        // Fair share is 4 / 2 = 2 each, both pools having demand.
        assert_eq!((a.stats().active, b.stats().active), (2, 2));
        for t in tasks {
            t.await.unwrap();
        }
        assert_books(&fake, &a);
    }

    #[tokio::test(start_paused = true)]
    async fn fair_share_with_three_pools() {
        let (reg, fake) = setup(&[("a", 6), ("b", 6), ("c", 6)], 6);
        let all: Vec<_> = ["a", "b", "c"]
            .iter()
            .map(|n| reg.pool(&key(n)).unwrap())
            .collect();
        let mut held = Vec::new();
        for _ in 0..6 {
            held.push(all[0].checkout(W).await.unwrap());
        }
        let mut tasks = Vec::new();
        for p in &all {
            for _ in 0..4 {
                tasks.push(churn(p, &all, 6, 20));
            }
        }
        yield_now().await;
        for c in held {
            c.release();
        }
        for p in &all {
            assert_eq!(p.stats().active, 2);
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_books(&fake, &all[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_idle_budget_goes_to_waiting_pool() {
        let node = NodeConfig {
            server_idle_timeout: Duration::from_secs(1),
            ..NodeConfig::default()
        };
        let fake = Fake::default();
        let reg = Registry::new(&config(&[("a", 1), ("b", 1)], 1, node), fake.clone()).unwrap();
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let mut c = a.checkout(W).await.unwrap();
        let bw = spawn_checkout(&b);
        yield_now().await;
        // Park the connection as an already expired idle entry of a (no reaper has run for it).
        let entry = c.entry.take().unwrap();
        drop(c);
        tokio::time::advance(Duration::from_secs(1)).await;
        {
            let mut st = lock(&a.shared);
            st.pools[a.index].idle.push(entry);
        }
        let aw = spawn_checkout(&a);
        yield_now().await;
        // The unit freed by the expired entry goes to the pool that was already waiting, not to a.
        assert!(bw.is_finished(), "b was already waiting");
        assert!(bw.await.unwrap().is_ok());
        assert!(!aw.is_finished());
        aw.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn swapped_connection_is_closed_not_pooled() {
        let (reg, fake) = setup(&[("a", 2), ("b", 2)], 4);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let mut ca = a.checkout(W).await.unwrap();
        let mut cb = b.checkout(W).await.unwrap();
        std::mem::swap(&mut *ca, &mut *cb);
        ca.release();
        cb.release();
        assert_eq!(fake.drops.load(SeqCst), 2);
        assert_eq!(
            a.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        assert_eq!(
            b.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        assert_books(&fake, &a);
    }

    #[test]
    fn registry_rejects_unvalidated_config() {
        let mut cfg = config(&[("a", 1)], 1, NodeConfig::default());
        cfg.pools[0].upstream = "nope".into();
        assert!(Registry::new(&cfg, Fake::default()).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn slot_freed_by_yield_for_cancelled_waiter_returns_to_budget() {
        let (reg, fake) = setup(&[("a", 1), ("b", 1)], 1);
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let held = a.checkout(W).await.unwrap();
        let bw1 = spawn_checkout(&b);
        yield_now().await;
        held.release(); // yields: a closes, the unit is granted to bw1
        bw1.abort(); // never ran
        let _ = bw1.await;
        assert_eq!(a.stats().active + b.stats().active, 0);
        assert_books(&fake, &a);
        assert!(a.checkout(W).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn wait_deadline_bounds_the_connect() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let pool = reg.pool(&key("a")).unwrap();
        fake.delay_ms.store(10_000, SeqCst);
        let start = tokio::time::Instant::now();
        let r = pool.checkout(Duration::from_secs(1)).await;
        assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
        let e = start.elapsed();
        assert!(
            e >= Duration::from_secs(1) && e < Duration::from_millis(1100),
            "{e:?}"
        );
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
        assert_eq!(pool.books(), (0, 0));
        fake.delay_ms.store(0, SeqCst);
        assert!(pool.checkout(W).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn time_queued_counts_against_the_connect() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let pool = reg.pool(&key("a")).unwrap();
        let held = pool.checkout(W).await.unwrap();
        fake.delay_ms.store(600, SeqCst);
        let p = pool.clone();
        let start = tokio::time::Instant::now();
        let waiter = tokio::spawn(async move {
            let r = p.checkout(Duration::from_secs(1)).await;
            (r.is_err(), start.elapsed())
        });
        yield_now().await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        held.discard(); // slot granted at 600 ms, connect would end at 1200 ms
        let (timed_out, elapsed) = waiter.await.unwrap();
        assert!(timed_out);
        assert!(
            elapsed >= Duration::from_secs(1) && elapsed < Duration::from_millis(1100),
            "{elapsed:?}"
        );
        assert_eq!(pool.books(), (0, 0));
    }

    fn stats(idle: usize, active: usize, waiting: usize) -> PoolStats {
        PoolStats {
            idle,
            active,
            waiting,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unusable_idle_connection_is_skipped() {
        let (pool, fake) = one(2);
        let (a, b) = (
            pool.checkout(W).await.unwrap(),
            pool.checkout(W).await.unwrap(),
        );
        let (older, newest) = (a.id, b.id);
        a.release();
        b.release();
        fake.dead.lock().unwrap().push(newest); // the one reused first
        let c = pool.checkout(W).await.unwrap();
        assert_eq!(c.id, older);
        assert_eq!(pool.stats(), stats(0, 1, 0));
        assert_eq!((fake.opens.load(SeqCst), fake.drops.load(SeqCst)), (2, 1));
        assert_eq!(fake.closes.load(SeqCst), 0, "a dead one is just dropped");
        assert_books(&fake, &pool);
    }

    #[tokio::test(start_paused = true)]
    async fn all_idle_unusable_opens_a_new_one() {
        // The budget is full of dead connections: it must come back before the new one is opened.
        let (reg, fake) = setup(&[("a", 2)], 2);
        let pool = reg.pool(&key("a")).unwrap();
        let (a, b) = (
            pool.checkout(W).await.unwrap(),
            pool.checkout(W).await.unwrap(),
        );
        fake.dead.lock().unwrap().extend([a.id, b.id]);
        a.release();
        b.release();
        let start = tokio::time::Instant::now();
        let c = pool.checkout(W).await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(c.id, 2);
        assert_eq!(pool.stats(), stats(0, 1, 0));
        assert_eq!(fake.drops.load(SeqCst), 2);
        assert_books(&fake, &pool);
    }

    /// Opening the replacement of a dead connection is bound by the checkout's one deadline.
    #[tokio::test(start_paused = true)]
    async fn replacing_an_unusable_connection_keeps_the_deadline() {
        let (pool, fake) = one(1);
        let c = pool.checkout(W).await.unwrap();
        fake.dead.lock().unwrap().push(c.id);
        c.release();
        fake.delay_ms.store(10_000, SeqCst);
        let start = tokio::time::Instant::now();
        let r = pool.checkout(Duration::from_secs(1)).await;
        assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
        assert!(start.elapsed() < Duration::from_millis(1100));
        assert_eq!(pool.books(), (0, 0));
    }

    /// The unit of a dead connection goes through the normal round-robin: a pool already waiting gets it first.
    #[tokio::test(start_paused = true)]
    async fn unit_of_an_unusable_connection_goes_to_a_waiting_pool() {
        let (reg, fake) = setup(&[("a", 1), ("b", 1), ("c", 1)], 2);
        let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
        let idle = a.checkout(W).await.unwrap();
        fake.dead.lock().unwrap().push(idle.id);
        let held = b.checkout(W).await.unwrap();
        idle.release();
        // Two units, three pools: the share is 0 and c, holding nothing, may take a's idle connection. Keep a's
        // connection out of its reach while c queues, as if a had just taken it from its idle list.
        let entry = lock(&a.shared).pools[a.index].idle.pop().unwrap();
        let cw = spawn_checkout(&c);
        yield_now().await;
        assert_eq!(c.stats().waiting, 1);
        lock(&a.shared).pools[a.index].idle.push(entry);
        let aw = spawn_checkout(&a);
        yield_now().await;
        yield_now().await;
        assert!(cw.is_finished() && !aw.is_finished());
        drop(cw.await.unwrap().unwrap());
        drop(aw.await.unwrap().unwrap());
        held.discard();
        assert_books(&fake, &a);
    }

    /// Four pools on a budget of 8. A's five connections are all idle and B holds the other three. X, holding nothing,
    /// queues once and D twice: the unit X is owed and both that D is owed come from A at once.
    #[tokio::test(start_paused = true)]
    async fn waiter_below_share_evicts_as_many_as_it_needs() {
        let (reg, fake) = setup(&[("a", 8), ("b", 8), ("x", 1), ("d", 8)], 8);
        let [a, b, x, d] = ["a", "b", "x", "d"].map(|n| reg.pool(&key(n)).unwrap());
        let (mut a_conns, mut b_conns) = (Vec::new(), Vec::new());
        for _ in 0..5 {
            a_conns.push(a.checkout(W).await.unwrap());
        }
        for _ in 0..3 {
            b_conns.push(b.checkout(W).await.unwrap());
        }
        for c in a_conns {
            c.release();
        }
        let start = tokio::time::Instant::now();
        let xw = spawn_checkout(&x);
        let (d1, d2) = (spawn_checkout(&d), spawn_checkout(&d));
        let served = async {
            (
                xw.await.unwrap().unwrap(),
                d1.await.unwrap().unwrap(),
                d2.await.unwrap().unwrap(),
            )
        };
        let _held = tokio::time::timeout(Duration::from_secs(1), served)
            .await
            .expect("idle connections over the share must not keep anyone waiting");
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(a.stats(), stats(2, 0, 0), "a keeps its share");
        assert_eq!((b.stats().active, x.stats().active), (3, 1));
        assert_eq!(d.stats(), stats(0, 2, 0));
        assert_eq!(fake.closes.load(SeqCst), 3, "evicted politely");
        assert_books(&fake, &a);
    }

    /// A freed unit goes to a waiter of a pool below its share before one of a pool already at it, wherever the
    /// round-robin stands.
    #[tokio::test(start_paused = true)]
    async fn a_freed_unit_goes_to_the_pool_below_its_share_first() {
        let (reg, fake) = setup(&[("a", 6), ("b", 6), ("c", 6)], 6);
        let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
        let mut held = Vec::new();
        for pool in [&a, &b, &c] {
            for _ in 0..2 {
                held.push(pool.checkout(W).await.unwrap());
            }
        }
        // The last unit went to c, so a is next in the round-robin.
        let aw = spawn_checkout(&a);
        yield_now().await;
        let cw = spawn_checkout(&c);
        yield_now().await;
        held.pop().unwrap().discard(); // c is left with one, its share being two
        yield_now().await;
        assert!(cw.is_finished() && !aw.is_finished());
        assert_eq!((a.stats().active, c.stats().active), (2, 2));
        aw.abort();
        let _ = aw.await;
        drop((cw.await.unwrap().unwrap(), held));
        assert_books(&fake, &a);
    }

    /// Several waiters of one pool, queued while it was not entitled to more, are all served in one pass when it
    /// becomes entitled, and the pass stops at the giver's share.
    #[tokio::test(start_paused = true)]
    async fn one_pass_serves_every_entitled_waiter_and_stops_at_the_share() {
        let pool = |total, idle: usize, waiters| PoolState::<usize> {
            size: 8,
            total,
            idle: (0..idle)
                .map(|conn| Entry {
                    conn,
                    created: Instant::now(),
                    released: Instant::now(),
                    server: Arc::new(stats::Server::new(0, Instant::now())),
                })
                .collect(),
            waiters,
            reaper: false,
        };
        let (txs, mut rxs): (VecDeque<_>, Vec<_>) = (0..6).map(|_| oneshot::channel()).unzip();
        let mut st = UpstreamState {
            max: 8,
            used: 8,
            pools: vec![pool(8, 8, VecDeque::new()), pool(0, 0, txs)],
            cursor: 0,
        };
        let evicted = st.rebalance();
        // Oldest first; four of the six waiters are within the share of 8 / 2.
        let ids: Vec<_> = evicted.iter().map(|e| e.conn).collect();
        assert_eq!(ids, [0, 1, 2, 3]);
        assert_eq!((st.used, st.pools[0].total, st.pools[1].total), (8, 4, 4));
        let granted = rxs.iter_mut().filter_map(|rx| rx.try_recv().ok()).count();
        assert_eq!(granted, 4);
        assert!(st.rebalance().is_empty(), "stable");
    }

    #[tokio::test(start_paused = true)]
    async fn healthy_connections_are_closed_politely_and_broken_ones_dropped() {
        let node = NodeConfig {
            server_lifetime: Duration::from_secs(100),
            ..NodeConfig::default()
        };
        let fake = Fake::default();
        let reg = Registry::new(&config(&[("a", 1), ("b", 1)], 1, node), fake.clone()).unwrap();
        let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
        let counts = || (fake.closes.load(SeqCst), fake.drops.load(SeqCst));

        a.checkout(W).await.unwrap().release();
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(counts(), (1, 1), "idle timeout");
        let c = a.checkout(W).await.unwrap();
        tokio::time::sleep(Duration::from_secs(101)).await;
        c.release();
        assert_eq!(counts(), (2, 2), "lifetime");
        a.checkout(W).await.unwrap().release();
        let c = b.checkout(W).await.unwrap();
        assert_eq!(counts(), (3, 3), "eviction");
        let aw = spawn_checkout(&a);
        yield_now().await;
        c.release();
        assert_eq!(counts(), (4, 4), "surplus");
        aw.await.unwrap().unwrap().discard();
        assert_eq!(counts(), (4, 5), "discarded");
    }
}
