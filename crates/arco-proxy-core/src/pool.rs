//! Connection pools: one per (database, user), a wait queue per pool, and one connection budget per upstream that
//! the pools of that upstream share fairly.
//!
//! The module is generic over the connection type and does no network I/O: a [`Connector`] opens connections.
//! All bookkeeping of one upstream (its budget and the state of all its pools) lives behind a single mutex, which
//! is never held across an await and never while a connection is dropped or opened.
//!
//! Hand-off to waiters goes through one-shot channels. If the waiting future is dropped (client gone, timeout), the
//! [`Waiting`] guard takes back whatever was sent to it and returns it, so no slot, budget unit or connection leaks.
//!
//! # Changes while the proxy runs
//!
//! [`Registry::apply`] puts another configuration in force, one pool at a time. What a pool is at the moment is its
//! [`Setup`], replaced as a whole while the books of its upstream are locked. A setup has an epoch, and so does each
//! connection: when the password or the target changes the epoch does, and a connection of an earlier one is closed
//! instead of being given to anyone, be it idle, on its way to a waiter, just opened, or returned at the end of its
//! transaction. Its budget unit is counted until then.
//!
//! A pool that moves to another upstream takes a new [`Seat`] in the books of that one, with its queue. The old seat
//! stays until the last connection opened from it is closed, so each unit goes back to the budget it was taken from.
//! Until then `pool_size` counts for each of the two.
//!
//! An apply touches only the pools that change, and settles the books of each upstream concerned once, at the end. No
//! pool holds the configuration, which has the passwords of all: it knows its own settings, its target, and the
//! [`ServerSettings`] that all pools share.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::auth::ScramVerifier;
use crate::config::{
    Config, ConfigDiff, ConfigError, NodeConfig, PoolChange, PoolConfig, PoolKey, Upstream,
};
use crate::log::{self, Level, Value};
use crate::secret::Secret;
use crate::server::{IN_HOT_STANDBY, ServerError};
use crate::stats::{self, UpstreamSnapshot};

/// The settings of the node that concern server connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSettings {
    pub idle_timeout: Duration,
    pub lifetime: Duration,
    pub connect_timeout: Duration,
    /// Of connections opened from now on.
    pub prepared_cache_size: usize,
}

impl From<&NodeConfig> for ServerSettings {
    fn from(node: &NodeConfig) -> Self {
        Self {
            idle_timeout: node.server_idle_timeout,
            lifetime: node.server_lifetime,
            connect_timeout: node.connect_timeout,
            prepared_cache_size: node.prepared_cache_size,
        }
    }
}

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

    /// Closes a healthy connection the pool no longer wants (expired, superseded or given up to another pool). Must
    /// not wait. A discarded connection is just dropped.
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

    /// Opens a connection for `pool` to `upstream`. The caller passes what is in force at that moment, except that
    /// `upstream_max` can be an earlier one: an implementation keeps no configuration of its own.
    fn connect(
        &self,
        upstream: &Upstream,
        pool: &PoolConfig,
        settings: ServerSettings,
    ) -> impl Future<Output = Result<Self::Conn, ServerError>> + Send;
}

#[derive(Debug)]
pub enum CheckoutError {
    WaitTimeout,
    Connect(ServerError),
    /// The pool was removed from the configuration.
    Removed,
    /// The proxy is shutting down. The pool knows nothing of that: it is for a caller that stops waiting because of it.
    ShuttingDown,
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WaitTimeout => f.write_str("timed out waiting for a server connection"),
            Self::Connect(e) => write!(f, "{e}"),
            Self::Removed => f.write_str("the pool was removed"),
            Self::ShuttingDown => f.write_str("the proxy is shutting down"),
        }
    }
}

impl std::error::Error for CheckoutError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) => Some(e),
            Self::WaitTimeout | Self::Removed | Self::ShuttingDown => None,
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
    /// The pool's epoch it was opened in.
    epoch: u64,
    /// [`Setup::target`] when it was opened.
    target: u64,
    /// What snapshots show of it: listed in [`Pool::servers`] until this is dropped.
    server: Arc<stats::Server>,
}

/// A pool's place in the books of an upstream. A connection or slot keeps the one it was counted in.
struct Seat<T> {
    upstream: Shared<T>,
    id: u64,
}

impl<T> Clone for Seat<T> {
    fn clone(&self) -> Self {
        Self {
            upstream: self.upstream.clone(),
            id: self.id,
        }
    }
}

impl<T> PartialEq for Seat<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.upstream, &other.upstream) && self.id == other.id
    }
}

/// What a waiter is given: a ready connection, or permission to open one (slot and budget unit already counted), and
/// where it is counted.
enum Grant<T> {
    Conn(Entry<T>, Seat<T>),
    Slot(Seat<T>),
}

/// All that a pool has open, in whatever books it is counted, and whether it is paused. Kept for [`Pool::pause`].
#[derive(Clone, Copy, Default)]
struct Load {
    /// Idle + checked out + being opened.
    units: usize,
    paused: bool,
}

/// A checkout in the queue.
struct Waiter<T> {
    /// The checkout's, from [`Pool::tickets`].
    ticket: u64,
    tx: oneshot::Sender<Grant<T>>,
}

struct PoolState<T> {
    /// The seat's. Ascending in [`UpstreamState::pools`].
    id: u64,
    size: usize,
    /// Idle + checked out + being opened, of this seat.
    total: usize,
    /// Oldest first; reuse pops the newest (LIFO) so surplus connections age out. All of the present epoch.
    idle: Vec<Entry<T>>,
    /// By ascending ticket, so in the order the checkouts began.
    waiters: VecDeque<Waiter<T>>,
    reaper: bool,
    epoch: u64,
    /// Nobody is served and nothing is kept idle.
    paused: bool,
    /// The pool was removed or has its place elsewhere: nothing is given out or kept, and the seat goes with its last
    /// connection.
    closed: bool,
    load: Arc<watch::Sender<Load>>,
}

impl<T> PoolState<T> {
    fn new(size: usize, epoch: u64, load: Arc<watch::Sender<Load>>) -> Self {
        let paused = load.borrow().paused;
        Self {
            id: 0,
            size,
            total: 0,
            idle: Vec::new(),
            waiters: VecDeque::new(),
            reaper: false,
            epoch,
            paused,
            closed: false,
            load,
        }
    }

    /// Whether one more connection may be opened, as far as the pool itself is concerned.
    fn has_room(&self) -> bool {
        !self.paused && !self.closed && self.total < self.size
    }
}

struct UpstreamState<T> {
    /// Itself, for the seats it hands out.
    me: Weak<Mutex<Self>>,
    max: usize,
    /// Can be above `max` after that was lowered, until enough connections are returned.
    used: usize,
    pools: Vec<PoolState<T>>,
    next_id: u64,
    /// Round-robin position: the pool after the one that last received budget is served first.
    cursor: usize,
}

impl<T> UpstreamState<T> {
    fn new(max: usize) -> Shared<T> {
        Arc::new_cyclic(|me| {
            Mutex::new(Self {
                me: me.clone(),
                max,
                used: 0,
                pools: Vec::new(),
                next_id: 0,
                cursor: 0,
            })
        })
    }

    /// Adds a pool and returns its seat.
    fn join(&mut self, mut pool: PoolState<T>) -> Seat<T> {
        pool.id = self.next_id;
        self.next_id += 1;
        self.pools.push(pool);
        self.seat(self.pools.len() - 1)
    }

    fn seat(&self, pool: usize) -> Seat<T> {
        Seat {
            upstream: self.me.upgrade().expect("locked through an Arc"),
            id: self.pools[pool].id,
        }
    }

    /// Where the pool of seat `id` is in `pools`. Good only until the lock is released.
    fn find(&self, id: u64) -> Option<usize> {
        self.pools.binary_search_by_key(&id, |p| p.id).ok()
    }

    /// [`Self::find`] for a seat that something is counted in, which cannot have left.
    fn index(&self, id: u64) -> usize {
        self.find(id)
            .expect("a seat stays as long as anything is counted in it")
    }

    /// Forgets the seat at `pool` if it is closed and nothing is counted in it. Indexes shift: for the end of an
    /// operation. For many at once there is [`Self::leave_all`].
    fn leave(&mut self, pool: usize) {
        if !self.pools[pool].closed || self.pools[pool].total > 0 {
            return;
        }
        self.pools.remove(pool);
        if self.cursor > pool {
            self.cursor -= 1;
        }
        if self.cursor >= self.pools.len() {
            self.cursor = 0;
        }
    }

    /// [`Self::leave`] for every seat, in one pass.
    fn leave_all(&mut self) {
        let stays = |p: &PoolState<T>| !p.closed || p.total > 0;
        let before = &self.pools[..self.cursor];
        self.cursor = before.iter().filter(|p| stays(p)).count();
        self.pools.retain(stays);
        if self.cursor >= self.pools.len() {
            self.cursor = 0;
        }
    }

    fn take_budget(&mut self, pool: usize) {
        let p = &mut self.pools[pool];
        p.total += 1;
        p.load.send_modify(|l| l.units += 1);
        self.used += 1;
        self.cursor = (pool + 1) % self.pools.len();
    }

    fn free_one(&mut self, pool: usize) {
        let p = &mut self.pools[pool];
        p.total -= 1;
        p.load.send_modify(|l| l.units -= 1);
        self.used -= 1;
    }

    fn has_live_waiter(&mut self, pool: usize) -> bool {
        let w = &mut self.pools[pool].waiters;
        while w.front().is_some_and(|w| w.tx.is_closed()) {
            w.pop_front();
        }
        !w.is_empty()
    }

    /// Queues a checkout in the place its ticket gives it: at the end, unless it had been served already.
    fn enqueue(&mut self, pool: usize, ticket: u64) -> oneshot::Receiver<Grant<T>> {
        let (tx, rx) = oneshot::channel();
        let waiters = &mut self.pools[pool].waiters;
        let at = waiters.partition_point(|w| w.ticket < ticket);
        waiters.insert(at, Waiter { ticket, tx });
        rx
    }

    /// Give a connection to the first live waiter of the pool (FIFO); hands it back if nobody is waiting.
    fn hand_conn(&mut self, pool: usize, mut entry: Entry<T>) -> Option<Entry<T>> {
        while let Some(Waiter { tx, .. }) = self.pools[pool].waiters.pop_front() {
            match tx.send(Grant::Conn(entry, self.seat(pool))) {
                Ok(()) => return None,
                Err(Grant::Conn(e, _)) => entry = e,
                Err(Grant::Slot(_)) => unreachable!("sent a connection"),
            }
        }
        Some(entry)
    }

    /// Share of the budget a pool may keep when others want units: `max / D`, D being the pools that hold a
    /// connection (idle, checked out or being opened) or have a live waiter. An idle connection keeps its pool's
    /// claim until it expires; the waiters of a paused pool make none. Can be 0 when there are more pools than units;
    /// "below share" then means holding fewer than one connection (see `cap`). Leftover units of an uneven split are
    /// nobody's to take.
    fn share(&mut self) -> usize {
        let mut d = 0;
        for p in 0..self.pools.len() {
            if self.pools[p].total > 0 || (!self.pools[p].paused && self.has_live_waiter(p)) {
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
                self.pools[p].has_room()
                    && self.pools[p].total < share.max(1)
                    && self.has_live_waiter(p)
            })
    }

    /// Of the pools above the share that have an idle connection, the one that holds most.
    fn giver(&self, share: usize) -> Option<usize> {
        (0..self.pools.len())
            .filter(|&p| !self.pools[p].idle.is_empty() && self.pools[p].total > share)
            .max_by_key(|&p| self.pools[p].total)
    }

    /// Takes the oldest idle connection of a pool out of the books, for the caller to close outside the lock.
    fn evict(&mut self, pool: usize) -> Entry<T> {
        let entry = self.pools[pool].idle.remove(0);
        self.free_one(pool);
        entry
    }

    /// [`Self::evict`] for all of them.
    fn evict_all(&mut self, pool: usize) -> Vec<Entry<T>> {
        let idle = std::mem::take(&mut self.pools[pool].idle);
        for _ in &idle {
            self.free_one(pool);
        }
        idle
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
            let Some(from) = self.giver(share) else {
                return evicted;
            };
            evicted.push(self.evict(from));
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

    /// Brings the books to limits that have just changed: idle connections beyond a `pool_size` or `upstream_max` are
    /// taken out, for the caller to close, and what there is room for now is given to waiters. Connections in use
    /// follow as they are returned (see [`Self::is_unwanted`]). The seats of pools that left and have nothing open are
    /// forgotten.
    fn settle(&mut self) -> Vec<Entry<T>> {
        self.leave_all();
        let mut evicted = Vec::new();
        for p in 0..self.pools.len() {
            while self.pools[p].total > self.pools[p].size && !self.pools[p].idle.is_empty() {
                evicted.push(self.evict(p));
            }
        }
        while self.used > self.max {
            let share = self.share();
            let Some(from) = self.giver(share) else {
                break;
            };
            evicted.push(self.evict(from));
        }
        evicted.extend(self.redistribute());
        evicted
    }

    /// Whether a connection opened in `epoch` and returned to `pool` now is to be closed, whoever waits for one.
    fn is_unwanted(&mut self, pool: usize, epoch: u64) -> bool {
        let p = &self.pools[pool];
        p.epoch != epoch
            || p.closed
            || p.paused
            || p.total > p.size
            // Some pool is above the share as long as more is used than there is.
            || (self.used > self.max && self.pools[pool].total > self.share())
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
                    || !self.pools[p].has_room()
                    || cap.is_some_and(|c| self.pools[p].total >= c)
                {
                    continue;
                }
                while self.has_live_waiter(p) {
                    let first = self.pools[p].waiters.pop_front().expect("live waiter");
                    if first.tx.send(Grant::Slot(self.seat(p))).is_ok() {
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

/// The configuration in force, its pools and the budget of each upstream. [`Self::apply`] puts another in force.
pub struct Registry<C: Connector> {
    connector: Arc<C>,
    /// Shared with the pools.
    settings: Arc<watch::Sender<ServerSettings>>,
    current: RwLock<Arc<Current<C>>>,
    /// Held by the one apply that may be at work.
    applying: tokio::sync::Mutex<()>,
}

struct Current<C: Connector> {
    config: Arc<Config>,
    pools: BTreeMap<PoolKey, Arc<Pool<C>>>,
    upstreams: BTreeMap<String, Place<C::Conn>>,
    /// Removed pools, each alive as long as one of its clients is.
    former_pools: Vec<Weak<Pool<C>>>,
    /// Removed upstreams, each alive as long as a connection is counted in it: if the name comes back meanwhile, so
    /// does what is open.
    former_upstreams: BTreeMap<String, Weak<Mutex<UpstreamState<C::Conn>>>>,
}

/// An upstream, for the pools that point at it.
struct Place<T> {
    books: Shared<T>,
    /// Where it is. Replaced only when that changes, so its `upstream_max` may be out of date: the books have the one in
    /// force.
    target: Arc<Upstream>,
}

impl<T> Clone for Place<T> {
    fn clone(&self) -> Self {
        Self {
            books: self.books.clone(),
            target: self.target.clone(),
        }
    }
}

impl<T> Place<T> {
    fn new(upstream: &Upstream) -> Self {
        Self {
            books: UpstreamState::new(upstream.upstream_max),
            target: Arc::new(upstream.clone()),
        }
    }
}

/// The books that an apply changed and has to settle, each once.
struct Unsettled<T>(HashMap<*const Mutex<UpstreamState<T>>, Shared<T>>);

impl<T> Unsettled<T> {
    fn add(&mut self, books: &Shared<T>) {
        let entry = self.0.entry(Arc::as_ptr(books));
        entry.or_insert_with(|| books.clone());
    }
}

pub(crate) const DERIVING_FAILED: &str = "deriving the SCRAM verifiers failed";

type Verifiers = HashMap<PoolKey, Arc<ScramVerifier>>;

/// Derives the SCRAM verifiers of the pools `wanted` picks (4096 PBKDF2 rounds each).
fn derive_verifiers(config: &Config, wanted: impl Fn(&PoolKey) -> bool) -> Verifiers {
    let pools = config.pools.iter().filter(|p| wanted(&p.key));
    pools
        .map(|p| {
            let verifier = ScramVerifier::from_password(&p.password);
            (p.key.clone(), Arc::new(verifier))
        })
        .collect()
}

impl<C: Connector> Registry<C> {
    /// Builds the pools after validating `config`. Nothing is opened until a checkout asks for it. Derives the pools'
    /// SCRAM verifiers, so with many pools it belongs on a blocking thread.
    pub fn new(config: &Config, connector: C) -> Result<Self, ConfigError> {
        config.validate()?;
        let config = Arc::new(config.clone());
        let connector = Arc::new(connector);
        let settings = Arc::new(watch::Sender::new(ServerSettings::from(&config.node)));
        let verifiers = derive_verifiers(&config, |_| true);
        let upstreams: BTreeMap<_, _> = config
            .upstreams
            .iter()
            .map(|(name, u)| (name.clone(), Place::new(u)))
            .collect();
        let pools = config
            .pools
            .iter()
            .map(|p| {
                let counters = Arc::new(stats::Pool::new(p.key.clone()));
                let verifier = verifiers[&p.key].clone();
                let place = &upstreams[&p.upstream];
                let pool = Pool::new(
                    &connector,
                    &settings,
                    p,
                    verifier,
                    place,
                    counters,
                    Vec::new(),
                );
                (p.key.clone(), pool)
            })
            .collect();
        Ok(Self {
            connector,
            settings,
            current: RwLock::new(Arc::new(Current {
                config,
                pools,
                upstreams,
                former_pools: Vec::new(),
                former_upstreams: BTreeMap::new(),
            })),
            applying: tokio::sync::Mutex::default(),
        })
    }

    fn current(&self) -> Arc<Current<C>> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The configuration in force.
    pub fn config(&self) -> Arc<Config> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.config.clone()
    }

    pub fn pool(&self, key: &PoolKey) -> Option<Arc<Pool<C>>> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.pools.get(key).filter(|p| !p.is_retired()).cloned()
    }

    /// Every pool, by key; then those removed that still have clients. A key can be in both parts: the two then have
    /// the same counters.
    pub(crate) fn pools(&self) -> Vec<Arc<Pool<C>>> {
        let current = self.current();
        let former = current.former_pools.iter().filter_map(Weak::upgrade);
        current.pools.values().cloned().chain(former).collect()
    }

    /// The budget of every upstream, by name.
    pub(crate) fn upstreams(&self) -> Vec<UpstreamSnapshot> {
        self.current()
            .upstreams
            .iter()
            .map(|(name, place)| {
                let (servers, upstream_max) = {
                    let st = lock(&place.books);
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

    /// Puts `new` in force without cutting a transaction:
    ///
    /// - A pool that is new can be logged in to; one that is gone is retired (see [`Pool::retire`]).
    /// - A pool whose password or target changed serves everyone from now on with new connections, and asks for the new
    ///   password at once. Connections in use are closed when they are returned.
    /// - Connections beyond a smaller `pool_size` or `upstream_max` are closed as they are returned, idle ones now;
    ///   room made by a larger one goes to waiters now.
    /// - The settings of the node are read each time they are needed. `prepared_cache_size` is needed when a connection
    ///   is opened: those that are open keep theirs.
    /// - A pool that did not change is not touched, except that it takes its part in the budget as that is shared anew.
    ///
    /// What `diff.restart_required` names stays as it is, in [`Self::config`] too. A `new` that is not valid is
    /// refused and changes nothing. Applies run one after the other: if another came in since `diff` was taken, what is
    /// applied is the difference from the configuration then in force. Dropping the future before it is done changes
    /// nothing either.
    pub async fn apply(&self, new: Arc<Config>, diff: &ConfigDiff) -> Result<(), ConfigError> {
        let _one = self.applying.lock().await;
        new.validate()?;
        let running = self.config();
        let fresh = running.diff(&new);
        let diff = if fresh == *diff { diff } else { &fresh };
        let config = new.keeping(&running, &diff.restart_required);

        let changed: HashMap<PoolKey, PoolChange> = diff.changed.iter().cloned().collect();
        let mut asked: HashSet<PoolKey> = diff.added.iter().cloned().collect();
        asked.extend(
            changed
                .iter()
                .filter(|(_, c)| c.password)
                .map(|(k, _)| k.clone()),
        );
        let mut verifiers = Verifiers::new();
        if !asked.is_empty() {
            let config = config.clone();
            verifiers = tokio::task::spawn_blocking(move || {
                derive_verifiers(&config, |key| asked.contains(key))
            })
            .await
            .map_err(|_| ConfigError::Internal(DERIVING_FAILED))?;
        }
        // From here on nothing waits and nothing fails.
        self.put_in_force(config, diff, &changed, verifiers);
        Ok(())
    }

    /// Closes the idle connections of every pool. For the end of the process, when no client is left to return one.
    pub fn close_idle(&self) {
        for pool in self.pools() {
            let idle = pool.with_books(|st, i, _| st.evict_all(i));
            close_all::<C>(idle.into_iter().flatten());
        }
    }

    fn put_in_force(
        &self,
        config: Arc<Config>,
        diff: &ConfigDiff,
        changed: &HashMap<PoolKey, PoolChange>,
        mut verifiers: Verifiers,
    ) {
        let old = self.current();
        let settings = ServerSettings::from(&config.node);
        // Wakes the reapers.
        self.settings
            .send_if_modified(|s| std::mem::replace(s, settings) != settings);
        let mut unsettled = Unsettled(HashMap::new());

        let mut former_pools = old.former_pools.clone();
        for key in &diff.removed {
            if let Some(pool) = old.pools.get(key) {
                if let Some(books) = pool.withdraw() {
                    unsettled.add(&books);
                }
                former_pools.push(Arc::downgrade(pool));
            }
        }
        former_pools.retain(|p| p.strong_count() > 0);

        let mut upstreams = BTreeMap::new();
        for (name, upstream) in &config.upstreams {
            let place = match old.upstreams.get(name) {
                Some(known) if known.target.target() == upstream.target() => known.clone(),
                Some(known) => Place {
                    books: known.books.clone(),
                    target: Arc::new(upstream.clone()),
                },
                None => {
                    let mut place = Place::new(upstream);
                    let former = old.former_upstreams.get(name);
                    if let Some(books) = former.and_then(Weak::upgrade) {
                        place.books = books;
                    }
                    place
                }
            };
            let max = std::mem::replace(&mut lock(&place.books).max, upstream.upstream_max);
            if max != upstream.upstream_max {
                unsettled.add(&place.books);
            }
            upstreams.insert(name.clone(), place);
        }

        // Of the pools that come back, those they were before.
        let added: HashSet<&PoolKey> = diff.added.iter().collect();
        let mut predecessors: HashMap<PoolKey, Vec<Arc<Pool<C>>>> = HashMap::new();
        if !added.is_empty() {
            for pool in former_pools.iter().filter_map(Weak::upgrade) {
                if added.contains(&pool.key) {
                    let key = pool.key.clone();
                    predecessors.entry(key).or_default().push(pool);
                }
            }
        }

        let mut pools = BTreeMap::new();
        for p in &config.pools {
            let place = &upstreams[&p.upstream];
            let pool = match (old.pools.get(&p.key), changed.get(&p.key)) {
                (Some(pool), None) => pool.clone(),
                (Some(pool), Some(change)) => {
                    let verifier = verifiers.remove(&p.key);
                    pool.reconfigure(p, verifier, place, *change, &mut unsettled);
                    pool.clone()
                }
                (None, _) => {
                    let verifier = verifiers.remove(&p.key);
                    let verifier = verifier.expect("a pool that is new has a verifier");
                    let former = predecessors.remove(&p.key).unwrap_or_default();
                    // A pool of this name that still has clients goes on in the same counters, so that a `_total` of
                    // this name never goes back.
                    let counters = former.first().map(|f| f.counters.clone());
                    let counters =
                        counters.unwrap_or_else(|| Arc::new(stats::Pool::new(p.key.clone())));
                    let former = former.iter().map(|f| f.load.clone()).collect();
                    Pool::new(
                        &self.connector,
                        &self.settings,
                        p,
                        verifier,
                        place,
                        counters,
                        former,
                    )
                }
            };
            pools.insert(p.key.clone(), pool);
        }

        for books in unsettled.0.values() {
            let closing = lock(books).settle();
            close_all::<C>(closing);
        }

        let mut former_upstreams = old.former_upstreams.clone();
        former_upstreams.extend(
            old.upstreams
                .iter()
                .map(|(name, place)| (name.clone(), Arc::downgrade(&place.books))),
        );
        former_upstreams.retain(|name, u| u.strong_count() > 0 && !upstreams.contains_key(name));

        let new = Arc::new(Current {
            config,
            pools,
            upstreams,
            former_pools,
            former_upstreams,
        });
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = new;

        for key in &diff.added {
            log::event(Level::Info, "pool_added", &pool_fields(key));
        }
        for (key, change) in &diff.changed {
            let [database, user] = pool_fields(key);
            let kinds = [
                ("size", Value::Bool(change.size)),
                ("password", Value::Bool(change.password)),
                ("target", Value::Bool(change.target)),
            ];
            let [size, password, target] = kinds;
            let fields = [database, user, size, password, target];
            log::event(Level::Info, "pool_changed", &fields);
        }
    }

    /// Changes the configuration sessions read without validating it, so that a limit may be below its lower bound.
    /// Pools do not see it.
    #[cfg(test)]
    pub(crate) fn force_config(&self, change: impl FnOnce(&mut Config)) {
        let old = self.current();
        let mut config = Config::clone(&old.config);
        change(&mut config);
        *self.current.write().unwrap() = Arc::new(Current {
            config: Arc::new(config),
            pools: old.pools.clone(),
            upstreams: old.upstreams.clone(),
            former_pools: old.former_pools.clone(),
            former_upstreams: old.former_upstreams.clone(),
        });
    }
}

fn pool_fields(key: &PoolKey) -> [(&'static str, Value<'_>); 2] {
    [
        ("database", Value::Str(&key.database)),
        ("user", Value::Str(&key.user)),
    ]
}

/// What a pool is at the moment.
struct Setup<T> {
    /// Changes with whatever makes open connections unfit for the next client.
    epoch: u64,
    /// Changes with where the pool connects to, and not with its password: what a server reports is good for as long.
    target: u64,
    /// The pool was removed.
    retired: bool,
    seat: Seat<T>,
    /// What to connect to (see [`Place::target`]).
    upstream: Arc<Upstream>,
    /// Without the password once the pool is retired.
    pool: Arc<PoolConfig>,
    /// What a client's login is checked against, derived from the password of `pool`.
    verifier: Arc<ScramVerifier>,
}

/// What a server reported, to tell clients that log in.
struct ServerParams {
    /// [`Setup::target`] of the connection.
    target: u64,
    /// Of the connection: these are the values it was opened with.
    created_at: std::time::Instant,
    /// When [`IN_HOT_STANDBY`] was reported, which may be later and by another connection.
    standby_at: std::time::Instant,
    params: BTreeMap<String, String>,
}

pub struct Pool<C: Connector> {
    key: PoolKey,
    connector: Arc<C>,
    /// Replaced only with the lock of the seat's upstream held; read with or without it.
    setup: watch::Sender<Arc<Setup<C::Conn>>>,
    load: Arc<watch::Sender<Load>>,
    /// Those of the removed pools of the same name that had clients when this one was added.
    former: Vec<Arc<watch::Sender<Load>>>,
    settings: Arc<watch::Sender<ServerSettings>>,
    /// Numbers the checkouts in the order they begin.
    tickets: AtomicU64,
    counters: Arc<stats::Pool>,
    /// The open connections, idle or checked out. Locked only to add one and for snapshots.
    servers: Mutex<Vec<Weak<stats::Server>>>,
    /// From the most recently opened connection.
    server_params: Mutex<Option<ServerParams>>,
}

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

/// The receiving end of a queued checkout. Dropping it returns anything already sent to it.
struct Waiting<C: Connector> {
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

/// Closes healthy connections; never call it with the lock held.
fn close_all<C: Connector>(entries: impl IntoIterator<Item = Entry<C::Conn>>) {
    for e in entries {
        C::close(e.conn);
    }
}

/// How an attempt to open a connection ended.
enum Opened<C: Connector> {
    Conn(Checkout<C>),
    /// The pool changed since the attempt began: what it led to does not count, and the slot is left.
    Superseded(SlotGuard<C>),
}

impl<C: Connector> Pool<C> {
    fn new(
        connector: &Arc<C>,
        settings: &Arc<watch::Sender<ServerSettings>>,
        pool: &PoolConfig,
        verifier: Arc<ScramVerifier>,
        place: &Place<C::Conn>,
        counters: Arc<stats::Pool>,
        former: Vec<Arc<watch::Sender<Load>>>,
    ) -> Arc<Self> {
        let load = Arc::new(watch::Sender::new(Load::default()));
        let seat = lock(&place.books).join(PoolState::new(pool.pool_size, 0, load.clone()));
        let setup = Setup {
            epoch: 0,
            target: 0,
            retired: false,
            seat,
            upstream: place.target.clone(),
            pool: Arc::new(pool.clone()),
            verifier,
        };
        Arc::new(Self {
            key: pool.key.clone(),
            connector: connector.clone(),
            setup: watch::Sender::new(Arc::new(setup)),
            load,
            former,
            settings: settings.clone(),
            tickets: AtomicU64::new(0),
            counters,
            servers: Mutex::default(),
            server_params: Mutex::default(),
        })
    }

    pub fn key(&self) -> &PoolKey {
        &self.key
    }

    fn setup(&self) -> Arc<Setup<C::Conn>> {
        self.setup.borrow().clone()
    }

    fn settings(&self) -> ServerSettings {
        *self.settings.borrow()
    }

    /// The pool's settings as they are now; those of a removed pool have an empty password.
    pub fn config(&self) -> Arc<PoolConfig> {
        self.setup.borrow().pool.clone()
    }

    /// What a login is checked against now.
    pub(crate) fn verifier(&self) -> Arc<ScramVerifier> {
        self.setup.borrow().verifier.clone()
    }

    /// Whether the pool was removed: its clients are to be told and closed once they are outside a transaction.
    pub fn is_retired(&self) -> bool {
        self.setup.borrow().retired
    }

    /// Waits until [`Self::is_retired`]. Holds nothing of the pool, and is safe to drop at any time.
    pub(crate) fn until_retired(&self) -> impl Future<Output = ()> + Send + use<C> {
        let mut setup = self.setup.subscribe();
        async move {
            // An error means that the pool is gone, which its clients hold.
            let _ = setup.wait_for(|now| now.retired).await;
        }
    }

    pub fn is_paused(&self) -> bool {
        self.load.borrow().paused
    }

    /// Runs `f` on the books with the pool's present place in them. `None`: the pool is retired and has none.
    fn with_books<R>(
        &self,
        f: impl FnOnce(&mut UpstreamState<C::Conn>, usize, &Setup<C::Conn>) -> R,
    ) -> Option<R> {
        loop {
            let setup = self.setup();
            if setup.retired {
                return None;
            }
            let mut st = lock(&setup.seat.upstream);
            // If the seat was closed since `setup` was read, the next setup is already there: it came with the closing.
            if let Some(i) = st.find(setup.seat.id).filter(|&i| !st.pools[i].closed) {
                return Some(f(&mut st, i, &setup));
            }
        }
    }

    pub fn stats(&self) -> PoolStats {
        self.with_books(|st, i, _| {
            let p = &st.pools[i];
            PoolStats {
                idle: p.idle.len(),
                active: p.load.borrow().units - p.idle.len(),
                waiting: p.waiters.iter().filter(|w| !w.tx.is_closed()).count(),
            }
        })
        .unwrap_or_else(|| PoolStats {
            idle: 0,
            active: self.load.borrow().units,
            waiting: 0,
        })
    }

    /// The connections in use or being opened, and the idle ones: [`Self::stats`] without a walk through the queue.
    pub(crate) fn connections(&self) -> (usize, usize) {
        self.with_books(|st, i, _| {
            let p = &st.pools[i];
            (p.load.borrow().units - p.idle.len(), p.idle.len())
        })
        .unwrap_or_else(|| (self.load.borrow().units, 0))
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

    /// Records the parameters of a connection that was opened for `target` at `created_at` and that no client has used
    /// yet, unless those of a newer one are known. Later calls for the same connection do nothing: what changes on it
    /// from then on can be the doing of its clients. Only [`Self::note_standby`] can be told that apart.
    pub(crate) fn note_params(
        &self,
        target: u64,
        created_at: std::time::Instant,
        params: impl FnOnce() -> BTreeMap<String, String>,
    ) {
        let mut known = lock(&self.server_params);
        if known
            .as_ref()
            .is_some_and(|k| (k.target, k.created_at) >= (target, created_at))
        {
            return;
        }
        let mut new = ServerParams {
            target,
            created_at,
            standby_at: created_at,
            params: params(),
        };
        // An older connection may have reported a promotion since this one was opened.
        if let Some(k) = known
            .as_ref()
            .filter(|k| k.target == target && k.standby_at > created_at)
            && let Some(value) = k.params.get(IN_HOT_STANDBY)
        {
            new.standby_at = k.standby_at;
            new.params.insert(IN_HOT_STANDBY.into(), value.clone());
        }
        *known = Some(new);
    }

    /// Records that a connection opened for `target` reported `value` for [`IN_HOT_STANDBY`] at `at`, unless a later
    /// report is known. No client can set this parameter, so any connection speaks for the server.
    pub(crate) fn note_standby(&self, target: u64, at: std::time::Instant, value: &str) {
        let mut known = lock(&self.server_params);
        if let Some(k) = known
            .as_mut()
            .filter(|k| k.target == target && k.standby_at < at)
        {
            k.standby_at = at;
            k.params.insert(IN_HOT_STANDBY.into(), value.into());
        }
    }

    /// The parameters last recorded, if they are of the server the pool connects to now. Clients choose their quoting
    /// and encoding by them, and some whether to stay, before they send anything: values of another server would be
    /// corrected too late.
    pub(crate) fn cached_params(&self) -> Option<Vec<(String, String)>> {
        let target = self.setup.borrow().target;
        let known = lock(&self.server_params);
        let known = known.as_ref().filter(|k| k.target == target)?;
        let params = known.params.iter();
        Some(params.map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    /// Takes an idle connection, opens one if the pool and the upstream have room, or queues (FIFO). An idle
    /// connection that is no longer usable is closed and the checkout goes on as if it had not been there.
    ///
    /// `wait` is one deadline for the whole checkout: time queued for a slot or budget unit plus the connect
    /// (the spec binds a client waiting on a connection being opened to `query_wait_timeout`). On expiry the
    /// connect future is dropped, its slot and budget unit are returned and dispatched, and `WaitTimeout` is
    /// returned. Safe to drop at any await point.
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
                            C::close(e.conn);
                            step = self.queue_again(SlotGuard::new(self, seat), ticket);
                            continue;
                        }
                        Grant::Slot(seat) => SlotGuard::new(self, seat),
                    }
                }
            };
            match self.open(slot, deadline).await? {
                Opened::Conn(conn) => return Ok(conn),
                Opened::Superseded(slot) => step = self.queue_again(slot, ticket),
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
            return Ok(Opened::Superseded(slot));
        }
        let superseded = async {
            let _ = changes.wait_for(|s| s.epoch != setup.epoch).await;
        };
        let connector = &self.connector;
        let connect = connector.connect(&setup.upstream, &setup.pool, self.settings());
        let opened = tokio::select! {
            biased;
            _ = superseded => return Ok(Opened::Superseded(slot)),
            opened = tokio::time::timeout_at(deadline, connect) => opened,
        };
        let Ok(result) = opened else {
            // Given up here and not by `connect_timeout`, but the server did not answer: the client is told of the wait
            // only, so nobody else counts it.
            self.counters.server_connect_errors.inc();
            return Err(CheckoutError::WaitTimeout);
        };
        let now = Instant::now();
        let opened = result.map(|conn| Entry {
            server: self.opened(&conn, now),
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
                C::close(entry.conn);
                Ok(Opened::Superseded(slot))
            }
            Err(_) if !current => Ok(Opened::Superseded(slot)),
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

    /// Gives up `slot`, whose connection cannot be used because the pool changed, and queues again: ahead of
    /// those that began after this checkout.
    fn queue_again(&self, slot: SlotGuard<C>, ticket: u64) -> Step<C::Conn> {
        let queued = self.with_books(|st, i, _| {
            let rx = st.enqueue(i, ticket);
            (rx, st.redistribute())
        });
        // After queueing, so that a unit that goes back to this pool finds this checkout.
        drop(slot);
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

    /// Frees a slot and budget unit and offers the budget to waiting pools.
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
            drop(entry);
            self.free_slot(seat);
            return;
        }
        entry.server.has_statements(C::statements(&entry.conn));
        let lifetime = self.settings().lifetime;
        let mut closing = Vec::new();
        let mut start_reaper = false;
        {
            let mut st = lock(&seat.upstream);
            let i = st.index(seat.id);
            if entry.created + lifetime <= now || st.is_unwanted(i, entry.epoch) {
                st.free_one(i);
                closing.push(entry);
                closing.extend(st.redistribute());
                st.leave(i);
            } else if st.should_yield(i) {
                // Another pool is starved of budget: give this unit back instead of keeping it.
                st.yield_unit(i);
                closing.push(entry);
                closing.extend(st.rebalance());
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

    fn spawn_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(reap(weak, self.settings.subscribe()));
            }
            Err(_) => {
                self.with_books(|st, i, _| st.pools[i].reaper = false);
            }
        }
    }

    /// Closes expired idle connections. Returns when to look again, or `None` (and clears the reaper flag) when
    /// no idle connection is left.
    fn sweep(&self) -> Option<Instant> {
        let now = Instant::now();
        let settings = self.settings();
        let mut closing = Vec::new();
        let next = self.with_books(|st, i, _| {
            let mut keep = Vec::new();
            for e in std::mem::take(&mut st.pools[i].idle) {
                if is_expired(settings, &e, now) {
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
            let idle = st.pools[i].idle.iter();
            let next = idle.map(|e| expiry(settings, e)).min();
            if next.is_none() {
                st.pools[i].reaper = false;
            }
            next
        });
        close_all::<C>(closing);
        next.flatten()
    }

    /// Puts `pool` in force, which points at `place`, `change` being what differs from before. Called by one apply at a
    /// time, which settles the books this adds to `unsettled` when it is done with all pools.
    fn reconfigure(
        &self,
        pool: &PoolConfig,
        verifier: Option<Arc<ScramVerifier>>,
        place: &Place<C::Conn>,
        change: PoolChange,
        unsettled: &mut Unsettled<C::Conn>,
    ) {
        let old = self.setup();
        let moves = !Arc::ptr_eq(&old.seat.upstream, &place.books);
        let superseded = change.password || change.target || moves;
        let epoch = old.epoch + u64::from(superseded);
        let mut closing = Vec::new();
        {
            let mut st = lock(&old.seat.upstream);
            let Some(i) = st.find(old.seat.id).filter(|&i| !st.pools[i].closed) else {
                return; // retired by hand
            };
            if superseded {
                closing.extend(st.evict_all(i));
            }
            // The only place that locks the books of two upstreams, and by one apply at a time. Both stay locked until
            // the pool's setup says where it is.
            let mut there = moves.then(|| lock(&place.books));
            let seat = match &mut there {
                None => {
                    st.pools[i].size = pool.pool_size;
                    st.pools[i].epoch = epoch;
                    old.seat.clone()
                }
                Some(there) => {
                    let here = &mut st.pools[i];
                    here.closed = true;
                    let mut state = PoolState::new(pool.pool_size, epoch, self.load.clone());
                    state.waiters = std::mem::take(&mut here.waiters);
                    state.reaper = here.reaper;
                    there.join(state)
                }
            };
            self.setup.send_replace(Arc::new(Setup {
                epoch,
                target: old.target + u64::from(change.target || moves),
                retired: false,
                seat,
                upstream: place.target.clone(),
                pool: Arc::new(pool.clone()),
                verifier: verifier.unwrap_or_else(|| old.verifier.clone()),
            }));
        }
        close_all::<C>(closing);
        unsettled.add(&old.seat.upstream);
        unsettled.add(&place.books);
    }

    /// Stops serving: checkouts wait in the queue (and time out there as any), idle connections are closed, and so are
    /// the others when they are returned. Ends when no connection of this (database, user) is open, not even one being
    /// opened for a checkout from before, so that the upstream can be restarted or replaced; or when the pool is
    /// resumed meanwhile. If the pool was removed and added again, what its former self still has out counts. A pool that
    /// is removed serves nobody anyway: this then only waits for its connections. Does nothing until it is awaited; if
    /// it is dropped then, the pool stays paused.
    pub async fn pause(&self) {
        self.begin_pause();
        self.until_drained().await;
    }

    /// The first step of [`Self::pause`], which waits for nothing.
    pub(crate) fn begin_pause(&self) {
        let evicted = self.with_books(|st, i, _| {
            if st.pools[i].paused {
                return None;
            }
            st.pools[i].paused = true;
            self.load.send_modify(|l| l.paused = true);
            let mut evicted = st.evict_all(i);
            evicted.extend(st.redistribute());
            Some(evicted)
        });
        if let Some(Some(evicted)) = evicted {
            close_all::<C>(evicted);
            log::event(Level::Info, "pool_paused", &pool_fields(&self.key));
        }
    }

    /// The rest of [`Self::pause`]: waits until no connection of this (database, user) is open, or the pool is not
    /// paused. By the time the caller goes on, it may have been resumed and paused again: see [`Self::is_drained`].
    pub(crate) async fn until_drained(&self) {
        let retired = self.is_retired();
        // One after the other: what is closed stays closed, as long as nobody resumes.
        let closed = async {
            for load in std::iter::once(&self.load).chain(&self.former) {
                let _ = load.subscribe().wait_for(|l| l.units == 0).await;
            }
        };
        let resumed = async {
            if retired {
                std::future::pending::<()>().await;
            }
            let _ = self.load.subscribe().wait_for(|l| !l.paused).await;
        };
        tokio::select! {
            _ = closed => {}
            _ = resumed => {}
        }
    }

    /// Whether the pool serves nobody and no connection of this (database, user) is open, at this moment.
    pub(crate) fn is_drained(&self) -> bool {
        let retired = self.is_retired();
        let load = *self.load.borrow();
        (load.paused || retired)
            && load.units == 0
            && self.former.iter().all(|l| l.borrow().units == 0)
    }

    /// Ends a pause: the queue is served in order.
    pub fn resume(&self) {
        let evicted = self.with_books(|st, i, _| {
            if !st.pools[i].paused {
                return None;
            }
            st.pools[i].paused = false;
            self.load.send_modify(|l| l.paused = false);
            Some(st.redistribute())
        });
        if let Some(Some(evicted)) = evicted {
            close_all::<C>(evicted);
            log::event(Level::Info, "pool_resumed", &pool_fields(&self.key));
        }
    }

    /// Ends the pool for good: checkouts, those waiting included, fail with `Removed`, idle connections are closed and
    /// the others when they are returned.
    pub fn retire(&self) {
        if let Some(books) = self.withdraw() {
            let closing = lock(&books).settle();
            close_all::<C>(closing);
        }
    }

    /// [`Self::retire`] without settling the books it leaves, which it returns. `None`: it was retired already.
    fn withdraw(&self) -> Option<Shared<C::Conn>> {
        let retired = self.with_books(|st, i, setup| {
            let evicted = st.evict_all(i);
            st.pools[i].closed = true;
            let waiters = std::mem::take(&mut st.pools[i].waiters);
            // Its clients can keep the pool for long, but no one can log in to it any more.
            let pool = PoolConfig {
                password: Secret::new(String::new()),
                ..PoolConfig::clone(&setup.pool)
            };
            self.setup.send_replace(Arc::new(Setup {
                epoch: st.pools[i].epoch + 1,
                target: setup.target,
                retired: true,
                seat: setup.seat.clone(),
                upstream: setup.upstream.clone(),
                pool: Arc::new(pool),
                verifier: setup.verifier.clone(),
            }));
            (evicted, waiters, setup.seat.upstream.clone())
        });
        let (evicted, waiters, books) = retired?;
        // Wakes them.
        drop(waiters);
        close_all::<C>(evicted);
        log::event(Level::Info, "pool_removed", &pool_fields(&self.key));
        Some(books)
    }

    /// (used budget, sum of the totals of all pools of the upstream)
    #[cfg(test)]
    fn books(&self) -> (usize, usize) {
        let setup = self.setup();
        let st = lock(&setup.seat.upstream);
        (st.used, st.pools.iter().map(|p| p.total).sum())
    }

    /// Pools and former places of pools in the books of the upstream.
    #[cfg(test)]
    fn seats(&self) -> usize {
        lock(&self.setup().seat.upstream).pools.len()
    }

    #[cfg(test)]
    fn reaper_running(&self) -> bool {
        self.with_books(|st, i, _| st.pools[i].reaper).unwrap()
    }
}

/// When an idle connection is to be closed.
fn expiry<T>(settings: ServerSettings, e: &Entry<T>) -> Instant {
    (e.released + settings.idle_timeout).min(e.created + settings.lifetime)
}

fn is_expired<T>(settings: ServerSettings, e: &Entry<T>, now: Instant) -> bool {
    expiry(settings, e) <= now
}

/// Holds only a weak reference between wake-ups, so it never keeps a pool alive.
async fn reap<C: Connector>(pool: Weak<Pool<C>>, mut settings: watch::Receiver<ServerSettings>) {
    loop {
        // Before the sweep reads them, so that no change is missed.
        settings.borrow_and_update();
        let next = match pool.upgrade() {
            Some(p) => p.sweep(),
            None => return,
        };
        let Some(at) = next else { return };
        tokio::select! {
            _ = tokio::time::sleep_until(at) => {}
            _ = settings.changed() => {}
        }
    }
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
    entry: Option<Entry<C::Conn>>,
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

    /// Closes the connection and frees its slot and upstream budget.
    pub fn discard(self) {}

    /// [`Self::discard`], but the server is told, as for a connection the pool closes.
    pub(crate) fn close(mut self) {
        if let Some(entry) = self.entry.take() {
            C::close(entry.conn);
            self.pool.free_slot(&self.seat);
        }
    }
}

impl<C: Connector> Drop for Checkout<C> {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            drop(entry);
            self.pool.free_slot(&self.seat);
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
        /// `host/database/password`
        opened_with: String,
        cache_size: usize,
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
        async fn connect(
            &self,
            upstream: &Upstream,
            pool: &PoolConfig,
            settings: ServerSettings,
        ) -> Result<FakeConn, ServerError> {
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
                cache_size: settings.prepared_cache_size,
                opened_with: format!(
                    "{}/{}/{}",
                    upstream.host,
                    pool.upstream_database,
                    pool.password.expose()
                ),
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

    /// The wait of a checkout ends when it is served, not when it may open a connection.
    #[tokio::test(start_paused = true)]
    async fn the_wait_includes_the_opening_of_a_connection() {
        let (pool, fake) = one(1);
        fake.delay_ms.store(3000, SeqCst);
        let c = pool.checkout(W).await.unwrap();
        let queued = spawn_checkout(&pool);
        yield_now().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        c.release();
        queued.await.unwrap().unwrap().release();
        pool.checkout(W).await.unwrap().release();
        let wait = pool.counters().wait.snapshot();
        // Idle connection: at once; queued: 1 s; opened: 3 s.
        assert_eq!(wait.buckets.map(|(_, n)| n), [1, 1, 1, 1, 1, 2, 3, 3]);
        assert_eq!((wait.count, wait.sum_seconds), (3, 4.0));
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

    fn waiter<T>(ticket: u64, tx: oneshot::Sender<Grant<T>>) -> Waiter<T> {
        Waiter { ticket, tx }
    }

    fn load_of(units: usize) -> Arc<watch::Sender<Load>> {
        let paused = false;
        Arc::new(watch::Sender::new(Load { units, paused }))
    }

    #[test]
    fn yielded_unit_returns_to_releaser_when_taker_vanished() {
        let pool = |total, waiters| PoolState::<u32> {
            total,
            waiters,
            ..PoolState::new(2, 0, load_of(total))
        };
        let (a_tx, mut a_rx) = oneshot::channel();
        let (b_tx, b_rx) = oneshot::channel();
        let books = UpstreamState::new(2);
        let mut st = lock(&books);
        // A holds 2 (over its share of 1) and has a waiter; B holds none and waits.
        st.join(pool(2, VecDeque::from([waiter(0, a_tx)])));
        st.join(pool(0, VecDeque::from([waiter(0, b_tx)])));
        st.used = 2;
        assert!(st.should_yield(0));
        drop(b_rx); // the starved waiter is cancelled between the check and the hand-off
        st.yield_unit(0);
        assert!(
            matches!(a_rx.try_recv(), Ok(Grant::Slot(_))),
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
        a.with_books(|st, i, _| st.pools[i].idle.push(entry));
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
        let entry = a.with_books(|st, i, _| st.pools[i].idle.pop().unwrap());
        let entry = entry.unwrap();
        let cw = spawn_checkout(&c);
        yield_now().await;
        assert_eq!(c.stats().waiting, 1);
        a.with_books(|st, i, _| st.pools[i].idle.push(entry));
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
            total,
            idle: (0..idle)
                .map(|conn| Entry {
                    conn,
                    created: Instant::now(),
                    released: Instant::now(),
                    epoch: 0,
                    target: 0,
                    server: Arc::new(stats::Server::new(0, Instant::now())),
                })
                .collect(),
            waiters,
            ..PoolState::new(8, 0, load_of(total))
        };
        let queued = |n| {
            let (tx, rx) = oneshot::channel();
            (waiter(n, tx), rx)
        };
        let (txs, mut rxs): (VecDeque<_>, Vec<_>) = (0..6).map(queued).unzip();
        let books = UpstreamState::new(8);
        let mut st = lock(&books);
        st.join(pool(8, 8, VecDeque::new()));
        st.join(pool(0, 0, txs));
        st.used = 8;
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

    impl Fake {
        /// Connections open now.
        fn live(&self) -> usize {
            self.opens.load(SeqCst) - self.drops.load(SeqCst)
        }
    }

    /// Puts what `change` makes of the configuration in force.
    async fn apply(reg: &Registry<Fake>, change: impl FnOnce(&mut Config)) {
        let old = reg.config();
        let mut new = Config::clone(&old);
        change(&mut new);
        let diff = old.diff(&new);
        reg.apply(Arc::new(new), &diff).await.unwrap();
    }

    fn pool_config(db: &str, size: usize) -> PoolConfig {
        config(&[(db, size)], size, NodeConfig::default())
            .pools
            .remove(0)
    }

    fn retarget(c: &mut Config) {
        c.upstreams.get_mut("up").unwrap().host = "h2".into();
    }

    /// Lets every task that can go on do so.
    async fn settle() {
        for _ in 0..20 {
            yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn added_pool_serves() {
        let (reg, fake) = setup(&[("a", 2)], 2);
        let a = reg.pool(&key("a")).unwrap();
        let held = [a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap()];
        apply(&reg, |c| c.pools.push(pool_config("b", 1))).await;
        let b = reg.pool(&key("b")).unwrap();
        // It shares the budget with those that were there: a is above its share now.
        let bw = spawn_checkout(&b);
        settle().await;
        assert!(!bw.is_finished());
        let [first, _second] = held;
        first.release();
        let c = bw.await.unwrap().unwrap();
        assert_eq!(c.key, key("b"));
        assert_books(&fake, &a);
        assert!(Arc::ptr_eq(&a, &reg.pool(&key("a")).unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn removed_pool_refuses_new_checkouts_and_closes_returns() {
        let (reg, fake) = setup(&[("a", 2), ("b", 2)], 2);
        let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
        let (a1, a2) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
        let start = Instant::now();
        let aw = spawn_checkout(&a);
        settle().await;
        a2.release();
        aw.await.unwrap().unwrap().release();
        let a2 = a.checkout(W).await.unwrap();
        let aw = spawn_checkout(&a);
        settle().await;

        apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
        assert!(matches!(aw.await.unwrap(), Err(CheckoutError::Removed)));
        assert!(matches!(a.checkout(W).await, Err(CheckoutError::Removed)));
        assert_eq!(start.elapsed(), Duration::ZERO, "told at once");
        assert!(reg.pool(&key("a")).is_none());
        assert!(a.is_retired());

        // What it has open counts until it is returned; then its budget is the others'.
        assert_eq!((a.stats(), b.books()), (stats(0, 2, 0), (2, 2)));
        let (b1, b2) = (spawn_checkout(&b), spawn_checkout(&b));
        settle().await;
        a1.release();
        assert_eq!(fake.closes.load(SeqCst), 1);
        let _b1 = b1.await.unwrap().unwrap();
        a2.release();
        let _b2 = b2.await.unwrap().unwrap();
        assert_eq!((a.stats(), b.stats()), (stats(0, 0, 0), stats(0, 2, 0)));
        assert_books(&fake, &b);
        assert_eq!(b.seats(), 1, "the seat left with its last connection");
    }

    #[tokio::test(start_paused = true)]
    async fn removed_pool_closes_its_idle_connections() {
        let (reg, fake) = setup(&[("a", 1), ("b", 1)], 1);
        let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
        a.checkout(W).await.unwrap().release();
        apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
        assert_eq!((fake.live(), fake.closes.load(SeqCst)), (0, 1));
        assert_eq!((b.books(), b.seats()), ((0, 0), 1));
        b.checkout(W).await.unwrap().release();
        // By hand, twice.
        b.retire();
        b.retire();
        assert_eq!(fake.live(), 0);
        assert!(reg.pool(&key("b")).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn smaller_pool_size_closes_surplus_on_release() {
        let (reg, fake) = setup(&[("a", 4)], 10);
        let a = reg.pool(&key("a")).unwrap();
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(a.checkout(W).await.unwrap());
        }
        held.pop().unwrap().release();
        apply(&reg, |c| c.pools[0].pool_size = 2).await;
        assert_eq!(a.stats(), stats(0, 3, 0), "the idle one at once");
        let waiter = spawn_checkout(&a);
        settle().await;
        held.pop().unwrap().release();
        settle().await;
        assert!(!waiter.is_finished(), "two are still in use");
        assert_eq!((fake.live(), fake.closes.load(SeqCst)), (2, 2));
        held.pop().unwrap().release();
        let c = waiter.await.unwrap().unwrap();
        assert_eq!(fake.opens.load(SeqCst), 4, "within the size: handed on");
        c.release();
        assert_eq!(a.stats(), stats(1, 1, 0));
        assert_books(&fake, &a);
    }

    #[tokio::test(start_paused = true)]
    async fn larger_pool_size_serves_waiters_at_once() {
        let (reg, fake) = setup(&[("a", 1)], 3);
        let a = reg.pool(&key("a")).unwrap();
        let _held = a.checkout(W).await.unwrap();
        let start = Instant::now();
        let waiters: Vec<_> = (0..3).map(|_| spawn_checkout(&a)).collect();
        settle().await;
        apply(&reg, |c| c.pools[0].pool_size = 3).await;
        settle().await;
        let served = waiters.iter().filter(|w| w.is_finished()).count();
        assert_eq!((served, a.stats()), (2, stats(0, 3, 1)));
        assert_eq!(start.elapsed(), Duration::ZERO);
        // The shared budget is the bound of the third.
        apply(&reg, |c| {
            c.upstreams.get_mut("up").unwrap().upstream_max = 4;
            c.pools[0].pool_size = 4;
        })
        .await;
        settle().await;
        assert!(waiters.iter().all(|w| w.is_finished()));
        assert_books(&fake, &a);
    }

    #[tokio::test(start_paused = true)]
    async fn password_or_target_change_closes_old_connections_after_their_transaction() {
        type Change = fn(&mut Config);
        let new_password: Change = |c| c.pools[0].password = Secret::new("new".into());
        let new_database: Change = |c| c.pools[0].upstream_database = "db2".into();
        for (change, opened_with) in [
            (new_password, "h/a/new"),
            (retarget as Change, "h2/a/pw"),
            (new_database, "h/db2/pw"),
        ] {
            let (reg, fake) = setup(&[("a", 2), ("b", 2)], 4);
            let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
            let old = a.checkout(W).await.unwrap();
            let other = a.checkout(W).await.unwrap();
            assert_eq!(old.opened_with, "h/a/pw");
            other.release();
            apply(&reg, change).await;
            assert_eq!(a.stats(), stats(0, 1, 0), "the idle one is closed at once");
            assert_eq!(fake.drops.load(SeqCst), 1);

            let new = a.checkout(W).await.unwrap();
            assert_eq!(new.opened_with, opened_with);
            // The one in use counts against the size until it is returned, and is not handed on.
            let waiter = spawn_checkout(&a);
            settle().await;
            assert!(!waiter.is_finished());
            old.release();
            assert_eq!(fake.closes.load(SeqCst), 2);
            assert_eq!(waiter.await.unwrap().unwrap().opened_with, opened_with);
            // A connection of now is kept.
            let id = new.id;
            new.release();
            assert_eq!(a.checkout(W).await.unwrap().id, id);
            assert_books(&fake, &b);
        }
    }

    /// A connection of before must not reach a client even if it was on its way when the pool changed.
    #[tokio::test(start_paused = true)]
    async fn a_connection_handed_over_before_the_change_is_not_used_after_it() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let a = reg.pool(&key("a")).unwrap();
        let held = a.checkout(W).await.unwrap();
        let (first, second) = (spawn_checkout(&a), spawn_checkout(&a));
        settle().await;
        let old = reg.config();
        let mut new = Config::clone(&old);
        retarget(&mut new);
        let diff = old.diff(&new);
        // Sent to the first waiter, which has not run when the change is made.
        held.release();
        reg.put_in_force(
            Arc::new(new),
            &diff,
            &diff.changed.iter().cloned().collect(),
            HashMap::new(),
        );
        let c = first.await.unwrap().unwrap();
        assert_eq!(c.opened_with, "h2/a/pw");
        assert!(!second.is_finished(), "it kept its turn");
        c.release();
        assert_eq!(second.await.unwrap().unwrap().opened_with, "h2/a/pw");
        assert_eq!(fake.opens.load(SeqCst), 2);
        assert_books(&fake, &a);
    }

    /// The old upstream may be the one that does not answer: whoever waits for it goes on with the new one at once.
    #[tokio::test(start_paused = true)]
    async fn a_connect_under_old_settings_is_given_up() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let a = reg.pool(&key("a")).unwrap();
        fake.delay_ms.store(20_000, SeqCst);
        let waiter = spawn_checkout(&a);
        settle().await;
        fake.delay_ms.store(0, SeqCst);
        let start = Instant::now();
        apply(&reg, retarget).await;
        let c = waiter.await.unwrap().unwrap();
        assert_eq!(
            (&*c.opened_with, start.elapsed()),
            ("h2/a/pw", Duration::ZERO)
        );
        assert_eq!(fake.opens.load(SeqCst), 1);
        assert_books(&fake, &a);
        c.discard();

        fake.delay_ms.store(20_000, SeqCst);
        let waiter = spawn_checkout(&a);
        settle().await;
        a.retire();
        assert!(matches!(waiter.await.unwrap(), Err(CheckoutError::Removed)));
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(a.stats(), stats(0, 0, 0));
    }

    /// A pool that points at another upstream takes its queue along; what it has open stays in the old budget.
    #[tokio::test(start_paused = true)]
    async fn a_pool_that_moves_counts_in_the_upstream_of_each_connection() {
        let fake = Fake::default();
        let mut cfg = config(&[("a", 2), ("b", 2), ("c", 1)], 2, NodeConfig::default());
        let other = Upstream {
            host: "other".into(),
            upstream_max: 1,
            ..cfg.upstreams["up"].clone()
        };
        cfg.upstreams.insert("other".into(), other);
        cfg.pools[2].upstream = "other".into();
        let reg = Registry::new(&cfg, fake.clone()).unwrap();
        let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
        let (a1, a2) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiters = Vec::new();
        for n in 0..3 {
            let (a, order) = (a.clone(), order.clone());
            waiters.push(tokio::spawn(async move {
                let c = a.checkout(W).await.unwrap();
                assert_eq!(c.opened_with, "other/a/pw");
                order.lock().unwrap().push(n);
                yield_now().await;
                c.release();
            }));
        }
        settle().await;
        apply(&reg, |c| {
            c.pools[0].upstream = "other".into();
            c.pools[0].pool_size = 1;
        })
        .await;
        for w in waiters {
            w.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), [0, 1, 2]);
        assert_eq!((b.books(), c.books()), ((2, 2), (1, 1)));
        assert_eq!(a.stats(), stats(1, 2, 0));
        let bw = spawn_checkout(&b);
        settle().await;
        assert!(!bw.is_finished());
        a1.release();
        let _b1 = bw.await.unwrap().unwrap();
        a2.discard();
        assert_eq!((b.books(), b.seats()), ((1, 1), 1));
        assert_eq!((c.books(), c.seats()), ((1, 1), 2));
        assert_eq!(fake.live(), 2);
        // The reaper of the pool goes on in the new place.
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(c.books(), (0, 0));
        assert!(!a.reaper_running());
    }

    /// An upstream that is removed and comes back while a connection to it is open goes on with the same books.
    #[tokio::test(start_paused = true)]
    async fn an_upstream_that_comes_back_still_counts_what_is_open() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let a = reg.pool(&key("a")).unwrap();
        let held = a.checkout(W).await.unwrap();
        let whole = reg.config();
        apply(&reg, |c| {
            c.pools.clear();
            c.upstreams.clear();
        })
        .await;
        assert!(reg.upstreams().is_empty());
        apply(&reg, |c| *c = Config::clone(&whole)).await;
        let again = reg.pool(&key("a")).unwrap();
        assert!(!Arc::ptr_eq(&a, &again));
        assert!(Arc::ptr_eq(a.counters(), again.counters()));
        assert_eq!(again.books(), (1, 1));
        let waiter = spawn_checkout(&again);
        settle().await;
        assert!(!waiter.is_finished());
        held.release();
        waiter.await.unwrap().unwrap().release();
        assert_books(&fake, &again);
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_max_change_reshapes_shares() {
        let set_max = |max| {
            move |c: &mut Config| {
                c.upstreams.get_mut("up").unwrap().upstream_max = max;
                for p in &mut c.pools {
                    p.pool_size = p.pool_size.min(max);
                }
            }
        };
        let (reg, fake) = setup(&[("a", 8), ("b", 8)], 8);
        let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
        let (mut a_held, mut b_held) = (Vec::new(), Vec::new());
        for _ in 0..4 {
            a_held.push(a.checkout(W).await.unwrap());
            b_held.push(b.checkout(W).await.unwrap());
        }
        a_held.pop().unwrap().release();
        let aw = spawn_checkout(&a);
        settle().await;
        a_held.push(aw.await.unwrap().unwrap());
        apply(&reg, set_max(4)).await;
        assert_eq!(a.books(), (8, 8), "no transaction is cut");
        // b gives back what is above its share of two, though it has a waiter; then keeps the rest.
        let bw = spawn_checkout(&b);
        settle().await;
        for left in [3, 2] {
            b_held.pop().unwrap().release();
            assert_eq!(b.stats(), stats(0, left, 1));
        }
        b_held.pop().unwrap().release();
        b_held.push(bw.await.unwrap().unwrap());
        assert_eq!((b.stats(), a.books()), (stats(0, 2, 0), (6, 6)));
        for c in a_held.drain(..) {
            c.release();
        }
        assert_eq!((a.stats(), a.books()), (stats(2, 0, 0), (4, 4)));

        // Lower still: idle connections above the share of one go at once, and b's as they are returned.
        apply(&reg, set_max(2)).await;
        assert_eq!((a.stats(), b.stats()), (stats(1, 0, 0), stats(0, 2, 0)));
        b_held.pop().unwrap().release();
        assert_eq!((b.stats(), a.books()), (stats(0, 1, 0), (2, 2)));
        // Higher: a waiter is served at once.
        let _a1 = a.checkout(W).await.unwrap();
        let aw = spawn_checkout(&a);
        settle().await;
        assert!(!aw.is_finished());
        apply(&reg, set_max(3)).await;
        settle().await;
        assert!(aw.is_finished());
        drop((aw.await.unwrap().unwrap(), b_held));
        assert_books(&fake, &a);
    }

    #[tokio::test(start_paused = true)]
    async fn paused_pool_queues_and_resume_serves_in_order() {
        let (reg, fake) = setup(&[("a", 1), ("b", 1)], 2);
        let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
        a.checkout(W).await.unwrap().release();
        a.resume(); // it runs: nothing to do
        a.pause().await;
        a.pause().await;
        assert!(a.is_paused() && !b.is_paused());
        assert_eq!(fake.live(), 0, "idle connections are closed");

        let start = Instant::now();
        let r = a.checkout(Duration::from_secs(3)).await;
        assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
        assert_eq!(start.elapsed(), Duration::from_secs(3));

        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiters = Vec::new();
        for n in 0..4 {
            let (a, order) = (a.clone(), order.clone());
            waiters.push(tokio::spawn(async move {
                let c = a.checkout(W).await.unwrap();
                order.lock().unwrap().push((n, c.opened_with.clone()));
                yield_now().await;
                c.release();
            }));
            settle().await;
        }
        assert_eq!((a.stats(), fake.live()), (stats(0, 0, 4), 0));
        // The other pool is not disturbed.
        b.checkout(W).await.unwrap().release();
        // Pointing it elsewhere is what a pause is for.
        apply(&reg, retarget).await;
        assert!(a.is_paused());
        assert_eq!(a.stats(), stats(0, 0, 4));
        a.resume();
        a.resume();
        for w in waiters {
            w.await.unwrap();
        }
        let expected: Vec<_> = (0..4).map(|n| (n, "h2/a/pw".to_string())).collect();
        assert_eq!(*order.lock().unwrap(), expected);
        assert_books(&fake, &a);
    }

    /// The waiters of a paused pool cannot be served, so they claim no share that others could use.
    #[tokio::test(start_paused = true)]
    async fn a_paused_pool_with_waiters_claims_no_share() {
        let (reg, _fake) = setup(&[("a", 4), ("b", 4), ("c", 4)], 4);
        let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(b.checkout(W).await.unwrap());
        }
        for c in held {
            c.release();
        }
        a.pause().await;
        let aw = spawn_checkout(&a);
        settle().await;
        // Two pools share the four units: c gets its two from b at once.
        let served = [spawn_checkout(&c), spawn_checkout(&c)];
        settle().await;
        assert!(served.iter().all(|w| w.is_finished()));
        assert_eq!((b.stats(), c.stats()), (stats(2, 0, 0), stats(0, 2, 0)));
        assert!(!aw.is_finished());
        aw.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn pause_waits_for_active_transactions() {
        let (reg, fake) = setup(&[("a", 3)], 3);
        let a = reg.pool(&key("a")).unwrap();
        let (one, two) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
        // Being opened for a checkout from before the pause: that one is served.
        fake.delay_ms.store(1_000, SeqCst);
        let opening = spawn_checkout(&a);
        settle().await;
        let pause = |a: &Arc<Pool<Fake>>| {
            let a = a.clone();
            tokio::spawn(async move { a.pause().await })
        };
        let paused = pause(&a);
        settle().await;
        let waiter = spawn_checkout(&a);
        settle().await;
        one.release();
        assert_eq!(fake.live(), 1, "closed, not kept nor handed on");
        two.discard();
        settle().await;
        assert!(!paused.is_finished() && !waiter.is_finished());
        let three = opening.await.unwrap().unwrap();
        assert!(!paused.is_finished());
        three.release();
        paused.await.unwrap();
        assert_eq!((a.stats(), fake.live()), (stats(0, 0, 1), 0));
        a.resume();
        let held = waiter.await.unwrap().unwrap();

        // Resumed while it waits: the pause is over.
        let paused = pause(&a);
        settle().await;
        assert!(!paused.is_finished());
        a.resume();
        paused.await.unwrap();
        held.release();
        assert_books(&fake, &a);

        // The connections of an upstream it left count as well.
        let held = a.checkout(W).await.unwrap();
        apply(&reg, |c| {
            let other = c.upstreams["up"].clone();
            c.upstreams.insert("other".into(), other);
            c.pools[0].upstream = "other".into();
        })
        .await;
        let paused = pause(&a);
        settle().await;
        assert!(!paused.is_finished());
        held.release();
        paused.await.unwrap();
        assert_eq!(fake.live(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn timeouts_of_idle_connections_change_while_they_are_idle() {
        let (reg, fake) = setup(&[("a", 1)], 1);
        let a = reg.pool(&key("a")).unwrap();
        a.checkout(W).await.unwrap().release();
        settle().await;
        apply(&reg, |c| {
            c.node.server_idle_timeout = Duration::from_secs(5)
        })
        .await;
        assert_eq!((fake.live(), a.stats()), (1, stats(1, 0, 0)));
        tokio::time::sleep(Duration::from_millis(5_100)).await;
        assert_eq!(fake.live(), 0);
        assert!(!a.reaper_running());
    }

    #[tokio::test(start_paused = true)]
    async fn connections_opened_after_a_change_have_the_new_cache_size() {
        let (reg, _fake) = setup(&[("a", 2)], 2);
        let a = reg.pool(&key("a")).unwrap();
        let open = a.checkout(W).await.unwrap();
        apply(&reg, |c| c.node.prepared_cache_size = 7).await;
        let new = a.checkout(W).await.unwrap();
        assert_eq!((open.cache_size, new.cache_size), (200, 7));
        let id = open.id;
        open.release();
        assert_eq!(a.checkout(W).await.unwrap().id, id, "still in use");
    }

    #[tokio::test(start_paused = true)]
    async fn an_invalid_configuration_changes_nothing() {
        let (reg, fake) = setup(&[("a", 2)], 2);
        let a = reg.pool(&key("a")).unwrap();
        a.checkout(W).await.unwrap().release();
        let old = reg.config();
        let mut new = Config::clone(&old);
        new.pools[0].password = Secret::new("new".into());
        new.pools.push(pool_config("b", 1));
        new.pools.push(pool_config("b", 1));
        let refused = reg.apply(Arc::new(new.clone()), &old.diff(&new)).await;
        assert!(matches!(refused, Err(ConfigError::DuplicatePool(_))));
        assert!(Arc::ptr_eq(&old, &reg.config()));
        assert!(reg.pool(&key("b")).is_none());
        assert_eq!((a.stats(), fake.live()), (stats(1, 0, 0), 1));
    }

    #[tokio::test(start_paused = true)]
    async fn what_needs_a_restart_stays_as_it_is() {
        let (reg, _fake) = setup(&[("a", 1)], 1);
        let listen = reg.config().node.listen;
        apply(&reg, |c| {
            c.node.listen.set_port(1);
            c.node.max_clients = 3;
        })
        .await;
        let config = reg.config();
        assert_eq!((config.node.listen, config.node.max_clients), (listen, 3));
    }

    /// Two applies with differences taken from the same configuration: both are applied, one after the other.
    #[tokio::test(start_paused = true)]
    async fn applies_are_serialised() {
        let (reg, _fake) = setup(&[("a", 1)], 1);
        let a = reg.pool(&key("a")).unwrap();
        let base = reg.config();
        let with = |db: &str| {
            let mut c = Config::clone(&base);
            c.pools.push(pool_config(db, 1));
            let diff = base.diff(&c);
            (Arc::new(c), diff)
        };
        let ((c1, d1), (c2, d2)) = (with("x"), with("y"));
        let (r1, r2) = tokio::join!(reg.apply(c1, &d1), reg.apply(c2, &d2));
        assert!(r1.is_ok() && r2.is_ok());
        let x = reg.pool(&key("x"));
        assert!(x.is_none(), "the second does not have it");
        assert!(reg.pool(&key("y")).is_some());
        assert!(Arc::ptr_eq(&a, &reg.pool(&key("a")).unwrap()));
    }

    /// Checkouts whose connects are given up go back to where they were: in the order they came, ahead of those that
    /// have waited all along. Each is one wait and no failed connect.
    #[tokio::test(start_paused = true)]
    async fn superseded_checkouts_keep_their_order() {
        let (reg, fake) = setup(&[("a", 3)], 3);
        let a = reg.pool(&key("a")).unwrap();
        fake.delay_ms.store(20_000, SeqCst);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut checkouts = Vec::new();
        for n in 0..5 {
            let (a, order) = (a.clone(), order.clone());
            checkouts.push(tokio::spawn(async move {
                let c = a.checkout(W).await.unwrap();
                order.lock().unwrap().push(n);
                yield_now().await;
                c.release();
            }));
            settle().await;
        }
        assert_eq!(a.stats(), stats(0, 3, 2));
        fake.delay_ms.store(0, SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        apply(&reg, |c| {
            retarget(c);
            c.pools[0].pool_size = 1;
        })
        .await;
        for c in checkouts {
            c.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3, 4]);
        let counters = a.counters();
        let wait = counters.wait.snapshot();
        assert_eq!((wait.count, wait.sum_seconds), (5, 5.0));
        let connects = counters.server_connects.get();
        assert_eq!((connects, counters.server_connect_errors.get()), (1, 0));
        assert_books(&fake, &a);
    }

    /// A pause is over when no connection of the (database, user) is out, whichever pool of that name opened it.
    #[tokio::test(start_paused = true)]
    async fn pause_waits_for_the_connections_of_the_pool_it_replaced() {
        let (reg, fake) = setup(&[("a", 2), ("b", 1)], 4);
        let first = reg.pool(&key("a")).unwrap();
        let old = first.checkout(W).await.unwrap();
        let whole = reg.config();
        let mut held = vec![old];
        // Twice, so that there are two of them.
        for _ in 0..2 {
            apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
            apply(&reg, |c| *c = Config::clone(&whole)).await;
            let again = reg.pool(&key("a")).unwrap();
            held.push(again.checkout(W).await.unwrap());
        }
        let now = reg.pool(&key("a")).unwrap();
        let pause = |pool: &Arc<Pool<Fake>>| {
            let pool = pool.clone();
            tokio::spawn(async move { pool.pause().await })
        };
        // The removed one, asked itself, waits for its own.
        let retired = pause(&first);
        let paused = pause(&now);
        settle().await;
        held.pop().unwrap().release();
        settle().await;
        assert_eq!(now.stats(), stats(0, 0, 0));
        assert!(!paused.is_finished() && !retired.is_finished());
        held.pop().unwrap().release();
        settle().await;
        assert!(!paused.is_finished() && !retired.is_finished());
        held.pop().unwrap().release();
        paused.await.unwrap();
        retired.await.unwrap();
        assert_eq!(fake.live(), 0);

        // A resume ends that wait too.
        now.resume();
        let _held = now.checkout(W).await.unwrap();
        apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
        apply(&reg, |c| *c = Config::clone(&whole)).await;
        let now = reg.pool(&key("a")).unwrap();
        assert!(!now.is_paused());
        let paused = pause(&now);
        settle().await;
        assert!(!paused.is_finished());
        now.resume();
        paused.await.unwrap();
    }

    /// Values are of the newest connection opened for the present target; `in_hot_standby` is the last one reported by
    /// any of its connections.
    #[tokio::test(start_paused = true)]
    async fn the_newest_values_of_the_present_target_are_kept() {
        let (reg, _fake) = setup(&[("a", 1)], 1);
        let a = reg.pool(&key("a")).unwrap();
        let start = std::time::Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let opened = |target, s, zone: &str, standby: &str| {
            let params = [("TimeZone", zone), (IN_HOT_STANDBY, standby)];
            let params = params.map(|(k, v)| (k.to_string(), v.to_string()));
            a.note_params(target, at(s), || params.into());
        };
        let shown = || {
            let values = a.cached_params()?.into_iter().map(|(_, v)| v);
            Some(values.collect::<Vec<_>>().join(" "))
        };
        a.note_standby(0, at(0), "on");
        assert_eq!(shown(), None, "the rest is not known");
        opened(0, 5, "x", "on");
        opened(0, 3, "older", "off");
        opened(0, 5, "same connection", "off");
        assert_eq!(shown().unwrap(), "x on");
        a.note_standby(0, at(4), "off");
        assert_eq!(shown().unwrap(), "x on");
        a.note_standby(0, at(8), "off");
        assert_eq!(shown().unwrap(), "x off");
        // Opened before the promotion, checked out after it.
        opened(0, 7, "y", "on");
        assert_eq!(shown().unwrap(), "y off");
        a.note_standby(0, at(7), "on");
        assert_eq!(shown().unwrap(), "y off");
        opened(0, 9, "z", "on");
        assert_eq!(shown().unwrap(), "z on");

        apply(&reg, |c| c.pools[0].password = Secret::new("new".into())).await;
        assert_eq!(shown().unwrap(), "z on");
        apply(&reg, retarget).await;
        assert_eq!(shown(), None);
        // A connection of the old target is still in use.
        a.note_standby(0, at(20), "off");
        opened(0, 21, "old", "on");
        assert_eq!(shown(), None);
        opened(1, 11, "new", "on");
        assert_eq!(shown().unwrap(), "new on");
        opened(0, 30, "old", "off");
        a.note_standby(0, at(30), "off");
        assert_eq!(shown().unwrap(), "new on");
    }

    #[tokio::test(start_paused = true)]
    async fn pools_removed_together_leave_the_books() {
        let names = ["a", "b", "c", "d", "e"];
        let (reg, fake) = setup(&names.map(|n| (n, 1)), 2);
        let pools = names.map(|n| reg.pool(&key(n)).unwrap());
        let (b, e) = (&pools[1], &pools[4]);
        // The last unit goes to d, so e is next.
        let held = [
            b.checkout(W).await.unwrap(),
            pools[3].checkout(W).await.unwrap(),
        ];
        let ew = spawn_checkout(e);
        settle().await;
        apply(&reg, |c| c.pools.retain(|p| p.key == key("e"))).await;
        assert_eq!(e.seats(), 3, "those with something open stay");
        {
            let setup = e.setup();
            let st = lock(&setup.seat.upstream);
            assert_eq!(st.pools[st.cursor].id, setup.seat.id, "e is still next");
        }
        for c in held {
            c.release();
        }
        ew.await.unwrap().unwrap().release();
        assert_eq!(e.seats(), 1);
        assert_books(&fake, e);
    }

    /// An apply leaves a pool that it does not change alone: not even its setup is replaced.
    #[tokio::test(start_paused = true)]
    async fn an_unchanged_pool_is_not_touched() {
        let (reg, fake) = setup(&[("a", 2), ("b", 2), ("full", 1)], 5);
        let [a, b, full] = ["a", "b", "full"].map(|n| reg.pool(&key(n)).unwrap());
        let (held, idle) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
        let idle_id = idle.id;
        idle.release();
        b.checkout(W).await.unwrap().release();
        let busy = full.checkout(W).await.unwrap();
        let waiters = [spawn_checkout(&full), spawn_checkout(&full)];
        settle().await;
        let books = |pool: &Arc<Pool<Fake>>| {
            let books = pool.with_books(|st, i, _| {
                let p = &st.pools[i];
                let idle: Vec<_> = p.idle.iter().map(|e| e.conn.id).collect();
                (p.id, p.epoch, p.total, p.size, idle, p.waiters.len())
            });
            books.unwrap()
        };
        let before = [(a.setup(), books(&a)), (full.setup(), books(&full))];
        assert_eq!(before[0].1.4, [idle_id]);
        apply(&reg, |c| {
            c.pools[1].password = Secret::new("new".into());
            c.pools.push(pool_config("fresh", 1));
        })
        .await;
        apply(&reg, |c| {
            c.pools.pop();
            c.node.query_wait_timeout = Duration::from_secs(1);
        })
        .await;
        settle().await;
        for (pool, (setup, was)) in [&a, &full].into_iter().zip(before) {
            assert!(Arc::ptr_eq(&pool.setup(), &setup));
            assert_eq!(books(pool), was);
        }
        assert_eq!(fake.closes.load(SeqCst), 1, "that of b");
        assert!(waiters.iter().all(|w| !w.is_finished()));
        drop((held, busy));
        for w in waiters {
            w.await.unwrap().unwrap().release();
        }
        assert_books(&fake, &a);
    }

    /// Everything at once, on several threads: every checkout ends, nobody gets a connection of another pool or of
    /// settings that were replaced before it asked, and at the end the books are exact.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn changes_under_load_keep_the_books() {
        const NAMES: [&str; 3] = ["a", "b", "c"];
        let fake = Fake::default();
        let mut cfg = config(&NAMES.map(|n| (n, 3)), 6, NodeConfig::default());
        let other = cfg.upstreams["up"].clone();
        cfg.upstreams.insert("other".into(), other);
        for p in &mut cfg.pools {
            p.password = Secret::new("0".into());
        }
        let reg = Arc::new(Registry::new(&cfg, fake.clone()).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        // The number in the password of the latest change that was completed.
        let version = Arc::new(AtomicUsize::new(0));
        let mut clients = Vec::new();
        for i in 0..24 {
            let name = NAMES[i % 3];
            let (reg, stop, version) = (reg.clone(), stop.clone(), version.clone());
            clients.push(tokio::spawn(async move {
                let mut served = 0;
                while !stop.load(SeqCst) {
                    let Some(pool) = reg.pool(&key(name)) else {
                        yield_now().await;
                        continue;
                    };
                    let least = version.load(SeqCst);
                    match pool.checkout(W).await {
                        Ok(c) => {
                            assert_eq!(c.key, key(name));
                            let password = c.opened_with.rsplit('/').next().unwrap();
                            assert!(password.parse::<usize>().unwrap() >= least);
                            yield_now().await;
                            served += 1;
                            c.release();
                        }
                        Err(CheckoutError::Removed) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
                served
            }));
        }
        let reshape = |c: &mut Config, n: usize| {
            for (i, p) in c.pools.iter_mut().enumerate() {
                p.password = Secret::new(n.to_string());
                p.pool_size = 1 + (n + i) % 3;
                let there = (n + i).is_multiple_of(4);
                p.upstream = if there { "other" } else { "up" }.into();
            }
            for (i, u) in c.upstreams.values_mut().enumerate() {
                u.upstream_max = 3 + (n + i) % 4;
            }
            // One pool is away every other time.
            if n % 2 == 1 {
                c.pools.remove(n % 3);
            }
        };
        for n in 1..=60 {
            let mut new = Config::clone(&cfg);
            reshape(&mut new, n);
            let diff = reg.config().diff(&new);
            reg.apply(Arc::new(new), &diff).await.unwrap();
            version.store(n, SeqCst);
            if n % 5 == 0
                && let Some(pool) = reg.pool(&key("a"))
            {
                pool.pause().await;
                pool.resume();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        stop.store(true, SeqCst);
        for c in clients {
            let served = tokio::time::timeout(Duration::from_secs(20), c);
            assert!(served.await.expect("no checkout hangs").unwrap() > 0);
        }
        let mut idle = 0;
        for name in NAMES {
            let pool = reg.pool(&key(name)).unwrap();
            assert_eq!((pool.stats().active, pool.stats().waiting), (0, 0));
            idle += pool.stats().idle;
            pool.retire();
        }
        assert!(idle > 0);
        assert_eq!(fake.live(), 0);
        assert!(reg.upstreams().iter().all(|u| u.servers == 0));
    }
}
