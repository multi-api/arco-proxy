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
//! A connection that is closed keeps its place, in every count, until the server has let go of it, so that the server
//! never has more of them than the limits say: see [`CLOSE_LIMIT`]. So does an opening that is given up, since the server
//! goes on with it. Nobody waits for that but a task of its own.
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

mod books;
mod checkout;
mod registry;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Waker};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::auth::ScramVerifier;
use crate::config::{NodeConfig, PoolChange, PoolConfig, PoolKey, Upstream};
use crate::log::{self, Level};
use crate::secret::Secret;
use crate::server::{IN_HOT_STANDBY, ServerError};
use crate::stats;

use books::{Closing, Entry, Load, PoolState, Seat, Shared, UpstreamState, lock};
pub use checkout::Checkout;
#[cfg(doc)]
use checkout::Waiting;
pub(crate) use registry::DERIVING_FAILED;
pub use registry::Registry;
use registry::{Place, Unsettled, pool_fields};

/// How long a server gets to let go of a connection that the proxy closes, or of an opening that it gives up. Past it the
/// place is free all the same.
const CLOSE_LIMIT: Duration = Duration::from_secs(1);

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

    /// Ends a connection, before it returns and without waiting. `goodbye`: it works and the pool no longer wants it
    /// (expired, superseded or given up to another pool), so the server is to be told; else it was discarded. The future
    /// ends when the server has let go of the connection, and is dropped if that takes too long. It is asked at once: if
    /// the connection was lost, it is to be ready then.
    fn close(conn: Self::Conn, _goodbye: bool) -> impl Future<Output = ()> + Send + 'static {
        drop(conn);
        std::future::ready(())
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
    ///
    /// The caller also sees to `connect_timeout`: an implementation that gave up by itself would hide that the server may
    /// still have the connection. An error means that it has not, or is ending it.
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

/// Snapshot of a pool. `active` counts every connection that is not idle, including one being opened or closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub idle: usize,
    pub active: usize,
    pub waiting: usize,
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
    /// Those of the removed pools of the same name that had something open when this one was added.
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

/// An opening under way. It owns what it needs, so that it can outlive the checkout that began it.
type Connecting<C> =
    Pin<Box<dyn Future<Output = Result<<C as Connector>::Conn, ServerError>> + Send>>;

/// The place of a connection that is being closed, or of an opening that was given up. Dropping it, after the connection,
/// gives the place to whoever waits.
struct Leaving<C: Connector> {
    seat: Seat<C::Conn>,
    yielded: bool,
    /// Keeps the connection in snapshots until then. An opening is not in them.
    _server: Option<Arc<stats::Server>>,
}

impl<C: Connector> Drop for Leaving<C> {
    fn drop(&mut self) {
        let evicted = lock(&self.seat.upstream).let_go(self.seat.id, self.yielded);
        close_all::<C>(evicted);
    }
}

/// [`close_one`] for each.
fn close_all<C: Connector>(closing: impl IntoIterator<Item = Closing<C::Conn>>) {
    for c in closing {
        close_one::<C>(c);
    }
}

/// Closes a connection and frees its place when the server has let go of it, or after [`CLOSE_LIMIT`]. Waits for
/// neither: that is left to a task, unless the connection is gone already. There are never more such tasks than places.
/// Never call it with the lock held.
fn close_one<C: Connector>(closing: Closing<C::Conn>) {
    let Closing {
        entry,
        seat,
        goodbye,
        yielded,
    } = closing;
    let counters = entry.counters;
    let leaving = Leaving::<C> {
        seat,
        yielded,
        _server: Some(entry.server),
    };
    let mut gone = Box::pin(C::close(entry.conn, goodbye));
    let polled = gone.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    if polled.is_pending() {
        leave_after(gone, leaving, counters);
    } else {
        drop(gone);
        drop(leaving);
    }
}

/// Leaves an opening that nobody waits for any more to a task, and with it the place in `seat`: the server goes on with
/// the login, so the connection is closed as any other once it is there. [`CLOSE_LIMIT`] counts from now for all of it.
/// Never call it with the lock held.
///
/// It is not kept for the next client: its place is given back as a whole, so that whoever is owed one gets it.
fn abandon<C: Connector>(connect: Connecting<C>, seat: Seat<C::Conn>, counters: Arc<stats::Pool>) {
    {
        let mut st = lock(&seat.upstream);
        let i = st.index(seat.id);
        st.mark_closing(i);
    }
    let leaving = Leaving::<C> {
        seat,
        yielded: false,
        _server: None,
    };
    let gone = Box::pin(async move {
        if let Ok(conn) = connect.await {
            C::close(conn, true).await;
        }
    });
    leave_after(gone, leaving, counters);
}

/// Drops `leaving` when `gone` ends, or after [`CLOSE_LIMIT`], in a task of its own. Without a runtime, or with one that
/// is shutting down, both are dropped at once.
fn leave_after<C: Connector>(
    mut gone: Pin<Box<impl Future<Output = ()> + Send + 'static>>,
    leaving: Leaving<C>,
    counters: Arc<stats::Pool>,
) {
    let deadline = Instant::now() + CLOSE_LIMIT;
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        drop(gone);
        drop(leaving);
        return;
    };
    rt.spawn(async move {
        let in_time = tokio::time::timeout_at(deadline, &mut gone).await.is_ok();
        // The socket first.
        drop(gone);
        if !in_time {
            counters.server_close_timeouts.inc();
        }
        drop(leaving);
    });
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

    /// The connections in use or being opened, the idle ones and those being closed.
    pub(crate) fn connections(&self) -> (usize, usize, usize) {
        let count = |load: Load, idle| (load.units - load.closing - idle, idle, load.closing);
        self.with_books(|st, i, _| {
            let p = &st.pools[i];
            count(*p.load.borrow(), p.idle.len())
        })
        .unwrap_or_else(|| count(*self.load.borrow(), 0))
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
                    closing.push(st.begin_close(i, e, true));
                } else {
                    keep.push(e);
                }
            }
            st.pools[i].idle = keep;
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
    /// opened for a checkout from before or one the server has yet to let go of, so that the upstream can be restarted
    /// or replaced; or when the pool is resumed meanwhile. If the pool was removed and added again, what its former
    /// self still has out counts. A pool that is removed serves nobody anyway: this then only waits for its
    /// connections. Does nothing until it is awaited; if it is dropped then, the pool stays paused.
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
