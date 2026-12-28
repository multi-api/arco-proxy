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

use crate::config::{Config, PoolConfig, PoolKey};
use crate::secret::Secret;
use crate::server::ServerError;

/// Opens server connections. The production implementation wraps `ServerConn::connect`.
pub trait Connector: Send + Sync + 'static {
    type Conn: Send + 'static;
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

    /// Give free budget to waiting pools in round-robin order, FIFO within a pool.
    fn dispatch_budget(&mut self) {
        let n = self.pools.len();
        'outer: while self.used < self.max {
            for k in 0..n {
                let p = (self.cursor + k) % n;
                if self.pools[p].total >= self.pools[p].size {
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
}

impl<C: Connector> Registry<C> {
    /// Builds the pools. Nothing is opened until a checkout asks for it.
    pub fn new(config: &Config, connector: C) -> Self {
        let connector = Arc::new(connector);
        let mut pools = BTreeMap::new();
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
                    }),
                );
            }
        }
        Self { pools }
    }

    pub fn pool(&self, key: &PoolKey) -> Option<Arc<Pool<C>>> {
        self.pools.get(key).cloned()
    }
}

pub struct Pool<C: Connector> {
    config: PoolConfig,
    connector: Arc<C>,
    shared: Shared<C::Conn>,
    index: usize,
    idle_timeout: Duration,
    lifetime: Duration,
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
            _ => None,
        }
    }
}

impl<C: Connector> Drop for Waiting<C> {
    fn drop(&mut self) {
        if let Some(mut rx) = self.rx.take() {
            // After close() no new grant can arrive (senders get it back); one sent earlier is still readable.
            rx.close();
            match rx.try_recv() {
                Ok(Grant::Conn(entry)) => self.pool.give_back(entry),
                Ok(Grant::Slot) => self.pool.free_slot(),
                Err(_) => {}
            }
        }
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

    /// Takes an idle connection, opens one if the pool and the upstream have room, or queues (FIFO) for at most
    /// `wait`. The timeout covers the queue only; opening a connection is bounded by the connector's own timeout.
    /// Safe to drop at any await point.
    pub async fn checkout(self: &Arc<Self>, wait: Duration) -> Result<Checkout<C>, CheckoutError> {
        let deadline = Instant::now() + wait;
        let mut expired = Vec::new();
        let step = {
            let mut st = lock(&self.shared);
            let now = Instant::now();
            let i = self.index;
            let mut found = None;
            while let Some(e) = st.pools[i].idle.pop() {
                if self.is_expired(&e, now) {
                    st.free_one(i);
                    expired.push(e);
                } else {
                    found = Some(e);
                    break;
                }
            }
            if let Some(e) = found {
                Step::Ready(e)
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
                Step::Wait(rx)
            }
        };
        drop(expired);

        let slot = match step {
            Step::Ready(e) => return Ok(self.checked_out(e)),
            Step::Open => SlotGuard::new(self),
            Step::Wait(rx) => {
                let mut waiting = Waiting {
                    rx: Some(rx),
                    pool: self.clone(),
                };
                match waiting.recv(deadline).await {
                    // A connection already owns its slot and budget unit.
                    Some(Grant::Conn(e)) => return Ok(self.checked_out(e)),
                    Some(Grant::Slot) => SlotGuard::new(self),
                    None => return Err(CheckoutError::WaitTimeout),
                }
            }
        };
        match self.connector.connect(&self.config).await {
            Ok(conn) => {
                slot.disarm();
                let now = Instant::now();
                Ok(self.checked_out(Entry {
                    conn,
                    created: now,
                    released: now,
                }))
            }
            Err(e) => Err(CheckoutError::Connect(e)),
        }
    }

    fn checked_out(self: &Arc<Self>, entry: Entry<C::Conn>) -> Checkout<C> {
        Checkout {
            entry: Some(entry),
            pool: self.clone(),
        }
    }

    fn is_expired(&self, e: &Entry<C::Conn>, now: Instant) -> bool {
        e.released + self.idle_timeout <= now || e.created + self.lifetime <= now
    }

    /// Frees a slot and budget unit and offers the budget to waiting pools.
    fn free_slot(&self) {
        let mut st = lock(&self.shared);
        st.free_one(self.index);
        st.dispatch_budget();
    }

    /// Returns a connection to this pool: to the first waiter, else to the idle list. A connection past its
    /// lifetime is closed instead.
    fn give_back(self: &Arc<Self>, mut entry: Entry<C::Conn>) {
        let now = Instant::now();
        let mut closing = None;
        let mut start_reaper = false;
        {
            let mut st = lock(&self.shared);
            if entry.created + self.lifetime <= now {
                st.free_one(self.index);
                st.dispatch_budget();
                closing = Some(entry);
            } else {
                entry.released = now;
                if let Some(e) = st.hand_conn(self.index, entry) {
                    let p = &mut st.pools[self.index];
                    p.idle.push(e);
                    if !p.reaper {
                        p.reaper = true;
                        start_reaper = true;
                    }
                }
            }
        }
        drop(closing);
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
                st.dispatch_budget();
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
        drop(closing);
        next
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
    Ready(Entry<T>),
    Open,
    Wait(oneshot::Receiver<Grant<T>>),
}

/// A server connection on loan from exactly one pool. There is no constructor outside this module and no way to
/// give the connection to another pool.
pub struct Checkout<C: Connector> {
    entry: Option<Entry<C::Conn>>,
    pool: Arc<Pool<C>>,
}

impl<C: Connector> Checkout<C> {
    /// Returns the connection to the idle list of its own pool (or to the first waiter).
    pub fn release(mut self) {
        if let Some(entry) = self.entry.take() {
            self.pool.give_back(entry);
        }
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
        drops: Arc<AtomicUsize>,
    }
    impl Drop for FakeConn {
        fn drop(&mut self) {
            self.drops.fetch_add(1, SeqCst);
        }
    }

    #[derive(Clone, Default)]
    struct Fake {
        opens: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
        fail: Arc<AtomicBool>,
        gate: Option<Arc<Notify>>,
    }
    impl Connector for Fake {
        type Conn = FakeConn;
        async fn connect(&self, _pool: &PoolConfig) -> Result<FakeConn, ServerError> {
            if let Some(g) = &self.gate {
                g.notified().await;
            }
            if self.fail.load(SeqCst) {
                return Err(ServerError::Timeout);
            }
            let id = self.opens.fetch_add(1, SeqCst);
            Ok(FakeConn {
                id,
                drops: self.drops.clone(),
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
        }
    }

    fn setup(pools: &[(&str, usize)], upstream_max: usize) -> (Registry<Fake>, Fake) {
        let fake = Fake::default();
        let reg = Registry::new(
            &config(pools, upstream_max, NodeConfig::default()),
            fake.clone(),
        );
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
        let reg = Registry::new(&config(&[("a", 1)], 1, NodeConfig::default()), fake.clone());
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
        let (reg, _fake) = setup(&[("a", 5), ("b", 5)], 4);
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
        let reg = Registry::new(&config(&[("a", 1)], 1, node), fake.clone());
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
}
