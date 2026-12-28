mod checkout;
mod closing;
mod reload;
mod sharing;

use super::books::{Grant, Waiter};
use super::*;
use crate::config::ConfigError;
use crate::config::{Config, NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls};
use crate::secret::Secret;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, oneshot};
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
    lingers: Arc<AtomicU64>,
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
    delay_ms: Arc<AtomicU64>,
    /// How long the server takes to let go of a connection that is closed, in ms.
    lingers: Arc<AtomicU64>,
    /// Ids of the connections that died.
    dead: Arc<Mutex<Vec<usize>>>,
    /// Connections closed on purpose (each is a drop as well).
    closes: Arc<AtomicUsize>,
    /// The most connections that were open at once, those the server had yet to let go of included: of all pools, and of
    /// `a`.
    peak: Arc<AtomicUsize>,
    a_opens: Arc<AtomicUsize>,
    a_peak: Arc<AtomicUsize>,
}

impl Connector for Fake {
    type Conn = FakeConn;
    fn belongs_to(conn: &FakeConn, key: &PoolKey) -> bool {
        &conn.key == key
    }
    fn is_usable(conn: &mut FakeConn) -> bool {
        !conn.dead.lock().unwrap().contains(&conn.id)
    }
    fn close(conn: FakeConn, goodbye: bool) -> impl Future<Output = ()> + Send + 'static {
        if goodbye {
            conn.closes.fetch_add(1, SeqCst);
        }
        let lingers = conn.lingers.load(SeqCst);
        async move {
            if lingers > 0 {
                tokio::time::sleep(Duration::from_millis(lingers)).await;
            }
            drop(conn);
        }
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
        self.peak.fetch_max(self.live(), SeqCst);
        if pool.key.database == "a" {
            let opened = self.a_opens.fetch_add(1, SeqCst) + 1;
            let live = opened - self.a_drops.load(SeqCst);
            self.a_peak.fetch_max(live, SeqCst);
        }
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
            lingers: self.lingers.clone(),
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
            max_clients: None,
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

fn waiter<T>(ticket: u64, tx: oneshot::Sender<Grant<T>>) -> Waiter<T> {
    Waiter { ticket, tx }
}

fn load_of(units: usize) -> Arc<watch::Sender<Load>> {
    let paused = false;
    let closing = 0;
    let load = Load {
        units,
        closing,
        paused,
    };
    Arc::new(watch::Sender::new(load))
}

fn stats(idle: usize, active: usize, waiting: usize) -> PoolStats {
    PoolStats {
        idle,
        active,
        waiting,
    }
}

impl Fake {
    /// Connections open now.
    fn live(&self) -> usize {
        self.opens.load(SeqCst) - self.drops.load(SeqCst)
    }
}

/// Puts what `change` makes of the configuration in force.
async fn apply<C: Connector>(reg: &Registry<C>, change: impl FnOnce(&mut Config)) {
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
