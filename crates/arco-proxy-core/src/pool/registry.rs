use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};

use tokio::sync::watch;

use crate::auth::ScramVerifier;
use crate::config::{Config, ConfigDiff, ConfigError, PoolChange, PoolKey, Upstream};
use crate::log::{self, Level, Value};
use crate::stats::{self, UpstreamSnapshot};

use super::books::{Load, Shared, UpstreamState, lock};
use super::{Connector, Pool, ServerSettings, close_all};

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
    /// Of the removed pools that still have something open. A connection being closed outlives its pool.
    former_loads: Vec<(PoolKey, Weak<watch::Sender<Load>>)>,
    /// Removed upstreams, each alive as long as a connection is counted in it: if the name comes back meanwhile, so
    /// does what is open.
    former_upstreams: BTreeMap<String, Weak<Mutex<UpstreamState<C::Conn>>>>,
}

/// An upstream, for the pools that point at it.
pub(super) struct Place<T> {
    pub(super) books: Shared<T>,
    /// Where it is. Replaced only when that changes, so its `upstream_max` may be out of date: the books have the one in
    /// force.
    pub(super) target: Arc<Upstream>,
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
pub(super) struct Unsettled<T>(HashMap<*const Mutex<UpstreamState<T>>, Shared<T>>);

impl<T> Unsettled<T> {
    pub(super) fn add(&mut self, books: &Shared<T>) {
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
                former_loads: Vec::new(),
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

    /// Closes the idle connections of every pool. For the end of the process, when no client is left to return one: it
    /// tells the servers and does not wait until they have let go.
    pub fn close_idle(&self) {
        for pool in self.pools() {
            let idle = pool.with_books(|st, i, _| st.evict_all(i));
            close_all::<C>(idle.into_iter().flatten());
        }
    }

    pub(super) fn put_in_force(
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
        let mut former_loads = old.former_loads.clone();
        for key in &diff.removed {
            if let Some(pool) = old.pools.get(key) {
                if let Some(books) = pool.withdraw() {
                    unsettled.add(&books);
                }
                former_pools.push(Arc::downgrade(pool));
                former_loads.push((key.clone(), Arc::downgrade(&pool.load)));
            }
        }
        former_pools.retain(|p| p.strong_count() > 0);
        // Nothing is opened for a removed pool, so one that has nothing is done with.
        former_loads.retain(|(_, l)| l.upgrade().is_some_and(|l| l.borrow().units > 0));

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
                    // this name never goes back and those clients count against its `max_clients`.
                    let counters = former.first().map(|f| f.counters.clone());
                    let counters =
                        counters.unwrap_or_else(|| Arc::new(stats::Pool::new(p.key.clone())));
                    let former = former_loads.iter().filter(|(key, _)| *key == p.key);
                    let former = former.filter_map(|(_, load)| load.upgrade()).collect();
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
            former_loads,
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
                ("clients", Value::Bool(change.clients)),
            ];
            let [size, password, target, clients] = kinds;
            let fields = [database, user, size, password, target, clients];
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
            former_loads: old.former_loads.clone(),
            former_upstreams: old.former_upstreams.clone(),
        });
    }
}

pub(super) fn pool_fields(key: &PoolKey) -> [(&'static str, Value<'_>); 2] {
    [
        ("database", Value::Str(&key.database)),
        ("user", Value::Str(&key.user)),
    ]
}
