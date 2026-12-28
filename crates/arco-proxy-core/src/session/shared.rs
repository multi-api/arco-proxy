use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::cancel::CancelRegistry;
use crate::config::{ClientTls, Config, ConfigDiff, ConfigError};
use crate::memory::{Budget, Full, Reservation};
use crate::pool::{Connector, DERIVING_FAILED, Pool, Registry};
use crate::stats::Refusal;
use crate::{admin, stats};

use super::events::Events;
#[cfg(doc)]
use super::serve_client;
use super::statements::StatementKey;
use super::{AuthLimiter, NO_RANDOMNESS, events};

/// How far the shutdown is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Phase {
    Serving,
    /// Clients are told to go once they are outside a transaction.
    Draining,
    /// Whoever is left is cut.
    Ending,
}

/// Waits until the shutdown is in `phase` or past it. Safe to drop at any time.
pub(super) async fn reached(shutdown: &mut watch::Receiver<Phase>, phase: Phase) {
    // An error means that `Shared` is gone, which sessions hold.
    let _ = shutdown.wait_for(|now| *now >= phase).await;
}

/// What came of the configurations read so far.
#[derive(Debug, Clone)]
pub(crate) struct ConfigState {
    /// 1 for the one read at the start, one more for each reload.
    pub generation: u64,
    /// Why the last one was rejected, if it was.
    pub error: Option<String>,
}

/// State shared by every session of the node.
pub struct Shared<C: Connector> {
    /// The pools and the configuration in force.
    pub registry: Registry<C>,
    pub cancels: CancelRegistry,
    pub auth_limiter: AuthLimiter,
    /// Key for the salts shown to unknown (database, user) pairs; random per process, from the OS RNG.
    pub(super) unknown_secret: Zeroizing<[u8; 32]>,
    /// Key of the server-side statement names; random per process, from the OS RNG.
    pub(super) statement_key: StatementKey,
    pub(super) tls: Option<TlsAcceptor>,
    /// Sockets that have not finished authentication, and authenticated clients. A socket is in one of them; while it
    /// moves it is in both, never in neither.
    unauthenticated: Arc<AtomicUsize>,
    pub(super) clients: Arc<AtomicUsize>,
    /// `memory_limit`: what the clients of all pools make the node hold.
    memory: Budget,
    /// The smallest `prepared_cache_size` there has been. A server connection keeps the size it was opened with.
    pub(super) smallest_cache: AtomicUsize,
    pub(crate) stats: Arc<stats::Node>,
    pub(super) events: Events,
    /// Connections being served, from their first step until their last line is in the log.
    pub(super) serving: Arc<AtomicUsize>,
    pub(super) shutdown: watch::Sender<Phase>,
    /// Clients cut because the shutdown did not wait for them any longer.
    pub(super) cut: AtomicUsize,
    /// Held by the one [`Self::reload`] at work.
    reloading: tokio::sync::Mutex<()>,
    config_state: Mutex<ConfigState>,
    pub(crate) admin: admin::State,
}

impl<C: Connector> Shared<C> {
    /// Validates `config`, builds the pools and the client TLS acceptor, and derives the SCRAM verifiers on a
    /// blocking thread (4096 PBKDF2 rounds each).
    pub async fn new(config: Arc<Config>, connector: C) -> Result<Self, ConfigError> {
        config.check()?;
        let tls = config
            .node
            .client_tls
            .as_ref()
            .map(tls_acceptor)
            .transpose()?;
        let mut unknown_secret = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut unknown_secret[..])
            .map_err(|_| ConfigError::Internal(NO_RANDOMNESS))?;
        let statement_key = StatementKey::random().ok_or(ConfigError::Internal(NO_RANDOMNESS))?;
        let stats = Arc::new(stats::Node::new());
        // Each verifier is derived once, so a pool's salt is stable for as long as its password is.
        let registry = tokio::task::spawn_blocking(move || Registry::new(&config, connector))
            .await
            .map_err(|_| ConfigError::Internal(DERIVING_FAILED))??;
        let cache = registry.config().node.prepared_cache_size;
        events::config_loaded(&registry.config());
        Ok(Self {
            registry,
            cancels: CancelRegistry::new(),
            auth_limiter: AuthLimiter::new(),
            unknown_secret,
            statement_key,
            tls,
            unauthenticated: Arc::default(),
            clients: Arc::default(),
            memory: Budget::new(),
            smallest_cache: AtomicUsize::new(cache),
            events: Events::new(stats.clone()),
            stats,
            serving: Arc::default(),
            shutdown: watch::Sender::new(Phase::Serving),
            cut: AtomicUsize::new(0),
            reloading: tokio::sync::Mutex::default(),
            config_state: Mutex::new(ConfigState {
                generation: 1,
                error: None,
            }),
            admin: admin::State::default(),
        })
    }

    /// Reserves `bytes` for the data of a client of `pool`, if they fit in `memory_limit` and in the pool's share of it.
    pub(super) fn reserve(&self, pool: &stats::Pool, bytes: usize) -> Result<Reservation, Full> {
        let limit = self.config().node.memory_limit;
        self.memory.reserve(&pool.memory, bytes, limit)
    }

    /// The configuration in force. A limit or timeout is read here each time it is needed: it may have changed
    /// by the next time. Not to be held while waiting for a client, or a replaced configuration stays in memory with its
    /// passwords.
    pub fn config(&self) -> Arc<Config> {
        self.registry.config()
    }

    /// Puts `new` in force (see [`Registry::apply`]) and returns what changed. If it is not valid, nothing changes and
    /// the reason is kept for [`Self::snapshot`]. Either way the log says so. Reloads run one after the other, in the
    /// order of the calls: the last one wins. Dropping the future before it is done changes nothing.
    ///
    /// Whoever reads configurations from a file has to do so in turns as well, or an older content may come last.
    pub async fn reload(&self, new: Config) -> Result<ConfigDiff, ConfigError> {
        let _one = self.reloading.lock().await;
        let applied = self.apply(Arc::new(new)).await;
        match &applied {
            Ok(diff) => {
                let generation = {
                    let mut state = self.lock_config_state();
                    state.generation += 1;
                    state.error = None;
                    state.generation
                };
                events::config_reloaded(generation, &self.config(), diff);
            }
            Err(e) => self.reject_config(e),
        }
        applied
    }

    async fn apply(&self, new: Arc<Config>) -> Result<ConfigDiff, ConfigError> {
        new.check()?;
        let diff = self.config().diff(&new);
        // The running certificate stays, but the file must be one the proxy can be restarted with.
        if let Some(tls) = &new.node.client_tls {
            tls_acceptor(tls)?;
        }
        // Before any connection has it.
        let cache = new.node.prepared_cache_size;
        self.smallest_cache.fetch_min(cache, Ordering::Relaxed);
        self.registry.apply(new, &diff).await?;
        Ok(diff)
    }

    /// Records and logs that a configuration was not even fit to be given to [`Self::reload`].
    pub fn reject_config(&self, e: &ConfigError) {
        self.lock_config_state().error = Some(e.to_string());
        events::config_rejected(e);
    }

    fn lock_config_state(&self) -> std::sync::MutexGuard<'_, ConfigState> {
        let state = self.config_state.lock();
        state.unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn config_state(&self) -> ConfigState {
        self.lock_config_state().clone()
    }

    /// Starts a graceful shutdown. Clients outside a transaction, those waiting for a server connection included, get
    /// `FATAL 57P01` now and the others when their transaction ends. A login in progress is let finish, within its
    /// `startup_timeout`, and its client told then.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(Phase::Draining);
    }

    /// Ends it: the clients that are left are cut, and their server connections closed with `Terminate`.
    pub fn end_shutdown(&self) {
        self.shutdown.send_replace(Phase::Ending);
    }

    /// Whether a shutdown has begun.
    pub fn shutting_down(&self) -> bool {
        *self.shutdown.borrow() >= Phase::Draining
    }

    /// Waits until a shutdown begins.
    pub(crate) fn shutdown_begun(&self) -> impl Future<Output = ()> + Send + use<C> {
        let mut shutdown = self.shutdown.subscribe();
        async move { reached(&mut shutdown, Phase::Draining).await }
    }

    /// Clients cut by [`Self::end_shutdown`].
    pub fn clients_cut(&self) -> usize {
        self.cut.load(Ordering::SeqCst)
    }

    /// Counts the socket just accepted from `peer` against `max_unauthenticated` and starts its `startup_timeout`.
    /// `None`: the cap is reached and the socket is to be closed at once.
    pub fn admit(&self, peer: SocketAddr) -> Option<Unauthenticated> {
        let max = self.config().node.max_unauthenticated;
        let Some(place) = Place::take(&self.unauthenticated, max) else {
            self.events.refused(Refusal::MaxUnauthenticated, peer);
            return None;
        };
        Some(Unauthenticated {
            _place: place,
            since: Instant::now(),
        })
    }

    /// Takes the places of a client that has proved its password: the node's, then the one in `pool`, within the limits
    /// in force now. A refusal leaves nothing taken.
    pub(super) fn take_places(&self, pool: &Pool<C>) -> Result<Places, NoPlace> {
        let max = self.config().node.max_clients;
        let node = Place::take(&self.clients, max).ok_or(NoPlace::Node)?;
        // Without a limit it counts all the same: a reload may set one.
        let max = pool.config().max_clients.unwrap_or(usize::MAX);
        let in_pool = Place::take(&pool.counters().clients, max).ok_or(NoPlace::Pool)?;
        Ok(Places {
            _node: node,
            _pool: in_pool,
        })
    }

    /// Authenticated clients.
    pub fn clients(&self) -> usize {
        self.clients.load(Ordering::SeqCst)
    }

    /// Sockets that have not finished authentication.
    pub fn unauthenticated(&self) -> usize {
        self.unauthenticated.load(Ordering::SeqCst)
    }

    /// Bytes of client data reserved against `memory_limit`.
    pub fn memory_used(&self) -> usize {
        self.memory.used()
    }

    /// Logs the counts that the rate limits of repeated events are holding back: those whose window has ended, or
    /// `all` of them. To be called about once a second, and with `all` before the process ends.
    pub fn report_held_events(&self, all: bool) {
        self.events.report_held(all);
        self.admin.report_held(all);
    }

    /// Logs that accepting a connection failed.
    pub fn accept_failed(&self, e: &std::io::Error) {
        self.events.accept_failed(e);
    }

    /// Connections whose [`serve_client`] has started and not yet logged its end. A socket leaves
    /// [`Self::open_sockets`] before that line, so a shutdown waits for both to be zero.
    pub fn serving(&self) -> usize {
        self.serving.load(Ordering::SeqCst)
    }

    /// Client sockets, authenticated or not. Zero only if there is none: one that logs in between the two reads is
    /// counted twice, not missed, because the count it leaves is read first.
    pub fn open_sockets(&self) -> usize {
        let unauthenticated = self.unauthenticated();
        unauthenticated + self.clients()
    }
}

const CERT_FILE: &str = "node.tls.cert_file";

fn tls_acceptor(t: &ClientTls) -> Result<TlsAcceptor, ConfigError> {
    let certs = CertificateDer::pem_slice_iter(&t.cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ConfigError::setting(CERT_FILE, "not valid PEM"))?;
    if certs.is_empty() {
        return Err(ConfigError::setting(CERT_FILE, "contains no certificate"));
    }
    let key = PrivateKeyDer::from_pem_slice(t.key_pem.expose().as_bytes())
        .map_err(|_| ConfigError::setting("node.tls.key_file", "no valid PEM private key"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ConfigError::setting("node.tls", "TLS setup failed"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| {
            ConfigError::setting(
                "node.tls",
                "the certificate and key do not match or are unsupported",
            )
        })?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// One place in a capped count, given back on drop.
pub(crate) struct Place(Arc<AtomicUsize>);

impl Place {
    /// Checks the cap and takes the place in one step, so that a burst cannot exceed it.
    pub(crate) fn take(count: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(count.clone()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The places of a logged-in client among `max_clients` of the node and of its pool, given back on drop.
pub(super) struct Places {
    _node: Place,
    _pool: Place,
}

/// Whose `max_clients` is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoPlace {
    Node,
    Pool,
}

/// An accepted socket that has not finished authentication, counted against `max_unauthenticated` until this is
/// dropped. From [`Shared::admit`].
pub struct Unauthenticated {
    _place: Place,
    /// When the socket was accepted.
    pub(super) since: Instant,
}
