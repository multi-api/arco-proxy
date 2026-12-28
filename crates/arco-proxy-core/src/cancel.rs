//! Cancel requests. Each client gets its own (process id, secret key) pair in BackendKeyData; the server's own pair is
//! never shown to a client. While a client holds a server connection its pair is linked to that connection's
//! [`ServerTarget`], and a CancelRequest with the right key is forwarded there; at any other time it does nothing.
//!
//! A cancel already on its way to a server must not land after the connection was handed to another client. So a
//! cancel in flight holds its client's link: [`CancelRegistry::unlink`] removes the link at once (no later cancel finds
//! it), and [`Unlinked::settled`] waits until the cancels already sent have completed, which the server signals by
//! closing the cancel connection once it has processed the request. Past [`SETTLE_TIMEOUT`] the caller discards the
//! server connection instead of releasing it.
//!
//! CancelRequest needs no login, so it is bounded: the key comparison is constant-time, a wrong key or unknown pid is
//! silent, at most [`MAX_CANCELS_IN_PROGRESS`] cancel connections to servers are open at once across the process, and
//! fewer (`cancel_permits_per_pool`) for the clients of one pool, so that no tenant can use up the bound of all
//! (requests beyond either are dropped), and each is bounded by [`CANCEL_TIMEOUT`]. Cancel connections never go
//! through the pools and do not count against `upstream_max`. Keys are never logged and no `Debug` output here shows
//! one.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use rand::TryRngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::config::{PoolKey, UpstreamTls};
use crate::server::negotiate_tls;
use crate::stats::Client;

/// Key length for protocol 3.0 clients.
pub const KEY_LEN_3_0: usize = 4;
/// Key length for protocol 3.2 clients.
pub const KEY_LEN_3_2: usize = 32;
/// Cancel connections to servers open at once, across the process; further cancel requests are dropped.
pub const MAX_CANCELS_IN_PROGRESS: usize = 16;
/// Bound on one cancel connection to a server: connect, TLS, request and the server closing it.
pub const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on waiting for the cancels in flight to a server connection that is being released.
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
const CANCEL_REQUEST_CODE: u32 = 80_877_102;

/// Where a server connection lives and its cancel key: what a CancelRequest for it needs. `Debug` omits the key.
pub struct ServerTarget {
    /// The pool the server connection belongs to.
    pub pool: PoolKey,
    /// The address the server connection is connected to (not a new DNS lookup).
    pub addr: SocketAddr,
    /// TLS mode and verification of the upstream, as for the server connection.
    pub tls: UpstreamTls,
    /// Host name the certificate is verified against.
    pub host: String,
    pub backend_pid: i32,
    /// The server's cancel key from BackendKeyData. A secret.
    pub backend_key: Bytes,
}

impl fmt::Debug for ServerTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTarget")
            .field("pool", &self.pool)
            .field("addr", &self.addr)
            .field("host", &self.host)
            .field("backend_pid", &self.backend_pid)
            .finish_non_exhaustive()
    }
}

/// A client's link to the server connection it holds.
struct Link {
    target: Arc<ServerTarget>,
    /// Cloned by each cancel in flight and dropped when it completes.
    held: mpsc::Sender<()>,
    /// Yields `None` once the link and every clone of `held` are gone.
    done: mpsc::Receiver<()>,
}

struct Entry {
    key: Bytes,
    client: Arc<Client>,
    link: Option<Link>,
}

type Entries = Arc<Mutex<HashMap<i32, Entry>>>;
type PerPool = Arc<Mutex<HashMap<PoolKey, usize>>>;

/// One cancel in progress of a pool. Dropping it gives the place back.
struct PoolPermit {
    pool: PoolKey,
    per_pool: PerPool,
}

impl PoolPermit {
    fn try_acquire(per_pool: &PerPool, pool: &PoolKey, max: usize) -> Option<Self> {
        let mut counts = lock(per_pool);
        let count = counts.get(pool).copied().unwrap_or(0);
        if count >= max {
            return None;
        }
        counts.insert(pool.clone(), count + 1);
        Some(Self {
            pool: pool.clone(),
            per_pool: per_pool.clone(),
        })
    }
}

impl Drop for PoolPermit {
    fn drop(&mut self) {
        let mut counts = lock(&self.per_pool);
        if let Some(count) = counts.get_mut(&self.pool) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.pool);
            }
        }
    }
}

/// Issues cancel keys, links them to server connections and forwards cancel requests. Clones share the registry.
#[derive(Clone)]
pub struct CancelRegistry {
    entries: Entries,
    in_progress: Arc<Semaphore>,
    /// Cancels in progress of each pool that has any.
    per_pool: PerPool,
}

impl fmt::Debug for CancelRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries = lock(&self.entries);
        f.debug_struct("CancelRegistry")
            .field("clients", &entries.len())
            .field(
                "linked",
                &entries.values().filter(|e| e.link.is_some()).count(),
            )
            .finish()
    }
}

/// A registered (pid, key) pair. Dropping it removes the entry. `Debug` omits the key.
pub struct CancelKey {
    pid: i32,
    key: Bytes,
    entries: Entries,
}

impl CancelKey {
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// The secret key. Never log it.
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

impl fmt::Debug for CancelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelKey")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl Drop for CancelKey {
    fn drop(&mut self) {
        lock(&self.entries).remove(&self.pid);
    }
}

/// A removed link, with the cancels that were in flight on it. Wait with [`Unlinked::settled`] before the server
/// connection goes to anyone else; dropping it is fine when the connection is closed instead.
#[must_use = "wait for `settled` before releasing the server connection, or close the connection"]
pub struct Unlinked {
    done: Option<mpsc::Receiver<()>>,
}

impl fmt::Debug for Unlinked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unlinked")
            .field("was_linked", &self.done.is_some())
            .finish()
    }
}

impl Unlinked {
    /// Waits until every cancel that was in flight on the link has completed. `false`: some did not within
    /// [`SETTLE_TIMEOUT`], and the server connection must be closed rather than released.
    pub async fn settled(self) -> bool {
        let Some(mut done) = self.done else {
            return true;
        };
        // Nothing is ever sent: `recv` ends with `None` once the last sender is gone.
        tokio::time::timeout(SETTLE_TIMEOUT, done.recv())
            .await
            .is_ok()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Random bytes from the operating system. A failing OS RNG leaves nothing safe to do, so it panics.
fn os_random(buf: &mut [u8]) {
    OsRng
        .try_fill_bytes(buf)
        .expect("the operating system's random number generator failed");
}

/// A cancel allowed to go: its target, its hold on the link and its share of the bounds of its pool and the process.
struct Job {
    target: Arc<ServerTarget>,
    _held: mpsc::Sender<()>,
    _pool_permit: PoolPermit,
    _permit: OwnedSemaphorePermit,
}

impl Default for CancelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelRegistry {
    pub fn new() -> Self {
        Self {
            entries: Entries::default(),
            in_progress: Arc::new(Semaphore::new(MAX_CANCELS_IN_PROGRESS)),
            per_pool: PerPool::default(),
        }
    }

    /// Every registered client and its pid. The lock is held for a copy of the references only.
    pub(crate) fn clients(&self) -> Vec<(i32, Arc<Client>)> {
        // Room for them all, and for some that come meanwhile, is made before the lock is taken for the copy.
        let expected = lock(&self.entries).len();
        let mut clients = Vec::with_capacity(expected + expected / 8 + 16);
        let entries = lock(&self.entries);
        clients.extend(entries.iter().map(|(pid, e)| (*pid, e.client.clone())));
        clients
    }

    /// Issues a pair with a positive pid unique among live entries and a random key of `key_len` bytes
    /// ([`KEY_LEN_3_0`] or [`KEY_LEN_3_2`]). `client` is listed by [`Self::clients`] until the pair is dropped.
    pub(crate) fn register(&self, key_len: usize, client: Arc<Client>) -> CancelKey {
        let mut key = vec![0u8; key_len];
        os_random(&mut key);
        let key = Bytes::from(key);
        let mut entries = lock(&self.entries);
        let pid = loop {
            let mut raw = [0u8; 4];
            os_random(&mut raw);
            let pid = (u32::from_be_bytes(raw) & 0x7FFF_FFFF) as i32;
            if pid != 0 && !entries.contains_key(&pid) {
                break pid;
            }
        };
        entries.insert(
            pid,
            Entry {
                key: key.clone(),
                client,
                link: None,
            },
        );
        CancelKey {
            pid,
            key,
            entries: self.entries.clone(),
        }
    }

    /// Links client `pid` to the server connection it has just checked out. Ignored for a pid that is not registered.
    pub fn link(&self, pid: i32, target: Arc<ServerTarget>) {
        if let Some(entry) = lock(&self.entries).get_mut(&pid) {
            let (held, done) = mpsc::channel(1);
            entry.link = Some(Link { target, held, done });
        }
    }

    /// Removes client `pid`'s link at once; the result waits for the cancels already in flight on it.
    pub fn unlink(&self, pid: i32) -> Unlinked {
        let link = lock(&self.entries)
            .get_mut(&pid)
            .and_then(|e| e.link.take());
        Unlinked {
            done: link.map(|Link { done, .. }| done),
        }
    }

    /// Handles a CancelRequest: if `key` is client `pid`'s key and the client holds a server connection, opens a
    /// connection to that server (not through the pools), sends it a CancelRequest with the server's own key and waits
    /// for the server to close it, within [`CANCEL_TIMEOUT`]. Silent on any mismatch, and when the pool or the process
    /// has as many cancels in progress as it may: `max_per_pool` (the setting `cancel_permits_per_pool`) for the pool.
    pub async fn cancel(&self, pid: i32, key: &[u8], max_per_pool: usize) {
        let Some(job) = self.start(pid, key, max_per_pool) else {
            return;
        };
        // Any failure is as silent as a mismatch: the client gets no answer either way.
        let _ = tokio::time::timeout(CANCEL_TIMEOUT, send_cancel(&job.target)).await;
    }

    fn start(&self, pid: i32, key: &[u8], max_per_pool: usize) -> Option<Job> {
        let entries = lock(&self.entries);
        let entry = entries.get(&pid)?;
        let key_ok = entry.key.len() == key.len() && bool::from(entry.key[..].ct_eq(key));
        let link = entry.link.as_ref().filter(|_| key_ok)?;
        let pool_permit = PoolPermit::try_acquire(&self.per_pool, &link.target.pool, max_per_pool)?;
        let permit = self.in_progress.clone().try_acquire_owned().ok()?;
        entry.client.pool.cancels.inc();
        Some(Job {
            target: link.target.clone(),
            _held: link.held.clone(),
            _pool_permit: pool_permit,
            _permit: permit,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.entries).len()
    }
}

/// CancelRequest for a server: the server's pid and its key as it gave it (4 bytes with protocol 3.0, which is what
/// the proxy speaks to servers; longer keys fit the same layout).
fn cancel_request(pid: i32, key: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(12 + key.len());
    p.extend_from_slice(&((12 + key.len()) as u32).to_be_bytes());
    p.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(key);
    p
}

async fn send_cancel(target: &ServerTarget) -> io::Result<()> {
    let packet = cancel_request(target.backend_pid, &target.backend_key);
    let tcp = TcpStream::connect(target.addr).await?;
    let _ = tcp.set_nodelay(true);
    crate::sockopt::server(&tcp);
    match &target.tls {
        UpstreamTls::Disable => deliver(tcp, &packet).await,
        tls => {
            let stream = negotiate_tls(tcp, &target.host, tls)
                .await
                .map_err(|_| io::Error::other("TLS with the server failed"))?;
            deliver(stream, &packet).await
        }
    }
}

/// Writes the request and reads until the server closes the connection, which it does once it has processed it.
async fn deliver<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, packet: &[u8]) -> io::Result<()> {
    s.write_all(packet).await?;
    s.flush().await?;
    let mut sink = [0u8; 64];
    while s.read(&mut sink).await? != 0 {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats;

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    use tokio::net::TcpListener;

    const BACKEND_PID: i32 = 4242;
    const BACKEND_KEY: [u8; 4] = [1, 2, 3, 4];
    const PER_POOL: usize = 4;

    /// What the fake server does with each cancel connection once it has read the request.
    #[derive(Clone, Copy)]
    enum Script {
        /// Closes at once, as PostgreSQL does after processing the request.
        Close,
        /// Holds the connection this long, then closes.
        HoldFor(Duration),
        /// Never closes.
        Hold,
    }

    struct FakeServer {
        addr: SocketAddr,
        /// Each CancelRequest received, as raw bytes.
        requests: mpsc::UnboundedReceiver<Vec<u8>>,
        /// Connections accepted so far.
        accepted: Arc<AtomicUsize>,
        /// Set once the server has closed a connection it was holding.
        closed: Arc<AtomicBool>,
    }

    async fn fake_server(script: Script) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, requests) = mpsc::unbounded_channel();
        let accepted = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let (acc, cl) = (accepted.clone(), closed.clone());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                acc.fetch_add(1, Ordering::SeqCst);
                let (tx, cl) = (tx.clone(), cl.clone());
                tokio::spawn(async move {
                    let mut len = [0u8; 4];
                    s.read_exact(&mut len).await.unwrap();
                    let mut rest = vec![0u8; u32::from_be_bytes(len) as usize - 4];
                    s.read_exact(&mut rest).await.unwrap();
                    let mut packet = len.to_vec();
                    packet.extend_from_slice(&rest);
                    let _ = tx.send(packet);
                    match script {
                        Script::Close => {}
                        Script::HoldFor(d) => {
                            tokio::time::sleep(d).await;
                            cl.store(true, Ordering::SeqCst);
                        }
                        Script::Hold => std::future::pending::<()>().await,
                    }
                    drop(s);
                });
            }
        });
        FakeServer {
            addr,
            requests,
            accepted,
            closed,
        }
    }

    fn client() -> Arc<Client> {
        client_of("a")
    }

    fn client_of(database: &str) -> Arc<Client> {
        let pool = stats::Pool::new(PoolKey {
            database: database.into(),
            user: "u".into(),
        });
        Arc::new(Client::new(
            Arc::new(pool),
            "127.0.0.1:1".parse().unwrap(),
            false,
            tokio::time::Instant::now(),
        ))
    }

    fn target(addr: SocketAddr) -> Arc<ServerTarget> {
        target_of("a", addr)
    }

    /// A connection of the pool of database `database`.
    fn target_of(database: &str, addr: SocketAddr) -> Arc<ServerTarget> {
        Arc::new(ServerTarget {
            pool: PoolKey {
                database: database.into(),
                user: "u".into(),
            },
            addr,
            tls: UpstreamTls::Disable,
            host: "127.0.0.1".into(),
            backend_pid: BACKEND_PID,
            backend_key: Bytes::from_static(&BACKEND_KEY),
        })
    }

    fn expected_request() -> Vec<u8> {
        let mut p = 16u32.to_be_bytes().to_vec();
        p.extend_from_slice(&80_877_102u32.to_be_bytes());
        p.extend_from_slice(&BACKEND_PID.to_be_bytes());
        p.extend_from_slice(&BACKEND_KEY);
        p
    }

    /// Nothing reaches the fake server within a short while.
    async fn assert_nothing_sent(server: &mut FakeServer) {
        let got = tokio::time::timeout(Duration::from_millis(200), server.requests.recv()).await;
        assert!(got.is_err(), "no cancel may reach the server");
        assert_eq!(server.accepted.load(Ordering::SeqCst), 0, "no connection");
    }

    #[tokio::test]
    async fn wrong_key_does_nothing() {
        let mut server = fake_server(Script::Close).await;
        let reg = CancelRegistry::new();
        let client = client();
        let k = reg.register(KEY_LEN_3_2, client.clone());
        reg.link(k.pid(), target(server.addr));

        let mut wrong = k.key().to_vec();
        wrong[0] ^= 1;
        reg.cancel(k.pid(), &wrong, PER_POOL).await;
        reg.cancel(k.pid(), &k.key()[..KEY_LEN_3_0], PER_POOL).await;
        reg.cancel(k.pid(), &[], PER_POOL).await;
        reg.cancel(k.pid() ^ 1, k.key(), PER_POOL).await;
        assert_nothing_sent(&mut server).await;
        assert_eq!(client.pool.cancels.get(), 0);

        // The right key reaches the server, in the format of the server's protocol.
        reg.cancel(k.pid(), k.key(), PER_POOL).await;
        assert_eq!(server.requests.recv().await.unwrap(), expected_request());
        assert_eq!(client.pool.cancels.get(), 1);
    }

    #[tokio::test]
    async fn unlinked_client_does_nothing() {
        let mut server = fake_server(Script::Close).await;
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_0, client());
        reg.cancel(k.pid(), k.key(), PER_POOL).await;
        reg.link(k.pid(), target(server.addr));
        assert!(reg.unlink(k.pid()).settled().await);
        reg.cancel(k.pid(), k.key(), PER_POOL).await;
        assert_nothing_sent(&mut server).await;

        // A link made for a pid that is gone is ignored.
        let pid = k.pid();
        drop(k);
        reg.link(pid, target(server.addr));
        assert_eq!(reg.len(), 0);
    }

    #[tokio::test]
    async fn unlink_waits_for_cancels_in_flight() {
        let mut server = fake_server(Script::HoldFor(Duration::from_millis(400))).await;
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_0, client());
        reg.link(k.pid(), target(server.addr));
        let job = {
            let (reg, pid, key) = (reg.clone(), k.pid(), k.key().to_vec());
            tokio::spawn(async move { reg.cancel(pid, &key, PER_POOL).await })
        };
        // The request has reached the server, which has not processed it yet.
        server.requests.recv().await.unwrap();
        let unlinked = reg.unlink(k.pid());
        // Later cancels find no link.
        reg.cancel(k.pid(), k.key(), PER_POOL).await;
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        // The connection may go to someone else only once the server has closed the cancel connection.
        assert!(unlinked.settled().await, "settled within the bound");
        assert!(
            server.closed.load(Ordering::SeqCst),
            "settled before the server finished with the cancel"
        );
        job.await.unwrap();
    }

    #[tokio::test]
    async fn unlink_gives_up_after_two_seconds() {
        let mut server = fake_server(Script::Hold).await;
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_0, client());
        reg.link(k.pid(), target(server.addr));
        let job = {
            let (reg, pid, key) = (reg.clone(), k.pid(), k.key().to_vec());
            tokio::spawn(async move { reg.cancel(pid, &key, PER_POOL).await })
        };
        server.requests.recv().await.unwrap();
        let start = Instant::now();
        assert!(
            !reg.unlink(k.pid()).settled().await,
            "a cancel still in flight: the connection must be discarded"
        );
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_millis(1900) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
        job.abort();
    }

    #[tokio::test]
    async fn unlink_without_cancels_settles_at_once() {
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_0, client());
        let start = Instant::now();
        assert!(reg.unlink(k.pid()).settled().await);
        reg.link(k.pid(), target("127.0.0.1:9".parse().unwrap()));
        assert!(reg.unlink(k.pid()).settled().await);
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn cancels_in_progress_are_bounded() {
        let mut server = fake_server(Script::Hold).await;
        let reg = CancelRegistry::new();
        let keys: Vec<_> = (0..MAX_CANCELS_IN_PROGRESS + 4)
            .map(|_| reg.register(KEY_LEN_3_0, client()))
            .collect();
        let mut jobs = Vec::new();
        for k in &keys {
            reg.link(k.pid(), target(server.addr));
            let (reg, pid, key) = (reg.clone(), k.pid(), k.key().to_vec());
            jobs.push(tokio::spawn(async move {
                reg.cancel(pid, &key, MAX_CANCELS_IN_PROGRESS).await
            }));
        }
        for _ in 0..MAX_CANCELS_IN_PROGRESS {
            server.requests.recv().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            server.accepted.load(Ordering::SeqCst),
            MAX_CANCELS_IN_PROGRESS,
            "beyond the bound, cancels are dropped"
        );
        // The dropped ones have already returned; the others are still waiting for the server.
        let finished = jobs.iter().filter(|j| j.is_finished()).count();
        assert_eq!(finished, 4);
        for j in jobs {
            j.abort();
        }
    }

    #[tokio::test]
    async fn one_pool_cannot_take_every_permit() {
        let mut slow = fake_server(Script::Hold).await;
        let mut other = fake_server(Script::Close).await;
        let reg = CancelRegistry::new();
        let a: Vec<_> = (0..=PER_POOL)
            .map(|_| reg.register(KEY_LEN_3_0, client()))
            .collect();
        let mut jobs = Vec::new();
        for k in &a {
            reg.link(k.pid(), target_of("a", slow.addr));
        }
        for k in &a[..PER_POOL] {
            let (reg, pid, key) = (reg.clone(), k.pid(), k.key().to_vec());
            jobs.push(tokio::spawn(async move {
                reg.cancel(pid, &key, PER_POOL).await
            }));
            slow.requests.recv().await.unwrap();
        }
        // A's fifth is dropped: it returns at once and nothing reaches the server.
        let fifth = &a[PER_POOL];
        tokio::time::timeout(
            Duration::from_millis(500),
            reg.cancel(fifth.pid(), fifth.key(), PER_POOL),
        )
        .await
        .expect("dropped, not queued");
        assert_eq!(slow.accepted.load(Ordering::SeqCst), PER_POOL);

        // B's goes at once.
        let b = reg.register(KEY_LEN_3_0, client());
        reg.link(b.pid(), target_of("b", other.addr));
        tokio::time::timeout(
            Duration::from_millis(500),
            reg.cancel(b.pid(), b.key(), PER_POOL),
        )
        .await
        .expect("sent at once");
        assert_eq!(other.requests.recv().await.unwrap(), expected_request());

        // A permit comes back with the end of its cancel, and nothing is kept for a pool without cancels.
        for j in jobs {
            j.abort();
            let _ = j.await;
        }
        assert!(lock(&reg.per_pool).is_empty());
        reg.link(fifth.pid(), target_of("a", other.addr));
        reg.cancel(fifth.pid(), fifth.key(), PER_POOL).await;
        assert_eq!(other.requests.recv().await.unwrap(), expected_request());
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancel_gives_up_after_five_seconds() {
        // A server that accepts and never reads: the cancel's own timeout ends it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_0, client());
        reg.link(k.pid(), target(addr));
        let start = tokio::time::Instant::now();
        reg.cancel(k.pid(), k.key(), PER_POOL).await;
        assert!(start.elapsed() >= CANCEL_TIMEOUT);
    }

    #[test]
    fn cancel_request_carries_the_servers_key() {
        let p = cancel_request(7, &[9; 4]);
        assert_eq!(p.len(), 16);
        assert_eq!(&p[..4], &16u32.to_be_bytes());
        assert_eq!(&p[4..8], &80_877_102u32.to_be_bytes());
        assert_eq!(&p[8..12], &7i32.to_be_bytes());
        assert_eq!(&p[12..], &[9; 4]);
        let long = cancel_request(7, &[9; 32]);
        assert_eq!(&long[..4], &44u32.to_be_bytes());
        assert_eq!(long.len(), 44);
    }

    #[tokio::test]
    async fn debug_shows_no_key_material() {
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_0, client());
        let t = target("127.0.0.1:5432".parse().unwrap());
        reg.link(k.pid(), t.clone());
        let shown = format!("{reg:?} {t:?} {:?}", reg.unlink(k.pid()));
        assert!(shown.contains("4242"), "{shown}");
        assert!(!shown.contains("key"), "{shown}");
        assert!(!shown.contains("[1, 2, 3, 4]"), "{shown}");
    }

    #[test]
    fn pairs_are_unique_and_keys_have_the_asked_length() {
        let reg = CancelRegistry::new();
        let keys: Vec<_> = (0..1000)
            .map(|_| reg.register(KEY_LEN_3_0, client()))
            .collect();
        let pids: std::collections::HashSet<_> = keys.iter().map(|k| k.pid()).collect();
        assert_eq!(pids.len(), 1000);
        assert!(keys.iter().all(|k| k.pid() > 0 && k.key().len() == 4));
        assert_eq!(reg.register(KEY_LEN_3_2, client()).key().len(), 32);
        assert_ne!(keys[0].key(), keys[1].key());
    }

    #[test]
    fn dropping_the_key_removes_the_entry() {
        let reg = CancelRegistry::new();
        let a = reg.register(KEY_LEN_3_0, client());
        let b = reg.register(KEY_LEN_3_0, client());
        assert_eq!(reg.len(), 2);
        drop(a);
        assert_eq!(reg.len(), 1);
        drop(b);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn debug_hides_the_key() {
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_2, client());
        let shown = format!("{k:?}");
        assert!(shown.contains(&k.pid().to_string()));
        assert!(!shown.contains("key"), "{shown}");
    }
}
