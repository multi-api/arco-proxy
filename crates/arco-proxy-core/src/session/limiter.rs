//! Failed-login rate limit per (source, database, user).
//!
//! The limit is on proof verdicts, not on logins: at most [`MAX_FAILURES`] wrong proofs per key per sliding minute
//! are answered as such. Successful logins never use the budget and concurrency is never capped, so a burst of valid
//! logins from one address (Lambdas behind one NAT) is never refused.
//!
//! * [`AuthLimiter::begin`] is a cheap pre-check on recorded failures only, so a key already at its limit is refused
//!   before any SCRAM work.
//! * [`LoginAttempt::judge`] is the decisive step: one check-and-record under the lock when the proof is judged. If
//!   the key is at its limit at that moment the answer is `Limited` (the client gets `53300`, not the verdict), right
//!   proof or wrong; otherwise a wrong proof is recorded as a failure. So however many attempts run in parallel, at
//!   most ten verdicts are revealed per key per minute.
//! * An attempt dropped after server-first without a verdict (abandoned, timed out, malformed final message) records
//!   a failure: the salt was disclosed. One dropped before server-first records nothing.
//!
//! The key is a keyed hash of the source (IPv4 address, IPv6 /64), the database and the user, so client-supplied
//! names of any length are stored in 16 bytes, and one tenant's failures from a shared address (Lambdas in a VPC
//! share network interfaces) do not lock out the other tenants behind it.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::TryRngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// Wrong proofs answered per key within [`WINDOW`].
const MAX_FAILURES: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);
/// Keys tracked at most. When full, the key tracked longest is forgotten to make room.
const DEFAULT_CAPACITY: usize = 100_000;
/// Entries of the cleanup queue examined per new key: cleanup is incremental, never a full scan.
const SWEEP_STEP: usize = 4;

/// Keyed hash of (source, database, user).
pub(crate) type LimitKey = [u8; 16];

/// The outcome of [`LoginAttempt::judge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Right proof, key below its limit: log the client in.
    Accepted,
    /// Wrong proof, recorded as a failure: answer `28P01`.
    Rejected,
    /// The key is at its limit: answer `53300` and reveal nothing about the proof.
    Limited,
}

#[derive(Default)]
struct State {
    /// Failure times per key, oldest first, at most [`MAX_FAILURES`].
    entries: HashMap<LimitKey, VecDeque<Instant>>,
    /// Every key of `entries` exactly once, oldest first. Keys leave `entries` only through this queue, so its length
    /// is the map's and the cap bounds both.
    order: VecDeque<LimitKey>,
}

pub struct AuthLimiter {
    state: Mutex<State>,
    capacity: usize,
    /// Key of the hash that names entries; random per process.
    secret: Zeroizing<[u8; 32]>,
}

impl Default for AuthLimiter {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

fn expire(failures: &mut VecDeque<Instant>, now: Instant) {
    while failures.front().is_some_and(|t| *t + WINDOW <= now) {
        failures.pop_front();
    }
}

/// IPv6 clients usually own a whole /64, so the source is the /64. IPv4-mapped addresses are IPv4.
pub(super) fn source(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(_) => addr,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
    }
}

impl AuthLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut secret[..])
            .expect("the operating system's random number generator failed");
        Self {
            state: Mutex::new(State::default()),
            capacity: capacity.max(1),
            secret,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn key(&self, addr: IpAddr, database: &str, user: &str) -> LimitKey {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret[..])
            .expect("HMAC accepts any key length");
        match source(addr) {
            IpAddr::V4(v4) => {
                mac.update(&[4]);
                mac.update(&v4.octets());
            }
            IpAddr::V6(v6) => {
                mac.update(&[6]);
                mac.update(&v6.octets());
            }
        }
        // Length prefixes keep ("du", "") and ("d", "u") apart.
        for field in [database, user] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        }
        let digest = mac.finalize().into_bytes();
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        key
    }

    /// Pre-check: `None` if (addr, database, user) is already at its limit, so the login is refused before any SCRAM
    /// work. Otherwise an attempt that must be judged once the proof is known.
    pub fn begin(&self, addr: IpAddr, database: &str, user: &str) -> Option<LoginAttempt<'_>> {
        let key = self.key(addr, database, user);
        let now = Instant::now();
        let mut st = self.lock();
        if let Some(failures) = st.entries.get_mut(&key) {
            expire(failures, now);
            if failures.len() >= MAX_FAILURES {
                return None;
            }
        }
        Some(LoginAttempt {
            limiter: self,
            key,
            disclosed: false,
            judged: false,
        })
    }

    fn record(&self, st: &mut State, key: LimitKey, now: Instant) {
        if let Some(failures) = st.entries.get_mut(&key) {
            expire(failures, now);
            failures.push_back(now);
            if failures.len() > MAX_FAILURES {
                failures.pop_front();
            }
            return;
        }
        self.make_room(st, now);
        st.entries.insert(key, VecDeque::from([now]));
        st.order.push_back(key);
    }

    /// Examines a few of the oldest keys (dropping those whose failures expired), then, if the map is still full,
    /// forgets the oldest.
    fn make_room(&self, st: &mut State, now: Instant) {
        for _ in 0..SWEEP_STEP.min(st.order.len()) {
            let Some(k) = st.order.pop_front() else { break };
            let failures = st
                .entries
                .get_mut(&k)
                .expect("queue and map hold the same keys");
            expire(failures, now);
            if failures.is_empty() {
                st.entries.remove(&k);
            } else {
                st.order.push_back(k);
            }
        }
        while st.entries.len() >= self.capacity {
            let Some(k) = st.order.pop_front() else { break };
            st.entries.remove(&k);
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    fn queued(&self) -> usize {
        self.lock().order.len()
    }
}

/// One login attempt of a key. See the module documentation for what dropping it records.
pub struct LoginAttempt<'a> {
    limiter: &'a AuthLimiter,
    key: LimitKey,
    disclosed: bool,
    judged: bool,
}

impl LoginAttempt<'_> {
    /// Server-first (with the salt) is about to be sent: from now on, ending without a verdict records a failure.
    pub fn disclosed(&mut self) {
        self.disclosed = true;
    }

    /// Judges the proof: one check-and-record under the lock.
    pub fn judge(mut self, proof_ok: bool) -> Verdict {
        self.judged = true;
        let now = Instant::now();
        let mut st = self.limiter.lock();
        let at_limit = st.entries.get_mut(&self.key).is_some_and(|failures| {
            expire(failures, now);
            failures.len() >= MAX_FAILURES
        });
        if at_limit {
            Verdict::Limited
        } else if proof_ok {
            Verdict::Accepted
        } else {
            self.limiter.record(&mut st, self.key, now);
            Verdict::Rejected
        }
    }
}

impl Drop for LoginAttempt<'_> {
    fn drop(&mut self) {
        if self.disclosed && !self.judged {
            let now = Instant::now();
            let mut st = self.limiter.lock();
            self.limiter.record(&mut st, self.key, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A full exchange with a wrong proof; panics if the pre-check refuses.
    fn fail(l: &AuthLimiter, addr: IpAddr, user: &str) -> Verdict {
        let mut a = l.begin(addr, "d", user).expect("not limited");
        a.disclosed();
        a.judge(false)
    }

    #[tokio::test(start_paused = true)]
    async fn ten_failures_then_limited_for_the_rest_of_the_minute() {
        let l = AuthLimiter::new();
        for _ in 0..10 {
            assert_eq!(fail(&l, A, "u"), Verdict::Rejected);
        }
        assert!(
            l.begin(A, "d", "u").is_none(),
            "11th attempt is refused before SCRAM"
        );
        assert!(
            l.begin(B, "d", "u").is_some(),
            "other addresses are not affected"
        );
        assert!(
            l.begin(A, "d", "v").is_some(),
            "other users at the same address are not affected"
        );
        assert!(l.begin(A, "e", "u").is_some(), "nor other databases");
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(l.begin(A, "d", "u").is_none());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            l.begin(A, "d", "u").is_some(),
            "failures older than a minute no longer count"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn window_slides() {
        let l = AuthLimiter::new();
        for _ in 0..5 {
            fail(&l, A, "u");
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..5 {
            fail(&l, A, "u");
        }
        assert!(l.begin(A, "d", "u").is_none());
        tokio::time::advance(Duration::from_secs(31)).await;
        for _ in 0..5 {
            fail(&l, A, "u");
        }
        assert!(l.begin(A, "d", "u").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn successes_never_use_the_budget() {
        let l = AuthLimiter::new();
        // 200 logins in flight at once, all with the right password.
        let mut attempts: Vec<_> = (0..200)
            .map(|_| l.begin(A, "d", "u").expect("no cap"))
            .collect();
        for a in &mut attempts {
            a.disclosed();
        }
        for a in attempts {
            assert_eq!(a.judge(true), Verdict::Accepted);
        }
        assert_eq!(l.tracked(), 0, "nothing is kept for successful logins");
    }

    #[tokio::test(start_paused = true)]
    async fn parallel_verdicts_are_capped_at_ten() {
        let l = AuthLimiter::new();
        // All 30 pass the pre-check before any of them is judged.
        let mut attempts: Vec<_> = (0..30).map(|_| l.begin(A, "d", "u").unwrap()).collect();
        for a in &mut attempts {
            a.disclosed();
        }
        let verdicts: Vec<_> = attempts.into_iter().map(|a| a.judge(false)).collect();
        let rejected = verdicts.iter().filter(|v| **v == Verdict::Rejected).count();
        assert_eq!(rejected, 10);
        assert!(verdicts[10..].iter().all(|v| *v == Verdict::Limited));
    }

    #[tokio::test(start_paused = true)]
    async fn a_right_proof_is_refused_only_while_at_the_limit() {
        let l = AuthLimiter::new();
        let mut late = l.begin(A, "d", "u").unwrap();
        late.disclosed();
        for _ in 0..9 {
            fail(&l, A, "u");
        }
        let mut ok = l.begin(A, "d", "u").unwrap();
        ok.disclosed();
        assert_eq!(
            ok.judge(true),
            Verdict::Accepted,
            "9 failures: still below the limit"
        );
        fail(&l, A, "u");
        assert_eq!(
            late.judge(true),
            Verdict::Limited,
            "at the limit the verdict is withheld"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_after_server_first_counts_as_a_failure() {
        let l = AuthLimiter::new();
        for _ in 0..10 {
            let mut a = l.begin(A, "d", "u").unwrap();
            a.disclosed();
        }
        assert!(l.begin(A, "d", "u").is_none());
        // Abandoned before the salt was sent: nothing is recorded.
        for _ in 0..20 {
            drop(l.begin(B, "d", "u").unwrap());
        }
        assert!(l.begin(B, "d", "u").is_some());
    }

    #[test]
    fn key_is_source_database_and_user_and_bounded() {
        let l = AuthLimiter::new();
        let k = |addr: &str, db: &str, user: &str| l.key(ip(addr), db, user);
        assert_eq!(k("10.0.0.1", "d", "u"), k("10.0.0.1", "d", "u"));
        assert_ne!(k("10.0.0.1", "d", "u"), k("10.0.0.1", "d", "v"));
        assert_ne!(k("10.0.0.1", "d", "u"), k("10.0.0.1", "e", "u"));
        assert_ne!(
            k("10.0.0.1", "du", ""),
            k("10.0.0.1", "d", "u"),
            "fields are separated"
        );
        assert_ne!(k("10.0.0.1", "d", "u"), k("10.0.0.2", "d", "u"));
        // IPv6 by /64, IPv4-mapped as IPv4.
        assert_eq!(
            k("2001:db8:0:7::1", "d", "u"),
            k("2001:db8:0:7:ffff::9", "d", "u")
        );
        assert_ne!(
            k("2001:db8:0:7::1", "d", "u"),
            k("2001:db8:0:8::1", "d", "u")
        );
        assert_eq!(k("::ffff:10.9.9.9", "d", "u"), k("10.9.9.9", "d", "u"));
        // A client-supplied name of any length is stored as a fixed-size key.
        let long = "x".repeat(100_000);
        let mut longer = long.clone();
        longer.push('y');
        let key: LimitKey = k("10.0.0.1", "d", &long);
        assert_eq!(std::mem::size_of_val(&key), 16);
        assert_ne!(key, k("10.0.0.1", "d", &longer));
    }

    #[tokio::test(start_paused = true)]
    async fn the_map_and_its_queue_are_capped() {
        let l = AuthLimiter::with_capacity(8);
        for i in 0..100 {
            fail(&l, A, &format!("u{i}"));
            assert!(l.tracked() <= 8, "tracked {}", l.tracked());
            assert!(l.queued() <= 8, "queued {}", l.queued());
        }
        // Stale entries are reclaimed as new keys arrive.
        tokio::time::advance(Duration::from_secs(61)).await;
        for i in 0..50 {
            fail(&l, B, &format!("v{i}"));
            assert!(l.queued() <= 8);
        }
        assert!(l.begin(A, "d", "u99").is_some());
    }
}
