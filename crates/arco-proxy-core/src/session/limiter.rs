//! Failed-login rate limit per source address.
//!
//! Each login takes a reservation ([`LoginAttempt`]) before any SCRAM work, and reservations count against the limit
//! like failures do, so attempts made in parallel cannot all pass the check before the first one fails. A reservation
//! becomes a failure on a bad proof, or when the attempt is abandoned after the salt was sent (the exchange has
//! disclosed something); it is simply released on success, or when the attempt ends before server-first.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// Failures plus attempts in flight allowed per address within [`WINDOW`]; beyond that a login is refused without
/// any SCRAM work.
const MAX_FAILURES: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);
/// Addresses tracked at most. When full, the address tracked longest is forgotten to make room.
const DEFAULT_CAPACITY: usize = 100_000;
/// Entries of the cleanup queue examined per new address: cleanup is incremental, never a full scan.
const SWEEP_STEP: usize = 4;

#[derive(Default)]
struct Entry {
    failures: VecDeque<Instant>,
    in_flight: usize,
}

impl Entry {
    fn expire(&mut self, now: Instant) {
        while self.failures.front().is_some_and(|t| *t + WINDOW <= now) {
            self.failures.pop_front();
        }
    }

    fn is_idle(&self) -> bool {
        self.failures.is_empty() && self.in_flight == 0
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<IpAddr, Entry>,
    /// Keys in the order they were added; may hold keys already removed. Drives incremental cleanup and eviction.
    order: VecDeque<IpAddr>,
}

pub struct AuthLimiter {
    state: Mutex<State>,
    capacity: usize,
}

impl Default for AuthLimiter {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

/// IPv6 clients usually own a whole /64, so the limit applies per /64. IPv4-mapped addresses are IPv4.
fn limit_key(addr: IpAddr) -> IpAddr {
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
        Self {
            state: Mutex::new(State::default()),
            capacity: capacity.max(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks the limit and, if there is room, reserves one attempt for `addr` atomically. `None`: refuse the
    /// login without any SCRAM work.
    pub fn begin(&self, addr: IpAddr) -> Option<LoginAttempt<'_>> {
        let key = limit_key(addr);
        let now = Instant::now();
        let mut st = self.lock();
        if let Some(e) = st.entries.get_mut(&key) {
            e.expire(now);
            if e.failures.len() + e.in_flight >= MAX_FAILURES {
                return None;
            }
            e.in_flight += 1;
        } else {
            self.make_room(&mut st, now);
            st.entries.insert(
                key,
                Entry {
                    failures: VecDeque::new(),
                    in_flight: 1,
                },
            );
            st.order.push_back(key);
        }
        Some(LoginAttempt {
            limiter: self,
            key,
            disclosed: false,
            done: false,
        })
    }

    /// Examines a few of the oldest keys (dropping idle ones), then, if the map is still full, forgets the oldest.
    fn make_room(&self, st: &mut State, now: Instant) {
        for _ in 0..SWEEP_STEP {
            let Some(k) = st.order.pop_front() else { break };
            match st.entries.get_mut(&k) {
                None => {}
                Some(e) => {
                    e.expire(now);
                    if e.is_idle() {
                        st.entries.remove(&k);
                    } else {
                        st.order.push_back(k);
                    }
                }
            }
        }
        while st.entries.len() >= self.capacity {
            let Some(k) = st.order.pop_front() else { break };
            st.entries.remove(&k);
        }
    }

    /// Ends one reservation of `key`, as a failure or not.
    fn finish(&self, key: IpAddr, failed: bool) {
        let now = Instant::now();
        let mut st = self.lock();
        let Some(e) = st.entries.get_mut(&key) else {
            // Evicted meanwhile.
            return;
        };
        e.in_flight = e.in_flight.saturating_sub(1);
        e.expire(now);
        if failed {
            e.failures.push_back(now);
            if e.failures.len() > MAX_FAILURES {
                e.failures.pop_front();
            }
        }
        if e.is_idle() {
            st.entries.remove(&key);
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().entries.len()
    }
}

/// One login attempt counted against its address. Dropping it without [`LoginAttempt::succeeded`] or
/// [`LoginAttempt::failed`] (a cancelled or timed-out handshake) counts as a failure once the salt has been sent and
/// releases the reservation otherwise.
pub struct LoginAttempt<'a> {
    limiter: &'a AuthLimiter,
    key: IpAddr,
    disclosed: bool,
    done: bool,
}

impl LoginAttempt<'_> {
    /// Server-first (with the salt) has been sent: from now on, ending without success is a failure.
    pub fn disclosed(&mut self) {
        self.disclosed = true;
    }

    pub fn failed(mut self) {
        self.done = true;
        self.limiter.finish(self.key, true);
    }

    pub fn succeeded(mut self) {
        self.done = true;
        self.limiter.finish(self.key, false);
    }
}

impl Drop for LoginAttempt<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.limiter.finish(self.key, self.disclosed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn fail(l: &AuthLimiter, addr: IpAddr) {
        let mut a = l.begin(addr).expect("not limited");
        a.disclosed();
        a.failed();
    }

    #[tokio::test(start_paused = true)]
    async fn ten_failures_then_limited_for_the_rest_of_the_minute() {
        let l = AuthLimiter::new();
        for _ in 0..10 {
            fail(&l, A);
        }
        assert!(l.begin(A).is_none(), "11th attempt is refused");
        assert!(l.begin(B).is_some(), "other addresses are not affected");
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(l.begin(A).is_none());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            l.begin(A).is_some(),
            "failures older than a minute no longer count"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn window_slides() {
        let l = AuthLimiter::new();
        for _ in 0..5 {
            fail(&l, A);
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..5 {
            fail(&l, A);
        }
        assert!(l.begin(A).is_none());
        tokio::time::advance(Duration::from_secs(31)).await;
        for _ in 0..5 {
            fail(&l, A);
        }
        assert!(l.begin(A).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_in_flight_count_until_resolved() {
        let l = AuthLimiter::new();
        let in_flight: Vec<_> = (0..10).map(|_| l.begin(A).expect("room")).collect();
        assert!(
            l.begin(A).is_none(),
            "ten attempts in flight use the whole budget"
        );
        drop(in_flight);
        // Abandoned before the salt was sent: released, not counted.
        let ok: Vec<_> = (0..10).map(|_| l.begin(A).expect("released")).collect();
        drop(ok);
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_after_server_first_counts_as_a_failure() {
        let l = AuthLimiter::new();
        for _ in 0..10 {
            let mut a = l.begin(A).unwrap();
            a.disclosed();
        }
        assert!(l.begin(A).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn success_releases_the_reservation() {
        let l = AuthLimiter::new();
        for _ in 0..50 {
            let mut a = l.begin(A).unwrap();
            a.disclosed();
            a.succeeded();
        }
        assert!(l.begin(A).is_some());
        assert_eq!(l.tracked(), 0, "nothing is kept for successful logins");
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_is_keyed_by_its_64_prefix() {
        let l = AuthLimiter::new();
        for i in 0..10 {
            fail(&l, ip(&format!("2001:db8:0:7::{i:x}")));
        }
        assert!(l.begin(ip("2001:db8:0:7:ffff:ffff:ffff:ffff")).is_none());
        assert!(l.begin(ip("2001:db8:0:8::1")).is_some());
        // An IPv4-mapped address is the IPv4 address.
        for _ in 0..10 {
            fail(&l, ip("::ffff:10.9.9.9"));
        }
        assert!(l.begin(ip("10.9.9.9")).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn the_map_is_capped() {
        let l = AuthLimiter::with_capacity(8);
        for i in 0..100u8 {
            fail(&l, IpAddr::V4(Ipv4Addr::new(10, 1, 0, i)));
            assert!(l.tracked() <= 8, "tracked {}", l.tracked());
        }
        // Stale entries are reclaimed as new addresses arrive.
        tokio::time::advance(Duration::from_secs(61)).await;
        for i in 0..8u8 {
            fail(&l, IpAddr::V4(Ipv4Addr::new(10, 2, 0, i)));
        }
        assert!(l.tracked() <= 8);
        assert!(l.begin(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 99))).is_some());
    }
}
