//! Failed-login rate limit per source address.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// Failures allowed per address within [`WINDOW`]; the next attempt is refused without doing any SCRAM work.
const MAX_FAILURES: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);
/// Above this many tracked addresses, a failure also sweeps out addresses with no recent failure.
const PRUNE_ABOVE: usize = 1024;

/// Allows [`MAX_FAILURES`] failed logins per source address per sliding minute.
#[derive(Default)]
pub struct AuthLimiter {
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl AuthLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `addr` has used up its failures for the current minute.
    pub fn is_limited(&self, addr: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(times) = map.get_mut(&addr) else {
            return false;
        };
        expire(times, now);
        if times.is_empty() {
            map.remove(&addr);
            return false;
        }
        times.len() >= MAX_FAILURES
    }

    pub fn record_failure(&self, addr: IpAddr) {
        let now = Instant::now();
        let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() > PRUNE_ABOVE {
            prune_map(&mut map, now);
        }
        let times = map.entry(addr).or_default();
        expire(times, now);
        // Only the most recent MAX_FAILURES matter.
        if times.len() >= MAX_FAILURES {
            times.pop_front();
        }
        times.push_back(now);
    }

    #[cfg(test)]
    fn prune(&self) {
        let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        prune_map(&mut map, Instant::now());
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.failures.lock().unwrap().len()
    }
}

fn expire(times: &mut VecDeque<Instant>, now: Instant) {
    while times.front().is_some_and(|t| *t + WINDOW <= now) {
        times.pop_front();
    }
}

fn prune_map(map: &mut HashMap<IpAddr, VecDeque<Instant>>, now: Instant) {
    map.retain(|_, times| {
        expire(times, now);
        !times.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    #[tokio::test(start_paused = true)]
    async fn ten_failures_then_limited_for_the_rest_of_the_minute() {
        let l = AuthLimiter::new();
        for _ in 0..10 {
            assert!(!l.is_limited(A));
            l.record_failure(A);
        }
        assert!(l.is_limited(A), "11th attempt is refused");
        assert!(!l.is_limited(B), "other addresses are not affected");
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(l.is_limited(A));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            !l.is_limited(A),
            "failures older than a minute no longer count"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn window_slides() {
        let l = AuthLimiter::new();
        for _ in 0..5 {
            l.record_failure(A);
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..5 {
            l.record_failure(A);
        }
        assert!(l.is_limited(A));
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(!l.is_limited(A), "the first five expired");
        l.record_failure(A);
        assert!(!l.is_limited(A));
        l.record_failure(A);
        l.record_failure(A);
        l.record_failure(A);
        l.record_failure(A);
        assert!(l.is_limited(A));
    }

    #[tokio::test(start_paused = true)]
    async fn stale_addresses_are_forgotten() {
        let l = AuthLimiter::new();
        for i in 0..100u8 {
            l.record_failure(IpAddr::V4(Ipv4Addr::new(10, 1, 0, i)));
        }
        tokio::time::advance(Duration::from_secs(61)).await;
        l.record_failure(A);
        l.prune();
        assert_eq!(l.tracked(), 1);
    }
}
