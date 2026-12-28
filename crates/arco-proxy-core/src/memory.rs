//! One byte budget for the client data the node holds: messages longer than 64 KiB from their header on, unsynced
//! extended-protocol batches and stored prepared statements. One pool has at most half of it. The session's module documentation says what is counted when.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The text of the `53200` error a client gets when its data does not fit.
pub(crate) const OUT_OF_MEMORY: &str = "out of memory: the proxy's memory_limit is reached";

/// What had no room for a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Full {
    /// The pool's share, half of the limit.
    Pool,
    /// The node's budget.
    Node,
}

impl Full {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pool => "pool",
            Self::Node => "node",
        }
    }
}

/// How many bytes are reserved: on the node, or by the clients of one pool. The limit can change, so each reservation is
/// given the one in force.
#[derive(Default)]
pub struct Budget {
    used: Arc<AtomicUsize>,
}

impl Budget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves `bytes` of the node's budget for a client of the pool whose budget is `pool`, until the reservation is
    /// dropped. An error, reserving nothing, if the node would pass `limit` or the pool its share, half of it: no pool can
    /// take what the others need.
    pub fn reserve(&self, pool: &Budget, bytes: usize, limit: usize) -> Result<Reservation, Full> {
        // The pool first: what it is refused is never missing to another, not even for a moment.
        pool.take(bytes, limit / 2).ok_or(Full::Pool)?;
        if self.take(bytes, limit).is_none() {
            give_back(&pool.used, bytes);
            return Err(Full::Node);
        }
        Ok(Reservation {
            node: self.used.clone(),
            pool: pool.used.clone(),
            bytes,
        })
    }

    fn take(&self, bytes: usize, limit: usize) -> Option<usize> {
        // One atomic step, so that concurrent reservers cannot pass the limit together.
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|&total| total <= limit)
            })
            .ok()
    }

    /// Bytes reserved now.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

fn give_back(used: &AtomicUsize, bytes: usize) {
    used.fetch_sub(bytes, Ordering::Relaxed);
}

/// Bytes taken from the node's [`Budget`] and a pool's, given back on drop.
#[must_use = "the bytes are given back as soon as this is dropped"]
pub struct Reservation {
    node: Arc<AtomicUsize>,
    pool: Arc<AtomicUsize>,
    bytes: usize,
}

impl Reservation {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Takes over the bytes of `other`, a reservation of the same budgets.
    pub(crate) fn absorb(&mut self, mut other: Reservation) {
        debug_assert!(Arc::ptr_eq(&self.node, &other.node) && Arc::ptr_eq(&self.pool, &other.pool));
        self.bytes += std::mem::take(&mut other.bytes);
    }

    /// Adds `more` to `held`.
    pub(crate) fn add(held: &mut Option<Reservation>, more: Reservation) {
        match held {
            Some(held) => held.absorb(more),
            None => *held = Some(more),
        }
    }

    /// Hands `bytes` of this reservation over to a new one; all of them if it has fewer.
    pub(crate) fn split(&mut self, bytes: usize) -> Reservation {
        let bytes = bytes.min(self.bytes);
        self.bytes -= bytes;
        Reservation {
            node: self.node.clone(),
            pool: self.pool.clone(),
            bytes,
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Absorbed ones are empty: one for each message of a batch.
        if self.bytes > 0 {
            give_back(&self.node, self.bytes);
            give_back(&self.pool, self.bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reservation_is_the_nodes_and_the_pools() {
        let (node, a, b) = (Budget::new(), Budget::new(), Budget::new());
        let used = || (node.used(), a.used(), b.used());
        let first = node.reserve(&a, 30, 100).expect("fits");
        let second = node.reserve(&a, 20, 100).expect("fills the share exactly");
        let refused = |r: Result<Reservation, Full>| r.err();
        assert_eq!(
            refused(node.reserve(&a, 1, 100)),
            Some(Full::Pool),
            "beyond the share"
        );
        assert!(node.reserve(&a, usize::MAX, 100).is_err(), "no overflow");
        assert_eq!(used(), (50, 50, 0), "a refusal reserves nothing");
        let third = node
            .reserve(&b, 50, 100)
            .expect("the other pool has its own");
        assert_eq!(used(), (100, 50, 50));
        drop(first);
        assert_eq!(used(), (70, 20, 50));
        // Room on the node does not help the pool that has its share, nor room in the share if the node is full.
        assert_eq!(refused(node.reserve(&b, 1, 100)), Some(Full::Pool));
        let full = Budget::new();
        let fourth = node.reserve(&full, 30, 100).expect("fits");
        assert_eq!(refused(node.reserve(&a, 10, 100)), Some(Full::Node));
        assert_eq!(used(), (100, 20, 50), "nor is anything left in the pool's");
        drop((second, third, fourth));
        assert_eq!((used(), full.used()), ((0, 0, 0), 0));
    }

    #[test]
    fn absorbed_and_split_bytes_return_with_who_has_them() {
        let (node, pool) = (Budget::new(), Budget::new());
        let used = || (node.used(), pool.used());
        let mut a = node.reserve(&pool, 10, 100).unwrap();
        a.absorb(node.reserve(&pool, 20, 100).unwrap());
        assert_eq!((a.bytes(), used()), (30, (30, 30)));
        let b = a.split(20);
        assert_eq!(used(), (30, 30));
        drop(a);
        assert_eq!(used(), (20, 20));
        drop(b);
        assert_eq!(used(), (0, 0));
    }

    #[test]
    fn reserve_fails_at_the_limit_without_overshoot() {
        const THREADS: usize = 16;
        const LIMIT: usize = 1000;
        // Two pools: the node is what is full. One: its share.
        for pools in [2, 1] {
            let most = LIMIT * pools / 2;
            let node = Budget::new();
            let budgets = [Budget::new(), Budget::new()];
            for _ in 0..50 {
                let start = std::sync::Barrier::new(THREADS);
                let held: Vec<Reservation> = std::thread::scope(|scope| {
                    let threads: Vec<_> = (0..THREADS)
                        .map(|i| {
                            let (node, start) = (&node, &start);
                            let pool = &budgets[i % pools];
                            scope.spawn(move || {
                                start.wait();
                                (0..LIMIT)
                                    .filter_map(|_| {
                                        let r = node.reserve(pool, 7, LIMIT).ok();
                                        assert!(node.used() <= most && pool.used() <= LIMIT / 2);
                                        r
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    let all = threads.into_iter().flat_map(|t| t.join().unwrap());
                    all.collect()
                });
                assert_eq!(held.len(), pools * (LIMIT / 2 / 7));
                assert_eq!(node.used(), held.len() * 7);
                drop(held);
                assert_eq!(node.used(), 0);
            }
        }
    }
}
