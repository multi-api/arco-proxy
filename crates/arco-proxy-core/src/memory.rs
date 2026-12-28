//! One byte budget for the client data the node holds: messages longer than 64 KiB from their header on, unsynced
//! extended-protocol batches and stored prepared statements. The session's module documentation says what is counted when.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The text of the `53200` error a client gets when its data does not fit.
pub(crate) const OUT_OF_MEMORY: &str = "out of memory: the proxy's memory_limit is reached";

/// How many bytes are reserved. The limit can change, so each reservation is given the one in force.
#[derive(Default)]
pub struct Budget {
    used: Arc<AtomicUsize>,
}

impl Budget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves `bytes` until the reservation is dropped; `None`, reserving nothing, if that would pass `limit`.
    pub fn reserve(&self, bytes: usize, limit: usize) -> Option<Reservation> {
        // One atomic step, so that concurrent reservers cannot pass the limit together.
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|&total| total <= limit)
            })
            .ok()?;
        Some(Reservation {
            used: self.used.clone(),
            bytes,
        })
    }

    /// Bytes reserved now.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// Bytes taken from a [`Budget`], given back on drop.
#[must_use = "the bytes are given back as soon as this is dropped"]
pub struct Reservation {
    used: Arc<AtomicUsize>,
    bytes: usize,
}

impl Reservation {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Takes over the bytes of `other`, a reservation of the same budget.
    pub(crate) fn absorb(&mut self, mut other: Reservation) {
        debug_assert!(Arc::ptr_eq(&self.used, &other.used));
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
            used: self.used.clone(),
            bytes,
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Absorbed ones are empty: one for each message of a batch.
        if self.bytes > 0 {
            self.used.fetch_sub(self.bytes, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_returns_on_drop() {
        let budget = Budget::new();
        let a = budget.reserve(60, 100).expect("fits");
        let b = budget.reserve(40, 100).expect("fills the budget exactly");
        assert_eq!(budget.used(), 100);
        assert!(budget.reserve(1, 100).is_none());
        assert!(budget.reserve(usize::MAX, 100).is_none(), "no overflow");
        assert_eq!(budget.used(), 100, "a refusal reserves nothing");
        drop(a);
        assert_eq!(budget.used(), 40);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn absorbed_reservations_return_together() {
        let budget = Budget::new();
        let mut a = budget.reserve(10, 100).unwrap();
        a.absorb(budget.reserve(20, 100).unwrap());
        assert_eq!(budget.used(), 30);
        drop(a);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn split_bytes_return_with_their_part() {
        let budget = Budget::new();
        let mut a = budget.reserve(30, 100).unwrap();
        let b = a.split(20);
        assert_eq!(budget.used(), 30);
        drop(a);
        assert_eq!(budget.used(), 20);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn reserve_fails_at_the_limit_without_overshoot() {
        const THREADS: usize = 16;
        const LIMIT: usize = 1000;
        let budget = Budget::new();
        for _ in 0..100 {
            let start = std::sync::Barrier::new(THREADS);
            let held: Vec<Reservation> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            (0..LIMIT)
                                .filter_map(|_| {
                                    let r = budget.reserve(7, LIMIT);
                                    assert!(budget.used() <= LIMIT);
                                    r
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                threads
                    .into_iter()
                    .flat_map(|t| t.join().unwrap())
                    .collect()
            });
            assert_eq!(held.len(), LIMIT / 7);
            assert_eq!(budget.used(), held.len() * 7);
            drop(held);
            assert_eq!(budget.used(), 0);
        }
    }
}
