use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::stats;

#[cfg(doc)]
use super::{Pool, Setup};

pub(super) struct Entry<T> {
    pub(super) conn: T,
    pub(super) created: Instant,
    pub(super) released: Instant,
    /// The pool's epoch it was opened in.
    pub(super) epoch: u64,
    /// [`Setup::target`] when it was opened.
    pub(super) target: u64,
    /// What snapshots show of it: listed in [`Pool::servers`] until this is dropped.
    pub(super) server: Arc<stats::Server>,
    /// Those of its pool.
    pub(super) counters: Arc<stats::Pool>,
}

/// A connection taken out of use, for the caller to close outside the lock. Its place stays taken until that is done:
/// see [`UpstreamState::let_go`].
pub(super) struct Closing<T> {
    pub(super) entry: Entry<T>,
    pub(super) seat: Seat<T>,
    /// Whether the server is told, as for a connection that works.
    pub(super) goodbye: bool,
    /// The pool gives the unit up for others, and is not to get it straight back.
    pub(super) yielded: bool,
}

/// A pool's place in the books of an upstream. A connection or slot keeps the one it was counted in.
pub(super) struct Seat<T> {
    pub(super) upstream: Shared<T>,
    pub(super) id: u64,
}

impl<T> Clone for Seat<T> {
    fn clone(&self) -> Self {
        Self {
            upstream: self.upstream.clone(),
            id: self.id,
        }
    }
}

impl<T> PartialEq for Seat<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.upstream, &other.upstream) && self.id == other.id
    }
}

/// What a waiter is given: a ready connection, or permission to open one (slot and budget unit already counted), and
/// where it is counted.
pub(super) enum Grant<T> {
    Conn(Entry<T>, Seat<T>),
    Slot(Seat<T>),
}

/// All that a pool has open, in whatever books it is counted, and whether it is paused. Kept for [`Pool::pause`].
#[derive(Clone, Copy, Default)]
pub(super) struct Load {
    /// Idle + checked out + being opened + being closed.
    pub(super) units: usize,
    /// Those being closed.
    pub(super) closing: usize,
    pub(super) paused: bool,
}

/// A checkout in the queue.
pub(super) struct Waiter<T> {
    /// The checkout's, from [`Pool::tickets`].
    pub(super) ticket: u64,
    pub(super) tx: oneshot::Sender<Grant<T>>,
}

pub(super) struct PoolState<T> {
    /// The seat's. Ascending in [`UpstreamState::pools`].
    pub(super) id: u64,
    pub(super) size: usize,
    /// Idle + checked out + being opened + being closed, of this seat.
    pub(super) total: usize,
    /// Those being closed: the server may still have them.
    pub(super) closing: usize,
    /// Oldest first; reuse pops the newest (LIFO) so surplus connections age out. All of the present epoch.
    pub(super) idle: Vec<Entry<T>>,
    /// By ascending ticket, so in the order the checkouts began.
    pub(super) waiters: VecDeque<Waiter<T>>,
    pub(super) reaper: bool,
    pub(super) epoch: u64,
    /// Nobody is served and nothing is kept idle.
    pub(super) paused: bool,
    /// The pool was removed or has its place elsewhere: nothing is given out or kept, and the seat goes with its last
    /// connection.
    pub(super) closed: bool,
    pub(super) load: Arc<watch::Sender<Load>>,
}

impl<T> PoolState<T> {
    pub(super) fn new(size: usize, epoch: u64, load: Arc<watch::Sender<Load>>) -> Self {
        let paused = load.borrow().paused;
        Self {
            id: 0,
            size,
            total: 0,
            closing: 0,
            idle: Vec::new(),
            waiters: VecDeque::new(),
            reaper: false,
            epoch,
            paused,
            closed: false,
            load,
        }
    }

    /// Whether one more connection may be opened, as far as the pool itself is concerned.
    pub(super) fn has_room(&self) -> bool {
        !self.paused && !self.closed && self.total < self.size
    }

    /// What the pool will still have once those being closed are gone.
    pub(super) fn kept(&self) -> usize {
        self.total - self.closing
    }
}

pub(super) struct UpstreamState<T> {
    /// Itself, for the seats it hands out.
    me: Weak<Mutex<Self>>,
    pub(super) max: usize,
    /// Can be above `max` after that was lowered, until enough connections are returned.
    pub(super) used: usize,
    /// Those of `used` that are being closed.
    closing: usize,
    pub(super) pools: Vec<PoolState<T>>,
    next_id: u64,
    /// Round-robin position: the pool after the one that last received budget is served first.
    pub(super) cursor: usize,
}

impl<T> UpstreamState<T> {
    pub(super) fn new(max: usize) -> Shared<T> {
        Arc::new_cyclic(|me| {
            Mutex::new(Self {
                me: me.clone(),
                max,
                used: 0,
                closing: 0,
                pools: Vec::new(),
                next_id: 0,
                cursor: 0,
            })
        })
    }

    /// Adds a pool and returns its seat.
    pub(super) fn join(&mut self, mut pool: PoolState<T>) -> Seat<T> {
        pool.id = self.next_id;
        self.next_id += 1;
        self.pools.push(pool);
        self.seat(self.pools.len() - 1)
    }

    pub(super) fn seat(&self, pool: usize) -> Seat<T> {
        Seat {
            upstream: self.me.upgrade().expect("locked through an Arc"),
            id: self.pools[pool].id,
        }
    }

    /// Where the pool of seat `id` is in `pools`. Good only until the lock is released.
    pub(super) fn find(&self, id: u64) -> Option<usize> {
        self.pools.binary_search_by_key(&id, |p| p.id).ok()
    }

    /// [`Self::find`] for a seat that something is counted in, which cannot have left.
    pub(super) fn index(&self, id: u64) -> usize {
        self.find(id)
            .expect("a seat stays as long as anything is counted in it")
    }

    /// Forgets the seat at `pool` if it is closed and nothing is counted in it. Indexes shift: for the end of an
    /// operation. For many at once there is [`Self::leave_all`].
    pub(super) fn leave(&mut self, pool: usize) {
        if !self.pools[pool].closed || self.pools[pool].total > 0 {
            return;
        }
        self.pools.remove(pool);
        if self.cursor > pool {
            self.cursor -= 1;
        }
        if self.cursor >= self.pools.len() {
            self.cursor = 0;
        }
    }

    /// [`Self::leave`] for every seat, in one pass.
    fn leave_all(&mut self) {
        let stays = |p: &PoolState<T>| !p.closed || p.total > 0;
        let before = &self.pools[..self.cursor];
        self.cursor = before.iter().filter(|p| stays(p)).count();
        self.pools.retain(stays);
        if self.cursor >= self.pools.len() {
            self.cursor = 0;
        }
    }

    pub(super) fn take_budget(&mut self, pool: usize) {
        let p = &mut self.pools[pool];
        p.total += 1;
        p.load.send_modify(|l| l.units += 1);
        self.used += 1;
        self.cursor = (pool + 1) % self.pools.len();
    }

    pub(super) fn free_one(&mut self, pool: usize) {
        let p = &mut self.pools[pool];
        p.total -= 1;
        p.load.send_modify(|l| l.units -= 1);
        self.used -= 1;
    }

    /// Takes `entry`, idle or checked out until now, out of use. Its place stays taken.
    pub(super) fn begin_close(
        &mut self,
        pool: usize,
        entry: Entry<T>,
        goodbye: bool,
    ) -> Closing<T> {
        entry.server.closing();
        self.mark_closing(pool);
        Closing {
            entry,
            seat: self.seat(pool),
            goodbye,
            yielded: false,
        }
    }

    /// Counts a connection of `pool`, or the opening of one, as being closed, until [`Self::let_go`].
    pub(super) fn mark_closing(&mut self, pool: usize) {
        self.closing += 1;
        let p = &mut self.pools[pool];
        p.closing += 1;
        p.load.send_modify(|l| l.closing += 1);
    }

    /// The server has let go of a connection that was being closed: its place is free, and offered to those that wait.
    /// Returns what is to be closed for that.
    pub(super) fn let_go(&mut self, id: u64, yielded: bool) -> Vec<Closing<T>> {
        let pool = self.index(id);
        self.closing -= 1;
        let p = &mut self.pools[pool];
        p.closing -= 1;
        p.load.send_modify(|l| l.closing -= 1);
        self.free_one(pool);
        let share = self.share();
        self.hand_out(yielded.then_some(pool), share);
        let evicted = self.rebalance();
        self.leave(pool);
        evicted
    }

    pub(super) fn has_live_waiter(&mut self, pool: usize) -> bool {
        let w = &mut self.pools[pool].waiters;
        while w.front().is_some_and(|w| w.tx.is_closed()) {
            w.pop_front();
        }
        !w.is_empty()
    }

    /// Queues a checkout in the place its ticket gives it: at the end, unless it had been served already.
    pub(super) fn enqueue(&mut self, pool: usize, ticket: u64) -> oneshot::Receiver<Grant<T>> {
        let (tx, rx) = oneshot::channel();
        let waiters = &mut self.pools[pool].waiters;
        let at = waiters.partition_point(|w| w.ticket < ticket);
        waiters.insert(at, Waiter { ticket, tx });
        rx
    }

    /// Give a connection to the first live waiter of the pool (FIFO); hands it back if nobody is waiting.
    pub(super) fn hand_conn(&mut self, pool: usize, mut entry: Entry<T>) -> Option<Entry<T>> {
        while let Some(Waiter { tx, .. }) = self.pools[pool].waiters.pop_front() {
            match tx.send(Grant::Conn(entry, self.seat(pool))) {
                Ok(()) => return None,
                Err(Grant::Conn(e, _)) => entry = e,
                Err(Grant::Slot(_)) => unreachable!("sent a connection"),
            }
        }
        Some(entry)
    }

    /// Share of the budget a pool may keep when others want units: `max / D`, D being the pools that hold a
    /// connection (idle, checked out, being opened or being closed) or have a live waiter. An idle connection keeps its
    /// pool's claim until it expires; the waiters of a paused pool make none. Can be 0 when there are more pools than
    /// units; "below share" then means holding fewer than one connection (see `cap`). Leftover units of an uneven split
    /// are nobody's to take.
    fn share(&mut self) -> usize {
        let mut d = 0;
        for p in 0..self.pools.len() {
            if self.pools[p].total > 0 || (!self.pools[p].paused && self.has_live_waiter(p)) {
                d += 1;
            }
        }
        self.max / d.max(1)
    }

    /// Hands free budget to the waiting pools below the share (round-robin, never `skip`); what they do not take
    /// anyone, including `skip`, may have.
    fn hand_out(&mut self, skip: Option<usize>, share: usize) {
        self.dispatch_budget(skip, Some(share.max(1)));
        if self.used < self.max {
            self.dispatch_budget(None, None);
        }
    }

    /// Whether some pool is owed a unit that no connection being closed will give: the budget is exhausted and the pool
    /// has a live waiter and room, and holds fewer than the share. Such a pool never holds more than the share, so it is
    /// never one that must give.
    fn someone_is_owed(&mut self, share: usize) -> bool {
        if self.used < self.max {
            return false;
        }
        let coming = self.closing.saturating_sub(self.used - self.max);
        let mut owed = 0;
        (0..self.pools.len()).any(|p| {
            if !self.pools[p].has_room()
                || self.pools[p].total >= share.max(1)
                || !self.has_live_waiter(p)
            {
                return false;
            }
            let p = &self.pools[p];
            let lacks = share.max(1).min(p.size) - p.total;
            let waiting = p.waiters.iter().filter(|w| !w.tx.is_closed());
            owed += waiting.take(lacks).count();
            owed > coming
        })
    }

    /// Of the pools above the share that have an idle connection, the one that holds most.
    fn giver(&self, share: usize) -> Option<usize> {
        (0..self.pools.len())
            .filter(|&p| !self.pools[p].idle.is_empty() && self.pools[p].kept() > share)
            .max_by_key(|&p| self.pools[p].kept())
    }

    /// Takes the oldest idle connection of a pool out of use.
    fn evict(&mut self, pool: usize) -> Closing<T> {
        let entry = self.pools[pool].idle.remove(0);
        self.begin_close(pool, entry, true)
    }

    /// [`Self::evict`] for all of them.
    pub(super) fn evict_all(&mut self, pool: usize) -> Vec<Closing<T>> {
        let idle = std::mem::take(&mut self.pools[pool].idle);
        idle.into_iter()
            .map(|entry| self.begin_close(pool, entry, true))
            .collect()
    }

    /// Moves units from idle connections to the pools that are owed one, as many as there are of both: each time
    /// the oldest idle connection of the pool furthest above the share. A pool at or below its share gives nothing.
    /// Returns the connections for the caller to close outside the lock; [`Self::let_go`] hands their units on.
    ///
    /// Called whenever a waiter is queued or a unit is freed, so that no waiter of a pool below the share is left
    /// behind an idle connection of a pool above it.
    pub(super) fn rebalance(&mut self) -> Vec<Closing<T>> {
        let mut evicted = Vec::new();
        loop {
            let share = self.share();
            if !self.someone_is_owed(share) {
                return evicted;
            }
            let Some(from) = self.giver(share) else {
                return evicted;
            };
            evicted.push(self.evict(from));
        }
    }

    /// Offers free budget to the waiting pools, those below their share first, then settles what is still owed (see
    /// [`Self::rebalance`]).
    pub(super) fn redistribute(&mut self) -> Vec<Closing<T>> {
        let share = self.share();
        self.hand_out(None, share);
        self.rebalance()
    }

    /// Brings the books to limits that have just changed: idle connections beyond a `pool_size` or `upstream_max` are
    /// taken out, for the caller to close, and what there is room for now is given to waiters. Connections in use
    /// follow as they are returned (see [`Self::is_unwanted`]). The seats of pools that left and have nothing open are
    /// forgotten.
    pub(super) fn settle(&mut self) -> Vec<Closing<T>> {
        self.leave_all();
        let mut evicted = Vec::new();
        for p in 0..self.pools.len() {
            while self.pools[p].kept() > self.pools[p].size && !self.pools[p].idle.is_empty() {
                evicted.push(self.evict(p));
            }
        }
        while self.used - self.closing > self.max {
            let share = self.share();
            let Some(from) = self.giver(share) else {
                break;
            };
            evicted.push(self.evict(from));
        }
        evicted.extend(self.redistribute());
        evicted
    }

    /// Whether a connection opened in `epoch` and returned to `pool` now is to be closed, whoever waits for one.
    pub(super) fn is_unwanted(&mut self, pool: usize, epoch: u64) -> bool {
        let p = &self.pools[pool];
        p.epoch != epoch
            || p.closed
            || p.paused
            || p.kept() > p.size
            // Some pool is above the share as long as more is used than there is.
            || (self.used - self.closing > self.max && self.pools[pool].kept() > self.share())
    }

    /// Whether releasing a connection of pool `me` should give its budget unit back instead of keeping it: `me`
    /// holds more than the share and another pool is owed a unit. Whether `me` has waiters of its own does not
    /// matter. Requiring the taker to be below the share keeps leftover units from bouncing between pools.
    pub(super) fn should_yield(&mut self, me: usize) -> bool {
        if self.used < self.max {
            return false;
        }
        let share = self.share();
        self.pools[me].kept() > share && self.someone_is_owed(share)
    }

    /// Give free budget to waiting pools in round-robin order, FIFO within a pool. `skip` is a pool that just
    /// gave a unit up on purpose and must not get it straight back.
    fn dispatch_budget(&mut self, skip: Option<usize>, cap: Option<usize>) {
        let n = self.pools.len();
        'outer: while self.used < self.max {
            for k in 0..n {
                let p = (self.cursor + k) % n;
                if Some(p) == skip
                    || !self.pools[p].has_room()
                    || cap.is_some_and(|c| self.pools[p].total >= c)
                {
                    continue;
                }
                while self.has_live_waiter(p) {
                    let first = self.pools[p].waiters.pop_front().expect("live waiter");
                    if first.tx.send(Grant::Slot(self.seat(p))).is_ok() {
                        self.take_budget(p);
                        continue 'outer;
                    }
                }
            }
            break;
        }
    }
}

pub(super) type Shared<T> = Arc<Mutex<UpstreamState<T>>>;

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
