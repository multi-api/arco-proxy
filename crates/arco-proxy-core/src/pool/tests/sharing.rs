use super::*;

#[tokio::test(start_paused = true)]
async fn upstream_max_is_shared_and_fair() {
    let (reg, _fake) = setup(&[("a", 4), ("b", 4)], 4);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let mut a_held = Vec::new();
    for _ in 0..4 {
        a_held.push(a.checkout(W).await.unwrap());
    }
    let bw = spawn_checkout(&b);
    yield_now().await;
    let aw = spawn_checkout(&a);
    yield_now().await;
    let check = |a_waits: bool, b_waits: bool| {
        let (sa, sb) = (a.stats(), b.stats());
        assert!(
            sa.active + sb.active <= 4,
            "sum {} {}",
            sa.active,
            sb.active
        );
        if b_waits {
            assert!(sa.active <= 3, "a holds {}", sa.active);
        }
        if a_waits {
            assert!(sb.active <= 3, "b holds {}", sb.active);
        }
    };
    // Freed budget goes to the other waiting pool first.
    a_held.pop().unwrap().discard();
    yield_now().await;
    let b1 = bw.await.unwrap().unwrap();
    assert_eq!((a.stats().active, b.stats().active), (3, 1));
    check(true, false);
    // Next freed unit goes to a's waiter (round robin), b is not waiting any more.
    a_held.pop().unwrap().discard();
    let a_new = aw.await.unwrap().unwrap();
    assert_eq!((a.stats().active, b.stats().active), (3, 1));
    // Both waiting again; the next freed unit alternates.
    let bw2 = spawn_checkout(&b);
    let aw2 = spawn_checkout(&a);
    yield_now().await;
    check(true, true);
    a_held.pop().unwrap().discard();
    let b2 = bw2.await.unwrap().unwrap();
    check(true, true);
    assert_eq!((a.stats().active, b.stats().active), (2, 2));
    drop(b1);
    let a2 = aw2.await.unwrap().unwrap();
    check(false, false);
    assert!(a.stats().active + b.stats().active <= 4);
    drop((a_new, a2, b2, a_held));
}

#[tokio::test(start_paused = true)]
async fn discarded_connection_budget_goes_to_other_pool() {
    let (reg, _fake) = setup(&[("a", 1), ("b", 1)], 1);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let held = a.checkout(W).await.unwrap();
    let bw = spawn_checkout(&b);
    yield_now().await;
    held.discard();
    assert!(bw.await.unwrap().is_ok());
}

#[tokio::test(start_paused = true)]
async fn uneven_budget_does_not_churn() {
    no_churn(&["a", "b"], 3, 1, &[2, 1]).await;
}

#[tokio::test(start_paused = true)]
async fn uneven_budget_three_pools_does_not_churn() {
    no_churn(&["a", "b", "c"], 8, 2, &[4, 2, 2]).await;
}

#[test]
fn yielded_unit_returns_to_releaser_when_taker_vanished() {
    let pool = |total, waiters| PoolState::<u32> {
        total,
        waiters,
        ..PoolState::new(2, 0, load_of(total))
    };
    let (a_tx, mut a_rx) = oneshot::channel();
    let (b_tx, b_rx) = oneshot::channel();
    let books = UpstreamState::new(2);
    let mut st = lock(&books);
    // A holds 2 (over its share of 1) and has a waiter; B holds none and waits.
    st.join(pool(2, VecDeque::from([waiter(0, a_tx)])));
    st.join(pool(0, VecDeque::from([waiter(0, b_tx)])));
    st.used = 2;
    assert!(st.should_yield(0));
    drop(b_rx); // the starved waiter is cancelled between the check and the hand-off
    let closing = st.begin_close(0, entry(0), true);
    assert_eq!(
        (st.used, st.pools[0].total),
        (2, 2),
        "taken until it is gone"
    );
    assert!(st.let_go(closing.seat.id, true).is_empty());
    assert!(
        matches!(a_rx.try_recv(), Ok(Grant::Slot(_))),
        "unit must go back to the releaser's waiter"
    );
    assert_eq!((st.used, st.pools[0].total), (2, 2));
}

#[tokio::test(start_paused = true)]
async fn idle_connections_of_another_pool_do_not_block_budget() {
    let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(a.checkout(W).await.unwrap());
    }
    for c in held {
        c.release();
    }
    assert_eq!(a.stats().idle, 4);
    let start = tokio::time::Instant::now();
    // A holds 4, share is 2 once B has demand: B evicts from A until A is at its share.
    let b1 = b.checkout(W).await.unwrap();
    let b2 = b.checkout(W).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(fake.drops.load(SeqCst), 2);
    assert_eq!((a.stats().idle, b.stats().active), (2, 2));
    // A is now at its share: B's third checkout waits for A's idle connections to expire.
    let p = b.clone();
    let third = tokio::spawn(async move { p.checkout(Duration::from_secs(120)).await });
    yield_now().await;
    assert!(!third.is_finished());
    assert_eq!(a.stats().idle, 2);
    let b3 = third.await.unwrap().unwrap();
    assert!(start.elapsed() >= Duration::from_secs(60));
    assert_eq!(fake.drops.load(SeqCst), 4);
    drop((b1, b2, b3));
}

#[tokio::test(start_paused = true)]
async fn idle_share_is_not_evicted() {
    let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let a1 = a.checkout(W).await.unwrap();
    let a2 = a.checkout(W).await.unwrap();
    a1.release();
    a2.release();
    let _b1 = b.checkout(W).await.unwrap();
    let _b2 = b.checkout(W).await.unwrap();
    let p = b.clone();
    let waiter = tokio::spawn(async move { p.checkout(Duration::from_secs(120)).await });
    yield_now().await;
    // A's two idle connections are its share (4 / 2): they are not evicted.
    assert_eq!((a.stats().idle, fake.drops.load(SeqCst)), (2, 0));
    assert!(!waiter.is_finished());
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(fake.drops.load(SeqCst), 2);
    assert!(waiter.await.unwrap().is_ok());
}

#[tokio::test(start_paused = true)]
async fn light_tenant_keeps_its_connection_under_contention() {
    let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let all = [a.clone(), b.clone()];
    a.checkout(W).await.unwrap().release();
    let stop = Arc::new(AtomicBool::new(false));
    let served = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (b, stop, served, all) = (b.clone(), stop.clone(), served.clone(), all.clone());
        tasks.push(tokio::spawn(async move {
            while !stop.load(SeqCst) {
                let c = b.checkout(W).await.expect("b is served");
                let sum: usize = all.iter().map(|p| p.stats().active).sum();
                assert!(sum <= 4);
                tokio::time::sleep(Duration::from_millis(1)).await;
                c.release();
                served.fetch_add(1, SeqCst);
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await; // warm-up
    let a_drops = fake.a_drops.load(SeqCst);
    let b_before = served.load(SeqCst);
    for _ in 0..50 {
        let t = tokio::time::Instant::now();
        let c = a.checkout(W).await.unwrap();
        assert_eq!(t.elapsed(), Duration::ZERO, "a must not queue behind b");
        c.release();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        fake.a_drops.load(SeqCst),
        a_drops,
        "a's connection was closed"
    );
    assert!(served.load(SeqCst) > b_before + 100, "b keeps being served");
    stop.store(true, SeqCst);
    for t in tasks {
        t.await.unwrap();
    }
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn busy_pool_yields_budget_on_release() {
    let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let all = [a.clone(), b.clone()];
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(a.checkout(W).await.unwrap());
    }
    let mut tasks = Vec::new();
    for _ in 0..4 {
        tasks.push(churn(&a, &all, 4, 25));
    }
    for _ in 0..4 {
        tasks.push(churn(&b, &all, 4, 25));
    }
    yield_now().await;
    assert_eq!((a.stats().waiting, b.stats().waiting), (4, 4));
    for c in held {
        c.release(); // release() only, never discard()
    }
    // Fair share is 4 / 2 = 2 each, both pools having demand.
    assert_eq!((a.stats().active, b.stats().active), (2, 2));
    for t in tasks {
        t.await.unwrap();
    }
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn fair_share_with_three_pools() {
    let (reg, fake) = setup(&[("a", 6), ("b", 6), ("c", 6)], 6);
    let all: Vec<_> = ["a", "b", "c"]
        .iter()
        .map(|n| reg.pool(&key(n)).unwrap())
        .collect();
    let mut held = Vec::new();
    for _ in 0..6 {
        held.push(all[0].checkout(W).await.unwrap());
    }
    let mut tasks = Vec::new();
    for p in &all {
        for _ in 0..4 {
            tasks.push(churn(p, &all, 6, 20));
        }
    }
    yield_now().await;
    for c in held {
        c.release();
    }
    for p in &all {
        assert_eq!(p.stats().active, 2);
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_books(&fake, &all[0]);
}

#[tokio::test(start_paused = true)]
async fn expired_idle_budget_goes_to_waiting_pool() {
    let node = NodeConfig {
        server_idle_timeout: Duration::from_secs(1),
        ..NodeConfig::default()
    };
    let fake = Fake::default();
    let reg = Registry::new(&config(&[("a", 1), ("b", 1)], 1, node), fake.clone()).unwrap();
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let mut c = a.checkout(W).await.unwrap();
    let bw = spawn_checkout(&b);
    yield_now().await;
    // Park the connection as an already expired idle entry of a (no reaper has run for it).
    let entry = c.entry.take().unwrap();
    drop(c);
    tokio::time::advance(Duration::from_secs(1)).await;
    a.with_books(|st, i, _| st.pools[i].idle.push(entry));
    let aw = spawn_checkout(&a);
    yield_now().await;
    // The unit freed by the expired entry goes to the pool that was already waiting, not to a.
    assert!(bw.is_finished(), "b was already waiting");
    assert!(bw.await.unwrap().is_ok());
    assert!(!aw.is_finished());
    aw.abort();
}

#[tokio::test(start_paused = true)]
async fn slot_freed_by_yield_for_cancelled_waiter_returns_to_budget() {
    let (reg, fake) = setup(&[("a", 1), ("b", 1)], 1);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let held = a.checkout(W).await.unwrap();
    let bw1 = spawn_checkout(&b);
    yield_now().await;
    held.release(); // yields: a closes, the unit is granted to bw1
    bw1.abort(); // never ran
    let _ = bw1.await;
    assert_eq!(a.stats().active + b.stats().active, 0);
    assert_books(&fake, &a);
    assert!(a.checkout(W).await.is_ok());
}

/// The unit of a dead connection goes through the normal round-robin: a pool already waiting gets it first.
#[tokio::test(start_paused = true)]
async fn unit_of_an_unusable_connection_goes_to_a_waiting_pool() {
    let (reg, fake) = setup(&[("a", 1), ("b", 1), ("c", 1)], 2);
    let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
    let idle = a.checkout(W).await.unwrap();
    fake.dead.lock().unwrap().push(idle.id);
    let held = b.checkout(W).await.unwrap();
    idle.release();
    // Two units, three pools: the share is 0 and c, holding nothing, may take a's idle connection. Keep a's
    // connection out of its reach while c queues, as if a had just taken it from its idle list.
    let entry = a.with_books(|st, i, _| st.pools[i].idle.pop().unwrap());
    let entry = entry.unwrap();
    let cw = spawn_checkout(&c);
    yield_now().await;
    assert_eq!(c.stats().waiting, 1);
    a.with_books(|st, i, _| st.pools[i].idle.push(entry));
    let aw = spawn_checkout(&a);
    yield_now().await;
    yield_now().await;
    assert!(cw.is_finished() && !aw.is_finished());
    drop(cw.await.unwrap().unwrap());
    drop(aw.await.unwrap().unwrap());
    held.discard();
    assert_books(&fake, &a);
}

/// Four pools on a budget of 8. A's five connections are all idle and B holds the other three. X, holding nothing,
/// queues once and D twice: the unit X is owed and both that D is owed come from A at once.
#[tokio::test(start_paused = true)]
async fn waiter_below_share_evicts_as_many_as_it_needs() {
    let (reg, fake) = setup(&[("a", 8), ("b", 8), ("x", 1), ("d", 8)], 8);
    let [a, b, x, d] = ["a", "b", "x", "d"].map(|n| reg.pool(&key(n)).unwrap());
    let (mut a_conns, mut b_conns) = (Vec::new(), Vec::new());
    for _ in 0..5 {
        a_conns.push(a.checkout(W).await.unwrap());
    }
    for _ in 0..3 {
        b_conns.push(b.checkout(W).await.unwrap());
    }
    for c in a_conns {
        c.release();
    }
    let start = tokio::time::Instant::now();
    let xw = spawn_checkout(&x);
    let (d1, d2) = (spawn_checkout(&d), spawn_checkout(&d));
    let served = async {
        (
            xw.await.unwrap().unwrap(),
            d1.await.unwrap().unwrap(),
            d2.await.unwrap().unwrap(),
        )
    };
    let _held = tokio::time::timeout(Duration::from_secs(1), served)
        .await
        .expect("idle connections over the share must not keep anyone waiting");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(a.stats(), stats(2, 0, 0), "a keeps its share");
    assert_eq!((b.stats().active, x.stats().active), (3, 1));
    assert_eq!(d.stats(), stats(0, 2, 0));
    assert_eq!(fake.closes.load(SeqCst), 3, "evicted politely");
    assert_books(&fake, &a);
}

/// A freed unit goes to a waiter of a pool below its share before one of a pool already at it, wherever the
/// round-robin stands.
#[tokio::test(start_paused = true)]
async fn a_freed_unit_goes_to_the_pool_below_its_share_first() {
    let (reg, fake) = setup(&[("a", 6), ("b", 6), ("c", 6)], 6);
    let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
    let mut held = Vec::new();
    for pool in [&a, &b, &c] {
        for _ in 0..2 {
            held.push(pool.checkout(W).await.unwrap());
        }
    }
    // The last unit went to c, so a is next in the round-robin.
    let aw = spawn_checkout(&a);
    yield_now().await;
    let cw = spawn_checkout(&c);
    yield_now().await;
    held.pop().unwrap().discard(); // c is left with one, its share being two
    yield_now().await;
    assert!(cw.is_finished() && !aw.is_finished());
    assert_eq!((a.stats().active, c.stats().active), (2, 2));
    aw.abort();
    let _ = aw.await;
    drop((cw.await.unwrap().unwrap(), held));
    assert_books(&fake, &a);
}

/// Several waiters of one pool, queued while it was not entitled to more, are all served in one pass when it
/// becomes entitled, and the pass stops at the giver's share.
#[tokio::test(start_paused = true)]
async fn one_pass_serves_every_entitled_waiter_and_stops_at_the_share() {
    let pool = |total, idle: usize, waiters| PoolState::<usize> {
        total,
        idle: (0..idle).map(entry).collect(),
        waiters,
        ..PoolState::new(8, 0, load_of(total))
    };
    let queued = |n| {
        let (tx, rx) = oneshot::channel();
        (waiter(n, tx), rx)
    };
    let (txs, mut rxs): (VecDeque<_>, Vec<_>) = (0..6).map(queued).unzip();
    let books = UpstreamState::new(8);
    let mut st = lock(&books);
    st.join(pool(8, 8, VecDeque::new()));
    st.join(pool(0, 0, txs));
    st.used = 8;
    let evicted = st.rebalance();
    // Oldest first; four of the six waiters are within the share of 8 / 2.
    let ids: Vec<_> = evicted.iter().map(|c| c.entry.conn).collect();
    assert_eq!(ids, [0, 1, 2, 3]);
    assert!(st.rebalance().is_empty(), "what is being closed will do");
    assert_eq!((st.used, st.pools[0].total, st.pools[1].total), (8, 8, 0));
    for c in evicted {
        assert!(st.let_go(c.seat.id, c.yielded).is_empty());
    }
    assert_eq!((st.used, st.pools[0].total, st.pools[1].total), (8, 4, 4));
    let granted = rxs.iter_mut().filter_map(|rx| rx.try_recv().ok()).count();
    assert_eq!(granted, 4);
    assert!(st.rebalance().is_empty(), "stable");
}

/// The waiters of a paused pool cannot be served, so they claim no share that others could use.
#[tokio::test(start_paused = true)]
async fn a_paused_pool_with_waiters_claims_no_share() {
    let (reg, _fake) = setup(&[("a", 4), ("b", 4), ("c", 4)], 4);
    let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(b.checkout(W).await.unwrap());
    }
    for c in held {
        c.release();
    }
    a.pause().await;
    let aw = spawn_checkout(&a);
    settle().await;
    // Two pools share the four units: c gets its two from b at once.
    let served = [spawn_checkout(&c), spawn_checkout(&c)];
    settle().await;
    assert!(served.iter().all(|w| w.is_finished()));
    assert_eq!((b.stats(), c.stats()), (stats(2, 0, 0), stats(0, 2, 0)));
    assert!(!aw.is_finished());
    aw.abort();
}

fn entry<T>(conn: T) -> Entry<T> {
    Entry {
        conn,
        created: Instant::now(),
        released: Instant::now(),
        epoch: 0,
        target: 0,
        server: Arc::new(stats::Server::new(0, Instant::now())),
        counters: Arc::new(stats::Pool::new(key("p"))),
    }
}
