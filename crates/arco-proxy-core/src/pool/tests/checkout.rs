use super::*;

#[tokio::test(start_paused = true)]
async fn reuses_idle_connection() {
    let (pool, fake) = one(2);
    let c = pool.checkout(W).await.unwrap();
    let id = c.id;
    c.release();
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 1,
            active: 0,
            waiting: 0
        }
    );
    let c = pool.checkout(W).await.unwrap();
    assert_eq!(c.id, id);
    assert_eq!(fake.opens.load(SeqCst), 1);
}

/// The wait of a checkout ends when it is served, not when it may open a connection.
#[tokio::test(start_paused = true)]
async fn the_wait_includes_the_opening_of_a_connection() {
    let (pool, fake) = one(1);
    fake.delay_ms.store(3000, SeqCst);
    let c = pool.checkout(W).await.unwrap();
    let queued = spawn_checkout(&pool);
    yield_now().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    c.release();
    queued.await.unwrap().unwrap().release();
    pool.checkout(W).await.unwrap().release();
    let wait = pool.counters().wait.snapshot();
    // Idle connection: at once; queued: 1 s; opened: 3 s.
    assert_eq!(wait.buckets.map(|(_, n)| n), [1, 1, 1, 1, 1, 2, 3, 3]);
    assert_eq!((wait.count, wait.sum_seconds), (3, 4.0));
}

#[tokio::test(start_paused = true)]
async fn idle_is_reused_lifo() {
    let (pool, _fake) = one(2);
    let a = pool.checkout(W).await.unwrap();
    let b = pool.checkout(W).await.unwrap();
    let (ida, idb) = (a.id, b.id);
    a.release();
    b.release();
    assert_eq!(pool.checkout(W).await.unwrap().id, idb);
    assert_ne!(idb, ida);
}

#[tokio::test(start_paused = true)]
async fn opens_up_to_pool_size_then_queues() {
    let (pool, fake) = one(2);
    let c1 = pool.checkout(W).await.unwrap();
    let _c2 = pool.checkout(W).await.unwrap();
    let third = spawn_checkout(&pool);
    yield_now().await;
    assert!(!third.is_finished());
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 2,
            waiting: 1
        }
    );
    c1.release();
    let c3 = third.await.unwrap().unwrap();
    assert_eq!(fake.opens.load(SeqCst), 2);
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 2,
            waiting: 0
        }
    );
    drop(c3);
}

#[tokio::test(start_paused = true)]
async fn waiters_are_fifo() {
    let (pool, _fake) = one(1);
    let held = pool.checkout(W).await.unwrap();
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    for n in 0..3 {
        let (pool, order) = (pool.clone(), order.clone());
        tasks.push(tokio::spawn(async move {
            let c = pool.checkout(W).await.unwrap();
            order.lock().unwrap().push(n);
            c.release();
        }));
        yield_now().await;
    }
    held.release();
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn wait_timeout() {
    let (pool, _fake) = one(1);
    let held = pool.checkout(W).await.unwrap();
    let start = tokio::time::Instant::now();
    let r = pool.checkout(W).await;
    assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
    assert_eq!(start.elapsed(), W);
    assert_eq!(pool.stats().waiting, 0);
    held.release();
    assert!(pool.checkout(W).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn cancelled_waiter_does_not_leak_slot() {
    // Dropped before a connection became available.
    let (pool, _fake) = one(1);
    let held = pool.checkout(W).await.unwrap();
    let w1 = spawn_checkout(&pool);
    yield_now().await;
    let w2 = spawn_checkout(&pool);
    yield_now().await;
    w1.abort();
    let _ = w1.await;
    assert_eq!(pool.stats().waiting, 1);
    held.release();
    let c = w2.await.unwrap().unwrap();
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 1,
            waiting: 0
        }
    );
    c.release();

    // Dropped after the connection was already handed to it, before it ran again.
    let held = pool.checkout(W).await.unwrap();
    let w1 = spawn_checkout(&pool);
    yield_now().await;
    let w2 = spawn_checkout(&pool);
    yield_now().await;
    held.release(); // goes to w1's channel
    w1.abort(); // w1 never polls it
    let _ = w1.await;
    let c = w2.await.unwrap().unwrap();
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 1,
            waiting: 0
        }
    );
    c.release();
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 1,
            active: 0,
            waiting: 0
        }
    );
}

#[tokio::test(start_paused = true)]
async fn cancelled_waiter_holding_a_slot_returns_it() {
    // Slot granted by a discard, waiter cancelled before it ran.
    let (pool, _fake) = one(1);
    let held = pool.checkout(W).await.unwrap();
    let w1 = spawn_checkout(&pool);
    yield_now().await;
    let w2 = spawn_checkout(&pool);
    yield_now().await;
    held.discard(); // slot granted to w1
    w1.abort();
    let _ = w1.await;
    let c = w2.await.unwrap().unwrap();
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 1,
            waiting: 0
        }
    );
    drop(c);
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
}

#[tokio::test(start_paused = true)]
async fn cancel_mid_connect_returns_slot_and_budget_once_closed() {
    let gate = Arc::new(Notify::new());
    let fake = Fake {
        gate: Some(gate.clone()),
        ..Fake::default()
    };
    let reg = Registry::new(&config(&[("a", 1)], 1, NodeConfig::default()), fake.clone()).unwrap();
    let pool = reg.pool(&key("a")).unwrap();
    let t = spawn_checkout(&pool);
    yield_now().await;
    assert_eq!(pool.stats().active, 1); // the connection being opened counts
    t.abort();
    let _ = t.await;
    assert_eq!(pool.connections(), (0, 0, 1));
    settle().await;
    gate.notify_one();
    settle().await;
    assert_eq!((pool.books(), fake.live()), ((0, 0), 0));
    assert_eq!(fake.closes.load(SeqCst), 1, "it had come after all");
    gate.notify_one();
    assert!(pool.checkout(W).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn dropped_checkout_is_discarded() {
    let (pool, fake) = one(1);
    let c = pool.checkout(W).await.unwrap();
    drop(c);
    assert_eq!(fake.drops.load(SeqCst), 1);
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
    let _c = pool.checkout(W).await.unwrap();
    assert_eq!(fake.opens.load(SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn idle_connections_close_after_timeout() {
    let (pool, fake) = one(2);
    pool.checkout(W).await.unwrap().release();
    assert_eq!(pool.stats().idle, 1);
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
    assert_eq!(fake.drops.load(SeqCst), 1);
    assert!(
        !pool.reaper_running(),
        "reaper must exit when the pool is empty"
    );
    // Demand again works and restarts the reaper.
    pool.checkout(W).await.unwrap().release();
    assert!(pool.reaper_running());
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(fake.drops.load(SeqCst), 2);
    assert!(!pool.reaper_running());
}

#[tokio::test(start_paused = true)]
async fn connection_older_than_lifetime_is_closed_at_release() {
    let node = NodeConfig {
        server_lifetime: Duration::from_secs(100),
        server_idle_timeout: Duration::from_secs(1000),
        ..NodeConfig::default()
    };
    let fake = Fake::default();
    let reg = Registry::new(&config(&[("a", 1)], 1, node), fake.clone()).unwrap();
    let pool = reg.pool(&key("a")).unwrap();
    let c = pool.checkout(W).await.unwrap();
    tokio::time::sleep(Duration::from_secs(101)).await;
    c.release();
    assert_eq!(fake.drops.load(SeqCst), 1);
    assert_eq!(
        pool.stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
    // An idle connection reaching its lifetime is reaped too.
    pool.checkout(W).await.unwrap().release();
    tokio::time::sleep(Duration::from_secs(101)).await;
    assert_eq!(fake.drops.load(SeqCst), 2);
    assert_eq!(pool.stats().idle, 0);
}

#[tokio::test(start_paused = true)]
async fn no_connection_is_opened_without_demand() {
    let (reg, fake) = setup(&[("a", 2), ("b", 2)], 4);
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(fake.opens.load(SeqCst), 0);
    assert!(reg.pool(&key("a")).is_some());
    assert!(reg.pool(&key("zzz")).is_none());
    assert_eq!(
        reg.pool(&key("a")).unwrap().stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
}

#[tokio::test(start_paused = true)]
async fn connect_error_does_not_poison_pool() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let pool = reg.pool(&key("a")).unwrap();
    fake.fail.store(true, SeqCst);
    for _ in 0..3 {
        let r = pool.checkout(W).await;
        assert!(matches!(
            r,
            Err(CheckoutError::Connect(ServerError::Timeout))
        ));
        assert_eq!(
            pool.stats(),
            PoolStats {
                idle: 0,
                active: 0,
                waiting: 0
            }
        );
    }
    fake.fail.store(false, SeqCst);
    assert!(pool.checkout(W).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn swapped_connection_is_closed_not_pooled() {
    let (reg, fake) = setup(&[("a", 2), ("b", 2)], 4);
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let mut ca = a.checkout(W).await.unwrap();
    let mut cb = b.checkout(W).await.unwrap();
    std::mem::swap(&mut *ca, &mut *cb);
    ca.release();
    cb.release();
    assert_eq!(fake.drops.load(SeqCst), 2);
    assert_eq!(
        a.stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
    assert_eq!(
        b.stats(),
        PoolStats {
            idle: 0,
            active: 0,
            waiting: 0
        }
    );
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn wait_deadline_bounds_the_connect() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let pool = reg.pool(&key("a")).unwrap();
    fake.delay_ms.store(10_000, SeqCst);
    let start = tokio::time::Instant::now();
    let r = pool.checkout(Duration::from_secs(1)).await;
    assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
    let e = start.elapsed();
    assert!(
        e >= Duration::from_secs(1) && e < Duration::from_millis(1100),
        "{e:?}"
    );
    assert_eq!((pool.connections(), pool.books()), ((0, 0, 1), (1, 1)));
    tokio::time::sleep(CLOSE_LIMIT * 2).await;
    assert_eq!((pool.connections(), pool.books()), ((0, 0, 0), (0, 0)));
    fake.delay_ms.store(0, SeqCst);
    assert!(pool.checkout(W).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn time_queued_counts_against_the_connect() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let pool = reg.pool(&key("a")).unwrap();
    let held = pool.checkout(W).await.unwrap();
    fake.delay_ms.store(600, SeqCst);
    let p = pool.clone();
    let start = tokio::time::Instant::now();
    let waiter = tokio::spawn(async move {
        let r = p.checkout(Duration::from_secs(1)).await;
        (r.is_err(), start.elapsed())
    });
    yield_now().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    held.discard(); // slot granted at 600 ms, connect would end at 1200 ms
    let (timed_out, elapsed) = waiter.await.unwrap();
    assert!(timed_out);
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_millis(1100),
        "{elapsed:?}"
    );
    assert_eq!(pool.books(), (1, 1));
    tokio::time::sleep(CLOSE_LIMIT * 2).await;
    assert_eq!(pool.books(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn unusable_idle_connection_is_skipped() {
    let (pool, fake) = one(2);
    let (a, b) = (
        pool.checkout(W).await.unwrap(),
        pool.checkout(W).await.unwrap(),
    );
    let (older, newest) = (a.id, b.id);
    a.release();
    b.release();
    fake.dead.lock().unwrap().push(newest); // the one reused first
    let c = pool.checkout(W).await.unwrap();
    assert_eq!(c.id, older);
    assert_eq!(pool.stats(), stats(0, 1, 0));
    assert_eq!((fake.opens.load(SeqCst), fake.drops.load(SeqCst)), (2, 1));
    assert_eq!(fake.closes.load(SeqCst), 0, "a dead one is just dropped");
    assert_books(&fake, &pool);
}

#[tokio::test(start_paused = true)]
async fn all_idle_unusable_opens_a_new_one() {
    // The budget is full of dead connections: it must come back before the new one is opened.
    let (reg, fake) = setup(&[("a", 2)], 2);
    let pool = reg.pool(&key("a")).unwrap();
    let (a, b) = (
        pool.checkout(W).await.unwrap(),
        pool.checkout(W).await.unwrap(),
    );
    fake.dead.lock().unwrap().extend([a.id, b.id]);
    a.release();
    b.release();
    let start = tokio::time::Instant::now();
    let c = pool.checkout(W).await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(c.id, 2);
    assert_eq!(pool.stats(), stats(0, 1, 0));
    assert_eq!(fake.drops.load(SeqCst), 2);
    assert_books(&fake, &pool);
}

/// Opening the replacement of a dead connection is bound by the checkout's one deadline.
#[tokio::test(start_paused = true)]
async fn replacing_an_unusable_connection_keeps_the_deadline() {
    let (pool, fake) = one(1);
    let c = pool.checkout(W).await.unwrap();
    fake.dead.lock().unwrap().push(c.id);
    c.release();
    fake.delay_ms.store(10_000, SeqCst);
    let start = tokio::time::Instant::now();
    let r = pool.checkout(Duration::from_secs(1)).await;
    assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
    assert!(start.elapsed() < Duration::from_millis(1100));
    tokio::time::sleep(CLOSE_LIMIT * 2).await;
    assert_eq!(pool.books(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn healthy_connections_are_closed_politely_and_broken_ones_dropped() {
    let node = NodeConfig {
        server_lifetime: Duration::from_secs(100),
        ..NodeConfig::default()
    };
    let fake = Fake::default();
    let reg = Registry::new(&config(&[("a", 1), ("b", 1)], 1, node), fake.clone()).unwrap();
    let (a, b) = (reg.pool(&key("a")).unwrap(), reg.pool(&key("b")).unwrap());
    let counts = || (fake.closes.load(SeqCst), fake.drops.load(SeqCst));

    a.checkout(W).await.unwrap().release();
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(counts(), (1, 1), "idle timeout");
    let c = a.checkout(W).await.unwrap();
    tokio::time::sleep(Duration::from_secs(101)).await;
    c.release();
    assert_eq!(counts(), (2, 2), "lifetime");
    a.checkout(W).await.unwrap().release();
    let c = b.checkout(W).await.unwrap();
    assert_eq!(counts(), (3, 3), "eviction");
    let aw = spawn_checkout(&a);
    yield_now().await;
    c.release();
    assert_eq!(counts(), (4, 4), "surplus");
    aw.await.unwrap().unwrap().discard();
    assert_eq!(counts(), (4, 5), "discarded");
}
