use super::*;

#[test]
fn registry_rejects_unvalidated_config() {
    let mut cfg = config(&[("a", 1)], 1, NodeConfig::default());
    cfg.pools[0].upstream = "nope".into();
    assert!(Registry::new(&cfg, Fake::default()).is_err());
}

#[tokio::test(start_paused = true)]
async fn added_pool_serves() {
    let (reg, fake) = setup(&[("a", 2)], 2);
    let a = reg.pool(&key("a")).unwrap();
    let held = [a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap()];
    apply(&reg, |c| c.pools.push(pool_config("b", 1))).await;
    let b = reg.pool(&key("b")).unwrap();
    // It shares the budget with those that were there: a is above its share now.
    let bw = spawn_checkout(&b);
    settle().await;
    assert!(!bw.is_finished());
    let [first, _second] = held;
    first.release();
    let c = bw.await.unwrap().unwrap();
    assert_eq!(c.key, key("b"));
    assert_books(&fake, &a);
    assert!(Arc::ptr_eq(&a, &reg.pool(&key("a")).unwrap()));
}

#[tokio::test(start_paused = true)]
async fn removed_pool_refuses_new_checkouts_and_closes_returns() {
    let (reg, fake) = setup(&[("a", 2), ("b", 2)], 2);
    let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
    let (a1, a2) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
    let start = Instant::now();
    let aw = spawn_checkout(&a);
    settle().await;
    a2.release();
    aw.await.unwrap().unwrap().release();
    let a2 = a.checkout(W).await.unwrap();
    let aw = spawn_checkout(&a);
    settle().await;

    apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
    assert!(matches!(aw.await.unwrap(), Err(CheckoutError::Removed)));
    assert!(matches!(a.checkout(W).await, Err(CheckoutError::Removed)));
    assert_eq!(start.elapsed(), Duration::ZERO, "told at once");
    assert!(reg.pool(&key("a")).is_none());
    assert!(a.is_retired());

    // What it has open counts until it is returned; then its budget is the others'.
    assert_eq!((a.stats(), b.books()), (stats(0, 2, 0), (2, 2)));
    let (b1, b2) = (spawn_checkout(&b), spawn_checkout(&b));
    settle().await;
    a1.release();
    assert_eq!(fake.closes.load(SeqCst), 1);
    let _b1 = b1.await.unwrap().unwrap();
    a2.release();
    let _b2 = b2.await.unwrap().unwrap();
    assert_eq!((a.stats(), b.stats()), (stats(0, 0, 0), stats(0, 2, 0)));
    assert_books(&fake, &b);
    assert_eq!(b.seats(), 1, "the seat left with its last connection");
}

#[tokio::test(start_paused = true)]
async fn removed_pool_closes_its_idle_connections() {
    let (reg, fake) = setup(&[("a", 1), ("b", 1)], 1);
    let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
    a.checkout(W).await.unwrap().release();
    apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
    assert_eq!((fake.live(), fake.closes.load(SeqCst)), (0, 1));
    assert_eq!((b.books(), b.seats()), ((0, 0), 1));
    b.checkout(W).await.unwrap().release();
    // By hand, twice.
    b.retire();
    b.retire();
    assert_eq!(fake.live(), 0);
    assert!(reg.pool(&key("b")).is_none());
}

#[tokio::test(start_paused = true)]
async fn smaller_pool_size_closes_surplus_on_release() {
    let (reg, fake) = setup(&[("a", 4)], 10);
    let a = reg.pool(&key("a")).unwrap();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(a.checkout(W).await.unwrap());
    }
    held.pop().unwrap().release();
    apply(&reg, |c| c.pools[0].pool_size = 2).await;
    assert_eq!(a.stats(), stats(0, 3, 0), "the idle one at once");
    let waiter = spawn_checkout(&a);
    settle().await;
    held.pop().unwrap().release();
    settle().await;
    assert!(!waiter.is_finished(), "two are still in use");
    assert_eq!((fake.live(), fake.closes.load(SeqCst)), (2, 2));
    held.pop().unwrap().release();
    let c = waiter.await.unwrap().unwrap();
    assert_eq!(fake.opens.load(SeqCst), 4, "within the size: handed on");
    c.release();
    assert_eq!(a.stats(), stats(1, 1, 0));
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn larger_pool_size_serves_waiters_at_once() {
    let (reg, fake) = setup(&[("a", 1)], 3);
    let a = reg.pool(&key("a")).unwrap();
    let _held = a.checkout(W).await.unwrap();
    let start = Instant::now();
    let waiters: Vec<_> = (0..3).map(|_| spawn_checkout(&a)).collect();
    settle().await;
    apply(&reg, |c| c.pools[0].pool_size = 3).await;
    settle().await;
    let served = waiters.iter().filter(|w| w.is_finished()).count();
    assert_eq!((served, a.stats()), (2, stats(0, 3, 1)));
    assert_eq!(start.elapsed(), Duration::ZERO);
    // The shared budget is the bound of the third.
    apply(&reg, |c| {
        c.upstreams.get_mut("up").unwrap().upstream_max = 4;
        c.pools[0].pool_size = 4;
    })
    .await;
    settle().await;
    assert!(waiters.iter().all(|w| w.is_finished()));
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn password_or_target_change_closes_old_connections_after_their_transaction() {
    type Change = fn(&mut Config);
    let new_password: Change = |c| c.pools[0].password = Secret::new("new".into());
    let new_database: Change = |c| c.pools[0].upstream_database = "db2".into();
    for (change, opened_with) in [
        (new_password, "h/a/new"),
        (retarget as Change, "h2/a/pw"),
        (new_database, "h/db2/pw"),
    ] {
        let (reg, fake) = setup(&[("a", 2), ("b", 2)], 4);
        let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
        let old = a.checkout(W).await.unwrap();
        let other = a.checkout(W).await.unwrap();
        assert_eq!(old.opened_with, "h/a/pw");
        other.release();
        apply(&reg, change).await;
        assert_eq!(a.stats(), stats(0, 1, 0), "the idle one is closed at once");
        assert_eq!(fake.drops.load(SeqCst), 1);

        let new = a.checkout(W).await.unwrap();
        assert_eq!(new.opened_with, opened_with);
        // The one in use counts against the size until it is returned, and is not handed on.
        let waiter = spawn_checkout(&a);
        settle().await;
        assert!(!waiter.is_finished());
        old.release();
        assert_eq!(fake.closes.load(SeqCst), 2);
        assert_eq!(waiter.await.unwrap().unwrap().opened_with, opened_with);
        // A connection of now is kept.
        let id = new.id;
        new.release();
        assert_eq!(a.checkout(W).await.unwrap().id, id);
        assert_books(&fake, &b);
    }
}

/// A connection of before must not reach a client even if it was on its way when the pool changed.
#[tokio::test(start_paused = true)]
async fn a_connection_handed_over_before_the_change_is_not_used_after_it() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    let held = a.checkout(W).await.unwrap();
    let (first, second) = (spawn_checkout(&a), spawn_checkout(&a));
    settle().await;
    let old = reg.config();
    let mut new = Config::clone(&old);
    retarget(&mut new);
    let diff = old.diff(&new);
    // Sent to the first waiter, which has not run when the change is made.
    held.release();
    reg.put_in_force(
        Arc::new(new),
        &diff,
        &diff.changed.iter().cloned().collect(),
        HashMap::new(),
    );
    let c = first.await.unwrap().unwrap();
    assert_eq!(c.opened_with, "h2/a/pw");
    assert!(!second.is_finished(), "it kept its turn");
    c.release();
    assert_eq!(second.await.unwrap().unwrap().opened_with, "h2/a/pw");
    assert_eq!(fake.opens.load(SeqCst), 2);
    assert_books(&fake, &a);
}

/// The old upstream may be the one that does not answer: whoever waits for it goes on with the new one as soon as the
/// place of the old attempt is free, which takes [`CLOSE_LIMIT`] at most.
#[tokio::test(start_paused = true)]
async fn a_connect_under_old_settings_is_given_up() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    fake.delay_ms.store(20_000, SeqCst);
    let waiter = spawn_checkout(&a);
    settle().await;
    fake.delay_ms.store(0, SeqCst);
    let start = Instant::now();
    apply(&reg, retarget).await;
    let c = waiter.await.unwrap().unwrap();
    assert_eq!((&*c.opened_with, start.elapsed()), ("h2/a/pw", CLOSE_LIMIT));
    assert_eq!(a.counters().server_close_timeouts.get(), 1);
    assert_eq!(fake.opens.load(SeqCst), 1);
    assert_books(&fake, &a);
    c.discard();

    fake.delay_ms.store(20_000, SeqCst);
    let waiter = spawn_checkout(&a);
    settle().await;
    a.retire();
    assert!(matches!(waiter.await.unwrap(), Err(CheckoutError::Removed)));
    assert_eq!(start.elapsed(), CLOSE_LIMIT, "not a moment later");
    assert_eq!(a.connections(), (0, 0, 1));
    tokio::time::sleep(CLOSE_LIMIT * 2).await;
    assert_eq!(a.stats(), stats(0, 0, 0));
}

/// A pool that points at another upstream takes its queue along; what it has open stays in the old budget.
#[tokio::test(start_paused = true)]
async fn a_pool_that_moves_counts_in_the_upstream_of_each_connection() {
    let fake = Fake::default();
    let mut cfg = config(&[("a", 2), ("b", 2), ("c", 1)], 2, NodeConfig::default());
    let other = Upstream {
        host: "other".into(),
        upstream_max: 1,
        ..cfg.upstreams["up"].clone()
    };
    cfg.upstreams.insert("other".into(), other);
    cfg.pools[2].upstream = "other".into();
    let reg = Registry::new(&cfg, fake.clone()).unwrap();
    let [a, b, c] = ["a", "b", "c"].map(|n| reg.pool(&key(n)).unwrap());
    let (a1, a2) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut waiters = Vec::new();
    for n in 0..3 {
        let (a, order) = (a.clone(), order.clone());
        waiters.push(tokio::spawn(async move {
            let c = a.checkout(W).await.unwrap();
            assert_eq!(c.opened_with, "other/a/pw");
            order.lock().unwrap().push(n);
            yield_now().await;
            c.release();
        }));
    }
    settle().await;
    apply(&reg, |c| {
        c.pools[0].upstream = "other".into();
        c.pools[0].pool_size = 1;
    })
    .await;
    for w in waiters {
        w.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), [0, 1, 2]);
    assert_eq!((b.books(), c.books()), ((2, 2), (1, 1)));
    assert_eq!(a.stats(), stats(1, 2, 0));
    let bw = spawn_checkout(&b);
    settle().await;
    assert!(!bw.is_finished());
    a1.release();
    let _b1 = bw.await.unwrap().unwrap();
    a2.discard();
    assert_eq!((b.books(), b.seats()), ((1, 1), 1));
    assert_eq!((c.books(), c.seats()), ((1, 1), 2));
    assert_eq!(fake.live(), 2);
    // The reaper of the pool goes on in the new place.
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(c.books(), (0, 0));
    assert!(!a.reaper_running());
}

/// An upstream that is removed and comes back while a connection to it is open goes on with the same books.
#[tokio::test(start_paused = true)]
async fn an_upstream_that_comes_back_still_counts_what_is_open() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    let held = a.checkout(W).await.unwrap();
    let whole = reg.config();
    apply(&reg, |c| {
        c.pools.clear();
        c.upstreams.clear();
    })
    .await;
    assert!(reg.upstreams().is_empty());
    apply(&reg, |c| *c = Config::clone(&whole)).await;
    let again = reg.pool(&key("a")).unwrap();
    assert!(!Arc::ptr_eq(&a, &again));
    assert!(Arc::ptr_eq(a.counters(), again.counters()));
    assert_eq!(again.books(), (1, 1));
    let waiter = spawn_checkout(&again);
    settle().await;
    assert!(!waiter.is_finished());
    held.release();
    waiter.await.unwrap().unwrap().release();
    assert_books(&fake, &again);
}

#[tokio::test(start_paused = true)]
async fn upstream_max_change_reshapes_shares() {
    let set_max = |max| {
        move |c: &mut Config| {
            c.upstreams.get_mut("up").unwrap().upstream_max = max;
            for p in &mut c.pools {
                p.pool_size = p.pool_size.min(max);
            }
        }
    };
    let (reg, fake) = setup(&[("a", 8), ("b", 8)], 8);
    let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
    let (mut a_held, mut b_held) = (Vec::new(), Vec::new());
    for _ in 0..4 {
        a_held.push(a.checkout(W).await.unwrap());
        b_held.push(b.checkout(W).await.unwrap());
    }
    a_held.pop().unwrap().release();
    let aw = spawn_checkout(&a);
    settle().await;
    a_held.push(aw.await.unwrap().unwrap());
    apply(&reg, set_max(4)).await;
    assert_eq!(a.books(), (8, 8), "no transaction is cut");
    // b gives back what is above its share of two, though it has a waiter; then keeps the rest.
    let bw = spawn_checkout(&b);
    settle().await;
    for left in [3, 2] {
        b_held.pop().unwrap().release();
        assert_eq!(b.stats(), stats(0, left, 1));
    }
    b_held.pop().unwrap().release();
    b_held.push(bw.await.unwrap().unwrap());
    assert_eq!((b.stats(), a.books()), (stats(0, 2, 0), (6, 6)));
    for c in a_held.drain(..) {
        c.release();
    }
    assert_eq!((a.stats(), a.books()), (stats(2, 0, 0), (4, 4)));

    // Lower still: idle connections above the share of one go at once, and b's as they are returned.
    apply(&reg, set_max(2)).await;
    assert_eq!((a.stats(), b.stats()), (stats(1, 0, 0), stats(0, 2, 0)));
    b_held.pop().unwrap().release();
    assert_eq!((b.stats(), a.books()), (stats(0, 1, 0), (2, 2)));
    // Higher: a waiter is served at once.
    let _a1 = a.checkout(W).await.unwrap();
    let aw = spawn_checkout(&a);
    settle().await;
    assert!(!aw.is_finished());
    apply(&reg, set_max(3)).await;
    settle().await;
    assert!(aw.is_finished());
    drop((aw.await.unwrap().unwrap(), b_held));
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn paused_pool_queues_and_resume_serves_in_order() {
    let (reg, fake) = setup(&[("a", 1), ("b", 1)], 2);
    let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
    a.checkout(W).await.unwrap().release();
    a.resume(); // it runs: nothing to do
    a.pause().await;
    a.pause().await;
    assert!(a.is_paused() && !b.is_paused());
    assert_eq!(fake.live(), 0, "idle connections are closed");

    let start = Instant::now();
    let r = a.checkout(Duration::from_secs(3)).await;
    assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
    assert_eq!(start.elapsed(), Duration::from_secs(3));

    let order = Arc::new(Mutex::new(Vec::new()));
    let mut waiters = Vec::new();
    for n in 0..4 {
        let (a, order) = (a.clone(), order.clone());
        waiters.push(tokio::spawn(async move {
            let c = a.checkout(W).await.unwrap();
            order.lock().unwrap().push((n, c.opened_with.clone()));
            yield_now().await;
            c.release();
        }));
        settle().await;
    }
    assert_eq!((a.stats(), fake.live()), (stats(0, 0, 4), 0));
    // The other pool is not disturbed.
    b.checkout(W).await.unwrap().release();
    // Pointing it elsewhere is what a pause is for.
    apply(&reg, retarget).await;
    assert!(a.is_paused());
    assert_eq!(a.stats(), stats(0, 0, 4));
    a.resume();
    a.resume();
    for w in waiters {
        w.await.unwrap();
    }
    let expected: Vec<_> = (0..4).map(|n| (n, "h2/a/pw".to_string())).collect();
    assert_eq!(*order.lock().unwrap(), expected);
    assert_books(&fake, &a);
}

#[tokio::test(start_paused = true)]
async fn pause_waits_for_active_transactions() {
    let (reg, fake) = setup(&[("a", 3)], 3);
    let a = reg.pool(&key("a")).unwrap();
    let (one, two) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
    // Being opened for a checkout from before the pause: that one is served.
    fake.delay_ms.store(1_000, SeqCst);
    let opening = spawn_checkout(&a);
    settle().await;
    let pause = |a: &Arc<Pool<Fake>>| {
        let a = a.clone();
        tokio::spawn(async move { a.pause().await })
    };
    let paused = pause(&a);
    settle().await;
    let waiter = spawn_checkout(&a);
    settle().await;
    one.release();
    assert_eq!(fake.live(), 1, "closed, not kept nor handed on");
    two.discard();
    settle().await;
    assert!(!paused.is_finished() && !waiter.is_finished());
    let three = opening.await.unwrap().unwrap();
    assert!(!paused.is_finished());
    three.release();
    paused.await.unwrap();
    assert_eq!((a.stats(), fake.live()), (stats(0, 0, 1), 0));
    a.resume();
    let held = waiter.await.unwrap().unwrap();

    // Resumed while it waits: the pause is over.
    let paused = pause(&a);
    settle().await;
    assert!(!paused.is_finished());
    a.resume();
    paused.await.unwrap();
    held.release();
    assert_books(&fake, &a);

    // The connections of an upstream it left count as well.
    let held = a.checkout(W).await.unwrap();
    apply(&reg, |c| {
        let other = c.upstreams["up"].clone();
        c.upstreams.insert("other".into(), other);
        c.pools[0].upstream = "other".into();
    })
    .await;
    let paused = pause(&a);
    settle().await;
    assert!(!paused.is_finished());
    held.release();
    paused.await.unwrap();
    assert_eq!(fake.live(), 0);
}

#[tokio::test(start_paused = true)]
async fn timeouts_of_idle_connections_change_while_they_are_idle() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    a.checkout(W).await.unwrap().release();
    settle().await;
    apply(&reg, |c| {
        c.node.server_idle_timeout = Duration::from_secs(5)
    })
    .await;
    assert_eq!((fake.live(), a.stats()), (1, stats(1, 0, 0)));
    tokio::time::sleep(Duration::from_millis(5_100)).await;
    assert_eq!(fake.live(), 0);
    assert!(!a.reaper_running());
}

#[tokio::test(start_paused = true)]
async fn connections_opened_after_a_change_have_the_new_cache_size() {
    let (reg, _fake) = setup(&[("a", 2)], 2);
    let a = reg.pool(&key("a")).unwrap();
    let open = a.checkout(W).await.unwrap();
    apply(&reg, |c| c.node.prepared_cache_size = 7).await;
    let new = a.checkout(W).await.unwrap();
    assert_eq!((open.cache_size, new.cache_size), (200, 7));
    let id = open.id;
    open.release();
    assert_eq!(a.checkout(W).await.unwrap().id, id, "still in use");
}

#[tokio::test(start_paused = true)]
async fn an_invalid_configuration_changes_nothing() {
    let (reg, fake) = setup(&[("a", 2)], 2);
    let a = reg.pool(&key("a")).unwrap();
    a.checkout(W).await.unwrap().release();
    let old = reg.config();
    let mut new = Config::clone(&old);
    new.pools[0].password = Secret::new("new".into());
    new.pools.push(pool_config("b", 1));
    new.pools.push(pool_config("b", 1));
    let refused = reg.apply(Arc::new(new.clone()), &old.diff(&new)).await;
    assert!(matches!(refused, Err(ConfigError::DuplicatePool(_))));
    assert!(Arc::ptr_eq(&old, &reg.config()));
    assert!(reg.pool(&key("b")).is_none());
    assert_eq!((a.stats(), fake.live()), (stats(1, 0, 0), 1));
}

#[tokio::test(start_paused = true)]
async fn what_needs_a_restart_stays_as_it_is() {
    let (reg, _fake) = setup(&[("a", 1)], 1);
    let listen = reg.config().node.listen;
    apply(&reg, |c| {
        c.node.listen.set_port(1);
        c.node.max_clients = 3;
    })
    .await;
    let config = reg.config();
    assert_eq!((config.node.listen, config.node.max_clients), (listen, 3));
}

/// Two applies with differences taken from the same configuration: both are applied, one after the other.
#[tokio::test(start_paused = true)]
async fn applies_are_serialised() {
    let (reg, _fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    let base = reg.config();
    let with = |db: &str| {
        let mut c = Config::clone(&base);
        c.pools.push(pool_config(db, 1));
        let diff = base.diff(&c);
        (Arc::new(c), diff)
    };
    let ((c1, d1), (c2, d2)) = (with("x"), with("y"));
    let (r1, r2) = tokio::join!(reg.apply(c1, &d1), reg.apply(c2, &d2));
    assert!(r1.is_ok() && r2.is_ok());
    let x = reg.pool(&key("x"));
    assert!(x.is_none(), "the second does not have it");
    assert!(reg.pool(&key("y")).is_some());
    assert!(Arc::ptr_eq(&a, &reg.pool(&key("a")).unwrap()));
}

/// Checkouts whose connects are given up go back to where they were: in the order they came, ahead of those that
/// have waited all along. Each is one wait and no failed connect.
#[tokio::test(start_paused = true)]
async fn superseded_checkouts_keep_their_order() {
    let (reg, fake) = setup(&[("a", 3)], 3);
    let a = reg.pool(&key("a")).unwrap();
    fake.delay_ms.store(20_000, SeqCst);
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut checkouts = Vec::new();
    for n in 0..5 {
        let (a, order) = (a.clone(), order.clone());
        checkouts.push(tokio::spawn(async move {
            let c = a.checkout(W).await.unwrap();
            order.lock().unwrap().push(n);
            yield_now().await;
            c.release();
        }));
        settle().await;
    }
    assert_eq!(a.stats(), stats(0, 3, 2));
    fake.delay_ms.store(0, SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    apply(&reg, |c| {
        retarget(c);
        c.pools[0].pool_size = 1;
    })
    .await;
    for c in checkouts {
        c.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3, 4]);
    let counters = a.counters();
    let wait = counters.wait.snapshot();
    // 1 s until the reload, and 1 s until the first of the old attempts is not waited for any longer.
    assert_eq!((wait.count, wait.sum_seconds), (5, 10.0));
    let connects = counters.server_connects.get();
    assert_eq!((connects, counters.server_connect_errors.get()), (1, 0));
    assert_books(&fake, &a);
}

/// A pause is over when no connection of the (database, user) is out, whichever pool of that name opened it.
#[tokio::test(start_paused = true)]
async fn pause_waits_for_the_connections_of_the_pool_it_replaced() {
    let (reg, fake) = setup(&[("a", 2), ("b", 1)], 4);
    let first = reg.pool(&key("a")).unwrap();
    let old = first.checkout(W).await.unwrap();
    let whole = reg.config();
    let mut held = vec![old];
    // Twice, so that there are two of them.
    for _ in 0..2 {
        apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
        apply(&reg, |c| *c = Config::clone(&whole)).await;
        let again = reg.pool(&key("a")).unwrap();
        held.push(again.checkout(W).await.unwrap());
    }
    let now = reg.pool(&key("a")).unwrap();
    let pause = |pool: &Arc<Pool<Fake>>| {
        let pool = pool.clone();
        tokio::spawn(async move { pool.pause().await })
    };
    // The removed one, asked itself, waits for its own.
    let retired = pause(&first);
    let paused = pause(&now);
    settle().await;
    held.pop().unwrap().release();
    settle().await;
    assert_eq!(now.stats(), stats(0, 0, 0));
    assert!(!paused.is_finished() && !retired.is_finished());
    held.pop().unwrap().release();
    settle().await;
    assert!(!paused.is_finished() && !retired.is_finished());
    held.pop().unwrap().release();
    paused.await.unwrap();
    retired.await.unwrap();
    assert_eq!(fake.live(), 0);

    // A resume ends that wait too.
    now.resume();
    let _held = now.checkout(W).await.unwrap();
    apply(&reg, |c| c.pools.retain(|p| p.key != key("a"))).await;
    apply(&reg, |c| *c = Config::clone(&whole)).await;
    let now = reg.pool(&key("a")).unwrap();
    assert!(!now.is_paused());
    let paused = pause(&now);
    settle().await;
    assert!(!paused.is_finished());
    now.resume();
    paused.await.unwrap();
}

/// Values are of the newest connection opened for the present target; `in_hot_standby` is the last one reported by
/// any of its connections.
#[tokio::test(start_paused = true)]
async fn the_newest_values_of_the_present_target_are_kept() {
    let (reg, _fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    let start = std::time::Instant::now();
    let at = |s| start + Duration::from_secs(s);
    let opened = |target, s, zone: &str, standby: &str| {
        let params = [("TimeZone", zone), (IN_HOT_STANDBY, standby)];
        let params = params.map(|(k, v)| (k.to_string(), v.to_string()));
        a.note_params(target, at(s), || params.into());
    };
    let shown = || {
        let values = a.cached_params()?.into_iter().map(|(_, v)| v);
        Some(values.collect::<Vec<_>>().join(" "))
    };
    a.note_standby(0, at(0), "on");
    assert_eq!(shown(), None, "the rest is not known");
    opened(0, 5, "x", "on");
    opened(0, 3, "older", "off");
    opened(0, 5, "same connection", "off");
    assert_eq!(shown().unwrap(), "x on");
    a.note_standby(0, at(4), "off");
    assert_eq!(shown().unwrap(), "x on");
    a.note_standby(0, at(8), "off");
    assert_eq!(shown().unwrap(), "x off");
    // Opened before the promotion, checked out after it.
    opened(0, 7, "y", "on");
    assert_eq!(shown().unwrap(), "y off");
    a.note_standby(0, at(7), "on");
    assert_eq!(shown().unwrap(), "y off");
    opened(0, 9, "z", "on");
    assert_eq!(shown().unwrap(), "z on");

    apply(&reg, |c| c.pools[0].password = Secret::new("new".into())).await;
    assert_eq!(shown().unwrap(), "z on");
    apply(&reg, retarget).await;
    assert_eq!(shown(), None);
    // A connection of the old target is still in use.
    a.note_standby(0, at(20), "off");
    opened(0, 21, "old", "on");
    assert_eq!(shown(), None);
    opened(1, 11, "new", "on");
    assert_eq!(shown().unwrap(), "new on");
    opened(0, 30, "old", "off");
    a.note_standby(0, at(30), "off");
    assert_eq!(shown().unwrap(), "new on");
}

#[tokio::test(start_paused = true)]
async fn pools_removed_together_leave_the_books() {
    let names = ["a", "b", "c", "d", "e"];
    let (reg, fake) = setup(&names.map(|n| (n, 1)), 2);
    let pools = names.map(|n| reg.pool(&key(n)).unwrap());
    let (b, e) = (&pools[1], &pools[4]);
    // The last unit goes to d, so e is next.
    let held = [
        b.checkout(W).await.unwrap(),
        pools[3].checkout(W).await.unwrap(),
    ];
    let ew = spawn_checkout(e);
    settle().await;
    apply(&reg, |c| c.pools.retain(|p| p.key == key("e"))).await;
    assert_eq!(e.seats(), 3, "those with something open stay");
    {
        let setup = e.setup();
        let st = lock(&setup.seat.upstream);
        assert_eq!(st.pools[st.cursor].id, setup.seat.id, "e is still next");
    }
    for c in held {
        c.release();
    }
    ew.await.unwrap().unwrap().release();
    assert_eq!(e.seats(), 1);
    assert_books(&fake, e);
}

/// An apply leaves a pool that it does not change alone: not even its setup is replaced.
#[tokio::test(start_paused = true)]
async fn an_unchanged_pool_is_not_touched() {
    let (reg, fake) = setup(&[("a", 2), ("b", 2), ("full", 1)], 5);
    let [a, b, full] = ["a", "b", "full"].map(|n| reg.pool(&key(n)).unwrap());
    let (held, idle) = (a.checkout(W).await.unwrap(), a.checkout(W).await.unwrap());
    let idle_id = idle.id;
    idle.release();
    b.checkout(W).await.unwrap().release();
    let busy = full.checkout(W).await.unwrap();
    let waiters = [spawn_checkout(&full), spawn_checkout(&full)];
    settle().await;
    let books = |pool: &Arc<Pool<Fake>>| {
        let books = pool.with_books(|st, i, _| {
            let p = &st.pools[i];
            let idle: Vec<_> = p.idle.iter().map(|e| e.conn.id).collect();
            (p.id, p.epoch, p.total, p.size, idle, p.waiters.len())
        });
        books.unwrap()
    };
    let before = [(a.setup(), books(&a)), (full.setup(), books(&full))];
    assert_eq!(before[0].1.4, [idle_id]);
    apply(&reg, |c| {
        c.pools[1].password = Secret::new("new".into());
        c.pools.push(pool_config("fresh", 1));
    })
    .await;
    apply(&reg, |c| {
        c.pools.pop();
        c.node.query_wait_timeout = Duration::from_secs(1);
    })
    .await;
    settle().await;
    for (pool, (setup, was)) in [&a, &full].into_iter().zip(before) {
        assert!(Arc::ptr_eq(&pool.setup(), &setup));
        assert_eq!(books(pool), was);
    }
    assert_eq!(fake.closes.load(SeqCst), 1, "that of b");
    assert!(waiters.iter().all(|w| !w.is_finished()));
    drop((held, busy));
    for w in waiters {
        w.await.unwrap().unwrap().release();
    }
    assert_books(&fake, &a);
}

/// Everything at once, on several threads: every checkout ends, nobody gets a connection of another pool or of
/// settings that were replaced before it asked, and at the end the books are exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_under_load_keep_the_books() {
    const NAMES: [&str; 3] = ["a", "b", "c"];
    let fake = Fake::default();
    let mut cfg = config(&NAMES.map(|n| (n, 3)), 6, NodeConfig::default());
    let other = cfg.upstreams["up"].clone();
    cfg.upstreams.insert("other".into(), other);
    for p in &mut cfg.pools {
        p.password = Secret::new("0".into());
    }
    let reg = Arc::new(Registry::new(&cfg, fake.clone()).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    // The number in the password of the latest change that was completed.
    let version = Arc::new(AtomicUsize::new(0));
    let mut clients = Vec::new();
    for i in 0..24 {
        let name = NAMES[i % 3];
        let (reg, stop, version) = (reg.clone(), stop.clone(), version.clone());
        clients.push(tokio::spawn(async move {
            let mut served = 0;
            while !stop.load(SeqCst) {
                let Some(pool) = reg.pool(&key(name)) else {
                    yield_now().await;
                    continue;
                };
                let least = version.load(SeqCst);
                match pool.checkout(W).await {
                    Ok(c) => {
                        assert_eq!(c.key, key(name));
                        let password = c.opened_with.rsplit('/').next().unwrap();
                        assert!(password.parse::<usize>().unwrap() >= least);
                        yield_now().await;
                        served += 1;
                        c.release();
                    }
                    Err(CheckoutError::Removed) => {}
                    Err(e) => panic!("{e}"),
                }
            }
            served
        }));
    }
    let reshape = |c: &mut Config, n: usize| {
        for (i, p) in c.pools.iter_mut().enumerate() {
            p.password = Secret::new(n.to_string());
            p.pool_size = 1 + (n + i) % 3;
            let there = (n + i).is_multiple_of(4);
            p.upstream = if there { "other" } else { "up" }.into();
        }
        for (i, u) in c.upstreams.values_mut().enumerate() {
            u.upstream_max = 3 + (n + i) % 4;
        }
        // One pool is away every other time.
        if n % 2 == 1 {
            c.pools.remove(n % 3);
        }
    };
    for n in 1..=60 {
        let mut new = Config::clone(&cfg);
        reshape(&mut new, n);
        let diff = reg.config().diff(&new);
        reg.apply(Arc::new(new), &diff).await.unwrap();
        version.store(n, SeqCst);
        if n % 5 == 0
            && let Some(pool) = reg.pool(&key("a"))
        {
            pool.pause().await;
            pool.resume();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    stop.store(true, SeqCst);
    for c in clients {
        let served = tokio::time::timeout(Duration::from_secs(20), c);
        assert!(served.await.expect("no checkout hangs").unwrap() > 0);
    }
    let mut idle = 0;
    for name in NAMES {
        let pool = reg.pool(&key(name)).unwrap();
        assert_eq!((pool.stats().active, pool.stats().waiting), (0, 0));
        idle += pool.stats().idle;
        pool.retire();
    }
    assert!(idle > 0);
    assert_eq!(fake.live(), 0);
    assert!(reg.upstreams().iter().all(|u| u.servers == 0));
}
