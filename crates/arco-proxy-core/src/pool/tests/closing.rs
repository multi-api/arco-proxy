//! A place is given back once the server has let go of the connection, not when the proxy has.

use super::*;
use crate::connector::UpstreamConnector;
use crate::protocol::{read_message, read_startup, write_message};
use bytes::BytesMut;
use std::time::Instant as Clock;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// What a scripted server does with its end of a connection once the proxy has ended its own.
#[derive(Clone, Copy)]
enum End {
    After(Duration),
    Never,
    /// It ends the connection itself, right after the login.
    First,
}

/// A server that lets anyone in and tells what happens to its connections, by number.
async fn server(end: End) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = events.clone();
    tokio::spawn(async move {
        let mut n = 0;
        loop {
            n += 1;
            let (mut s, _) = listener.accept().await.unwrap();
            let note = {
                let seen = seen.clone();
                move |what: &str| seen.lock().unwrap().push(format!("{what} {n}"))
            };
            note("open");
            tokio::spawn(async move {
                read_startup(&mut s).await.unwrap();
                let mut hello = BytesMut::new();
                write_message(&mut hello, b'R', &0i32.to_be_bytes());
                write_message(&mut hello, b'Z', b"I");
                s.write_all(&hello).await.unwrap();
                if !matches!(end, End::First) {
                    let mut buf = BytesMut::new();
                    match read_message(&mut s, &mut buf).await {
                        Ok(m) if m.tag == b'X' => note("goodbye"),
                        _ => note("end"),
                    }
                }
                match end {
                    End::After(wait) => tokio::time::sleep(wait).await,
                    End::Never => std::future::pending().await,
                    End::First => {}
                }
                note("gone");
                drop(s);
            });
        }
    });
    (port, events)
}

/// Pools `a` and `b` of an upstream at `port` that may have one connection.
fn two_pools(port: u16) -> [Arc<Pool<UpstreamConnector>>; 2] {
    let mut config = config(&[("a", 1), ("b", 1)], 1, NodeConfig::default());
    let upstream = config.upstreams.get_mut("up").unwrap();
    (upstream.host, upstream.port) = ("127.0.0.1".into(), port);
    let reg = Registry::new(&config, UpstreamConnector).unwrap();
    ["a", "b"].map(|name| reg.pool(&key(name)).unwrap())
}

/// The ways a connection that still works is closed.
#[derive(Debug, Clone, Copy)]
enum Way {
    /// Idle, for the sake of another pool.
    Evicted,
    /// In use, by a session that cannot trust it.
    Discarded,
    /// In use, by a session that is cut.
    Closed,
    Paused,
}
const WAYS: [Way; 4] = [Way::Evicted, Way::Discarded, Way::Closed, Way::Paused];

/// Ends the only connection, of `a`, and returns how long `b` waited for its own.
async fn replace(way: Way, port: u16) -> (Duration, [Arc<Pool<UpstreamConnector>>; 2]) {
    let [a, b] = two_pools(port);
    let held = a.checkout(W).await.unwrap();
    let start = Clock::now();
    let pausing = match way {
        Way::Evicted => {
            held.release();
            None
        }
        Way::Discarded => {
            held.discard();
            None
        }
        Way::Closed => {
            held.close();
            None
        }
        Way::Paused => {
            held.release();
            let a = a.clone();
            Some(tokio::spawn(async move { a.pause().await }))
        }
    };
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "{way:?}: who closes it does not wait"
    );
    let next = b.checkout(W).await.unwrap();
    let waited = start.elapsed();
    if let Some(pausing) = pausing {
        pausing.await.unwrap();
    }
    assert_eq!(b.books(), (1, 1), "{way:?}");
    drop(next);
    (waited, [a, b])
}

#[tokio::test]
async fn a_place_is_free_only_when_the_server_has_let_go() {
    for way in WAYS {
        let (port, events) = server(End::After(Duration::from_millis(300))).await;
        let (waited, _pools) = replace(way, port).await;
        let bye = match way {
            Way::Discarded => "end 1",
            _ => "goodbye 1",
        };
        let events = events.lock().unwrap().clone();
        assert_eq!(events[..4], ["open 1", bye, "gone 1", "open 2"], "{way:?}");
        assert!(waited >= Duration::from_millis(300), "{way:?}: {waited:?}");
        assert!(waited < Duration::from_millis(900), "{way:?}: {waited:?}");
    }
}

#[tokio::test]
async fn a_server_that_never_lets_go_costs_one_second() {
    for way in WAYS {
        let (port, _events) = server(End::Never).await;
        let (waited, [a, b]) = replace(way, port).await;
        assert!(waited >= Duration::from_secs(1), "{way:?}: {waited:?}");
        assert!(waited < Duration::from_millis(1600), "{way:?}: {waited:?}");
        let counted = |p: &Pool<_>| p.counters().server_close_timeouts.get();
        assert_eq!((counted(&a), counted(&b)), (1, 0), "{way:?}");
    }
}

/// The end of the connection was seen already, so there is nothing to wait for.
#[tokio::test]
async fn a_lost_connection_frees_its_place_at_once() {
    let (port, _events) = server(End::First).await;
    let [a, b] = two_pools(port);
    let mut held = a.checkout(W).await.unwrap();
    assert!(held.recv().await.is_err(), "lost");
    held.discard();
    assert_eq!(a.books(), (0, 0));
    assert_eq!(a.counters().server_close_timeouts.get(), 0);
    let start = Clock::now();
    b.checkout(W).await.unwrap().discard();
    assert!(start.elapsed() < Duration::from_millis(200));
}

/// Until the server has let go of it, a connection is neither idle nor in use, and is counted in every limit.
#[tokio::test(start_paused = true)]
async fn a_connection_being_closed_is_shown_as_that() {
    let (reg, fake) = setup(&[("a", 2)], 2);
    let a = reg.pool(&key("a")).unwrap();
    fake.lingers.store(500, SeqCst);
    let kept = a.checkout(W).await.unwrap();
    a.checkout(W).await.unwrap().discard();
    assert_eq!(a.connections(), (1, 0, 1), "active, idle, closing");
    assert_eq!((a.books(), a.servers().len()), ((2, 2), 2));
    assert_eq!(reg.upstreams()[0].servers, 2);
    let next = spawn_checkout(&a);
    settle().await;
    assert_eq!(a.stats(), stats(0, 2, 1), "it waits for the place");
    let start = tokio::time::Instant::now();
    next.await.unwrap().unwrap().release();
    assert_eq!(start.elapsed(), Duration::from_millis(500));
    kept.release();
    assert_eq!((a.connections(), a.servers().len()), ((0, 2, 0), 2));
}

/// The task of whoever closed it may end before the server lets go, and a pause ends only then.
#[tokio::test(start_paused = true)]
async fn the_wait_outlives_the_client_and_a_pause_waits_for_it() {
    let (pool, fake) = one(1);
    fake.lingers.store(500, SeqCst);
    let held = pool.checkout(W).await.unwrap();
    tokio::spawn(async move { held.discard() }).await.unwrap();
    assert_eq!(pool.books(), (1, 1));
    let start = tokio::time::Instant::now();
    pool.pause().await;
    assert_eq!(start.elapsed(), Duration::from_millis(500));
    assert_eq!((fake.live(), pool.books()), (0, (0, 0)));
}

/// While units are on their way no more connections are closed for the same waiters.
#[tokio::test(start_paused = true)]
async fn no_more_is_closed_than_is_owed() {
    let (reg, fake) = setup(&[("a", 4), ("b", 4)], 4);
    let [a, b] = ["a", "b"].map(|n| reg.pool(&key(n)).unwrap());
    fake.lingers.store(300, SeqCst);
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(a.checkout(W).await.unwrap());
    }
    let next = spawn_checkout(&b);
    settle().await;
    // The first is given up for `b`; the others are not wanted by anyone.
    for c in held {
        c.release();
    }
    assert_eq!(a.connections(), (0, 3, 1));
    let next = next.await.unwrap().unwrap();
    let second = spawn_checkout(&b);
    settle().await;
    let third = spawn_checkout(&b);
    settle().await;
    assert_eq!(a.connections(), (0, 2, 1), "one more, down to its share");
    second.await.unwrap().unwrap().release();
    assert_eq!(fake.closes.load(SeqCst), 2);
    third.await.unwrap().unwrap().release();
    next.release();
    assert_eq!(b.connections(), (0, 2, 0));
    assert_eq!(fake.peak.load(SeqCst), 4);
}

/// A pool that changes in any way, or is removed, waits as well; so does one that moves, in the books it leaves.
#[tokio::test(start_paused = true)]
async fn a_reload_does_not_exceed_the_limits() {
    let (reg, fake) = setup(&[("a", 1)], 1);
    let a = reg.pool(&key("a")).unwrap();
    fake.lingers.store(300, SeqCst);
    let took = async |expected: u64| {
        let start = tokio::time::Instant::now();
        a.checkout(W).await.unwrap().release();
        assert_eq!(start.elapsed(), Duration::from_millis(expected));
    };
    took(0).await;
    apply(&reg, |c| c.pools[0].password = Secret::new("other".into())).await;
    took(300).await;
    apply(&reg, retarget).await;
    took(300).await;
    // Opened for what is replaced meanwhile, and in use while it is.
    let held = a.checkout(W).await.unwrap();
    apply(&reg, |c| c.pools[0].password = Secret::new("third".into())).await;
    held.release();
    took(300).await;
    assert_eq!(fake.peak.load(SeqCst), 1);
    a.retire();
    assert_eq!((fake.live(), a.books()), (1, (1, 1)));
    tokio::time::sleep(Duration::from_millis(301)).await;
    assert_eq!((fake.live(), a.books()), (0, (0, 0)));
    assert_eq!(lock(&a.setup().seat.upstream).pools.len(), 0);
}

/// Many clients of pools that compete for a small budget, with connections closed in every way: the server never has more
/// than the limits, everyone is served, and nothing is left in the books.
#[tokio::test(start_paused = true)]
async fn churn_never_exceeds_the_limits() {
    let (reg, fake) = setup(&[("a", 2), ("b", 3), ("c", 3), ("d", 3), ("e", 3)], 3);
    let all: Vec<_> = ["a", "b", "c", "d", "e"]
        .map(|n| reg.pool(&key(n)).unwrap())
        .into();
    let mut clients = Vec::new();
    for n in 0..60u64 {
        let (pool, fake) = (all[n as usize % 5].clone(), fake.clone());
        clients.push(tokio::spawn(async move {
            for i in 0..40u64 {
                let roll = (n * 7919 + i * 104_729) % 31;
                fake.lingers.store(roll % 7, SeqCst);
                fake.delay_ms.store(roll % 3, SeqCst);
                if roll == 5 {
                    // Leaves the queue, or an opening, or gets it.
                    let _ = pool.checkout(Duration::from_millis(roll)).await;
                    continue;
                }
                let c = pool.checkout(W * 10).await.expect("nobody starves");
                tokio::time::sleep(Duration::from_millis(roll % 4)).await;
                match roll % 5 {
                    0 => c.discard(),
                    1 => c.close(),
                    _ => drop(c.release()),
                }
            }
        }));
    }
    for c in clients {
        c.await.unwrap();
    }
    assert_eq!(fake.peak.load(SeqCst), 3);
    assert!(fake.a_peak.load(SeqCst) <= 2);
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!((fake.live(), all[0].books()), (0, (0, 0)));
    for p in &all {
        assert_eq!(p.connections(), (0, 0, 0));
    }
}
