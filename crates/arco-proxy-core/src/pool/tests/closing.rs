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
    slow_server(Duration::ZERO, end).await
}

/// [`server`] that takes `login` to answer a login.
async fn slow_server(login: Duration, end: End) -> (u16, Arc<Mutex<Vec<String>>>) {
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
                tokio::time::sleep(login).await;
                let mut hello = BytesMut::new();
                write_message(&mut hello, b'R', &0i32.to_be_bytes());
                write_message(&mut hello, b'Z', b"I");
                // The proxy may be gone.
                let _ = s.write_all(&hello).await;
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
    let (_, pools) = registry_of_two(port, NodeConfig::default());
    pools
}

fn registry_of_two(
    port: u16,
    node: NodeConfig,
) -> (
    Registry<UpstreamConnector>,
    [Arc<Pool<UpstreamConnector>>; 2],
) {
    let mut config = config(&[("a", 1), ("b", 1)], 1, node);
    let upstream = config.upstreams.get_mut("up").unwrap();
    (upstream.host, upstream.port) = ("127.0.0.1".into(), port);
    let reg = Registry::new(&config, UpstreamConnector).unwrap();
    let pools = ["a", "b"].map(|name| reg.pool(&key(name)).unwrap());
    (reg, pools)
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
        let (waited, [a, _b]) = replace(way, port).await;
        let bye = match way {
            Way::Discarded => "end 1",
            _ => "goodbye 1",
        };
        let events = events.lock().unwrap().clone();
        assert_eq!(events[..4], ["open 1", bye, "gone 1", "open 2"], "{way:?}");
        assert!(waited >= Duration::from_millis(300), "{way:?}: {waited:?}");
        // It went on when the server let go, and not at the limit.
        assert_eq!(a.counters().server_close_timeouts.get(), 0, "{way:?}");
    }
}

#[tokio::test]
async fn a_server_that_never_lets_go_costs_one_second() {
    for way in WAYS {
        let (port, _events) = server(End::Never).await;
        let (waited, [a, b]) = replace(way, port).await;
        assert!(waited >= Duration::from_secs(1), "{way:?}: {waited:?}");
        // Far from `W`, with room for a busy machine.
        assert!(waited < Duration::from_secs(10), "{way:?}: {waited:?}");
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
    assert!(held.receive().await.is_err(), "lost");
    held.discard();
    assert_eq!(a.books(), (0, 0));
    assert_eq!(a.counters().server_close_timeouts.get(), 0);
    let start = Clock::now();
    b.checkout(W).await.unwrap().discard();
    assert!(start.elapsed() < Duration::from_millis(200));
}

/// The ways an opening is given up while the server has yet to answer the login.
#[derive(Debug, Clone, Copy)]
enum GivenUp {
    /// By `query_wait_timeout`.
    Wait,
    ConnectTimeout,
    /// The client left.
    Client,
}

/// Has `a` give up its opening after the server accepted it.
async fn abandon(how: GivenUp, port: u16) -> [Arc<Pool<UpstreamConnector>>; 2] {
    let node = NodeConfig {
        connect_timeout: match how {
            GivenUp::ConnectTimeout => Duration::from_secs(1),
            _ => Duration::from_secs(120),
        },
        ..NodeConfig::default()
    };
    let (_reg, [a, b]) = registry_of_two(port, node);
    let brief = Duration::from_millis(200);
    match how {
        GivenUp::Wait => {
            let r = a.checkout(brief).await;
            assert!(matches!(r, Err(CheckoutError::WaitTimeout)));
        }
        GivenUp::ConnectTimeout => {
            let r = a.checkout(W).await;
            let timeout = Err(CheckoutError::Connect(ServerError::Timeout));
            assert_eq!(
                format!("{:?}", r.map(|_| ())),
                format!("{:?}", timeout as Result<(), _>)
            );
        }
        GivenUp::Client => {
            let r = tokio::time::timeout(brief, a.checkout(W)).await;
            assert!(r.is_err());
        }
    }
    [a, b]
}

/// The server goes on with a login that the proxy has given up, so that one counts until it is over.
#[tokio::test]
async fn an_abandoned_login_keeps_its_place_until_the_server_has_let_go() {
    for how in [GivenUp::Wait, GivenUp::ConnectTimeout, GivenUp::Client] {
        let login = match how {
            GivenUp::ConnectTimeout => 1300,
            _ => 500,
        };
        let end = End::After(Duration::from_millis(200));
        let (port, events) = slow_server(Duration::from_millis(login), end).await;
        let [a, b] = abandon(how, port).await;
        let shown = (a.connections(), a.books());
        // Its own login can be too slow as well.
        drop(b.checkout(W).await);
        let events = events.lock().unwrap().clone();
        assert_eq!(
            events[..4],
            ["open 1", "goodbye 1", "gone 1", "open 2"],
            "{how:?}"
        );
        assert_eq!(shown, ((0, 0, 1), (1, 1)), "{how:?}: closing meanwhile");
        assert_eq!(a.connections(), (0, 0, 0), "{how:?}");
        assert_eq!(a.counters().server_close_timeouts.get(), 0, "{how:?}");
    }
}

#[tokio::test]
async fn a_login_that_is_never_answered_costs_one_second_once_given_up() {
    let (port, _events) = slow_server(W * 10, End::Never).await;
    let [a, b] = abandon(GivenUp::Wait, port).await;
    let start = Clock::now();
    // It is not answered either, but it has the place.
    let next = tokio::spawn({
        let b = b.clone();
        async move { b.checkout(W).await.is_ok() }
    });
    while b.connections() != (1, 0, 0) {
        assert!(start.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    assert_eq!(a.connections(), (0, 0, 0));
    assert_eq!(a.counters().server_close_timeouts.get(), 1);
    next.abort();
}

/// The end of the process: neither an opening that is under way nor one given up before keeps anything.
#[test]
fn a_runtime_that_stops_frees_the_places_of_openings() {
    let (reg, fake) = setup(&[("a", 2)], 2);
    let a = reg.pool(&key("a")).unwrap();
    fake.delay_ms.store(20_000, SeqCst);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let given_up = spawn_checkout(&a);
        spawn_checkout(&a);
        settle().await;
        given_up.abort();
        settle().await;
        assert_eq!(a.connections(), (1, 0, 1));
    });
    drop(rt);
    assert_eq!((a.connections(), a.books()), ((0, 0, 0), (0, 0)));
}

/// So does an opening whose pool gets another password meanwhile, or is removed.
#[tokio::test]
async fn a_login_that_a_reload_replaces_keeps_its_place_until_the_server_has_let_go() {
    for removed in [false, true] {
        let end = End::After(Duration::from_millis(200));
        let (port, events) = slow_server(Duration::from_millis(500), end).await;
        let (reg, [a, b]) = registry_of_two(port, NodeConfig::default());
        let opening = tokio::spawn({
            let a = a.clone();
            async move { a.checkout(W).await }
        });
        while events.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if removed {
            apply(&reg, |c| drop(c.pools.remove(0))).await;
            let r = opening.await.unwrap();
            assert!(matches!(r, Err(CheckoutError::Removed)));
            b.checkout(W).await.unwrap().discard();
        } else {
            apply(&reg, |c| c.pools[0].password = Secret::new("other".into())).await;
            opening.await.unwrap().unwrap().discard();
        }
        let events = events.lock().unwrap().clone();
        assert_eq!(
            events[..4],
            ["open 1", "goodbye 1", "gone 1", "open 2"],
            "removed: {removed}"
        );
    }
}

/// A pool that is removed without clients and comes back at once has what its former self still has at the server.
#[tokio::test(start_paused = true)]
async fn a_pause_waits_for_what_the_former_pool_is_closing() {
    let (reg, fake) = setup(&[("a", 1), ("b", 1)], 2);
    fake.lingers.store(500, SeqCst);
    let a = reg.pool(&key("a")).unwrap();
    a.checkout(W).await.unwrap().release();
    drop(a);
    let mut removed = None;
    apply(&reg, |c| removed = Some(c.pools.remove(0))).await;
    apply(&reg, |c| c.pools.insert(0, removed.unwrap())).await;
    let start = tokio::time::Instant::now();
    let a = reg.pool(&key("a")).unwrap();
    a.pause().await;
    assert_eq!(start.elapsed(), Duration::from_millis(500));
    assert_eq!(fake.live(), 0);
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
