use super::*;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// The length of a large message's body in these tests.
const LONG: usize = 1 << 20;

/// A proxy with one pool of size 1 whose server lets anyone in and is then `script`, for each connection anew.
async fn scripted<F>(
    change: impl FnOnce(&mut NodeConfig),
    script: impl Fn(TcpStream) -> F + Send + 'static,
) -> (Arc<Shared<UpstreamConnector>>, Arc<Pool<UpstreamConnector>>)
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            tokio::spawn(script(s));
        }
    });
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    let shared = Arc::new(shared.await.unwrap());
    shared.registry.force_config(|c| change(&mut c.node));
    let key = &shared.config().pools[0].key;
    let pool = shared.registry.pool(key).unwrap();
    (shared, pool)
}

fn framed(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    write_message(&mut out, tag, payload);
    out.to_vec()
}

/// A DataRow of [`LONG`] bytes.
fn long_row() -> Vec<u8> {
    let value = LONG - 6;
    let columns = [&1u16.to_be_bytes()[..], &(value as u32).to_be_bytes()].concat();
    framed(b'D', &[columns, vec![b'x'; value]].concat())
}

/// An error or a notice of a little more than [`LONG`] bytes.
pub(super) fn long_error(tag: u8, severity: &str, sqlstate: &str) -> Vec<u8> {
    let short = error_response(severity, sqlstate, "");
    let start = short[5..].strip_suffix(b"\0\0").unwrap();
    framed(tag, &[start, &vec![b'x'; LONG], b"\0\0"].concat())
}

/// A server that answers each query with the first half of [`long_row`] and, once told to, closes the connection.
async fn half_a_row(
    change: impl FnOnce(&mut NodeConfig),
) -> (
    Arc<Shared<UpstreamConnector>>,
    Arc<Pool<UpstreamConnector>>,
    Arc<Notify>,
) {
    let gone = Arc::new(Notify::new());
    let told = gone.clone();
    let (shared, pool) = scripted(change, move |mut s| {
        let told = told.clone();
        async move {
            let query = read_message(&mut s, &mut BytesMut::new()).await;
            assert_eq!(query.unwrap().tag, b'Q');
            s.write_all(&long_row()[..LONG / 2]).await.unwrap();
            told.notified().await;
        }
    })
    .await;
    (shared, pool, gone)
}

/// The client has half a row, and gets it before the server has sent the other half.
async fn reads_half(c: &mut DuplexStream) {
    let mut got = vec![0; LONG / 2];
    let read = tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut got));
    read.await.expect("passed on as it comes").unwrap();
    assert!(got == long_row()[..LONG / 2]);
}

/// Nothing follows, the end of the stream apart.
async fn ends_in_silence(c: &mut DuplexStream) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut rest));
    read.await.expect("closed").unwrap();
    assert!(rest.is_empty(), "{} bytes more", rest.len());
}

async fn ended(
    session: tokio::task::JoinHandle<Result<(), SessionError>>,
) -> Result<(), SessionError> {
    let ended = tokio::time::timeout(Duration::from_secs(5), session).await;
    ended.expect("the session ends").unwrap()
}

#[tokio::test]
async fn a_server_lost_within_a_row_closes_in_silence() {
    let (shared, pool, gone) = half_a_row(|_| {}).await;
    let (mut c, session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"SELECT\0").await;
    reads_half(&mut c).await;
    gone.notify_one();
    ends_in_silence(&mut c).await;
    assert!(matches!(ended(session).await, Err(SessionError::Server(_))));
    assert_eq!(pool.counters().server_lost.get(), 1);
}

/// The server has more to send and the client takes nothing: the connection is not returned with a row half read.
#[tokio::test]
async fn a_write_timeout_within_a_row_closes_in_silence() {
    let limit = Duration::from_millis(300);
    let change = |n: &mut NodeConfig| {
        n.client_write_timeout = limit;
        n.client_idle_timeout = None;
    };
    let (shared, pool, _gone) = half_a_row(change).await;
    let start = Instant::now();
    let (stalled, session) = stalled_client(&shared, b"SELECT\0").await;
    assert_cut(stalled, session, CLIENT_WRITE_TIMEOUT).await;
    assert!(start.elapsed() >= limit);
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0), "never returned");
}

#[tokio::test]
async fn the_end_of_the_shutdown_within_a_row_closes_in_silence() {
    let (shared, pool, _gone) = half_a_row(|_| {}).await;
    let (mut c, session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"SELECT\0").await;
    reads_half(&mut c).await;
    shared.begin_shutdown();
    let early = tokio::time::timeout(Duration::from_millis(50), c.read_u8()).await;
    assert!(early.is_err(), "the reply may still come to its end");
    shared.end_shutdown();
    ends_in_silence(&mut c).await;
    assert!(matches!(
        ended(session).await,
        Err(SessionError::ShuttingDown)
    ));
    assert_eq!((shared.clients(), shared.clients_cut()), (0, 1));
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0));
}

/// The error of the proxy's own probe is replaced, and what answers a `Parse` of its own is not the client's: neither
/// reaches the client, however long.
#[tokio::test]
async fn a_large_row_nobody_is_owed_is_dropped() {
    // The first connection fails every `Execute` at length and is closed by its server when told to; the second
    // answers a `Parse` with a row.
    let opened = Arc::new(AtomicUsize::new(0));
    let gone = Arc::new(Notify::new());
    let told = gone.clone();
    let (shared, pool) = scripted(
        |_| {},
        move |mut s| {
            let first = opened.fetch_add(1, Ordering::SeqCst) == 0;
            let told = told.clone();
            async move {
                let mut buf = BytesMut::new();
                loop {
                    let m = tokio::select! {
                        m = read_message(&mut s, &mut buf) => m,
                        () = told.notified() => return,
                    };
                    let Ok(m) = m else { return };
                    let reply = match m.tag {
                        b'P' if first => framed(b'1', b""),
                        b'P' => long_row(),
                        b'E' => long_error(b'E', "ERROR", "34000"),
                        b'S' => framed(b'Z', b"I"),
                        _ => continue,
                    };
                    if s.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            }
        },
    )
    .await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("s", 10)).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    for _ in 0..2 {
        send(&mut c, b'B', b"\0unknown\0\0\0\0\0\0\0").await;
        send(&mut c, b'S', b"").await;
        let error = recv(&mut c).await;
        assert_eq!(error_of(&error), ("ERROR".into(), "26000".into()));
        assert_eq!(until_ready(&mut c).await, "ZI");
        assert_eq!(pool.stats().idle, 1, "read to its end, and in step");
    }
    gone.notify_one();
    tokio::time::sleep(Duration::from_millis(100)).await;

    run_statement(&mut c).await;
    let told = recv(&mut c).await;
    assert_eq!(error_of(&told), ("FATAL".into(), "08006".into()));
    ends_in_silence(&mut c).await;
    assert_eq!(pool.counters().server_lost.get(), 1);
}

/// After the error for a stale statement, and before it: the batch is not sent again, and the client gets all that the
/// server said in the order it came.
#[tokio::test]
async fn a_large_notice_gives_up_the_retry() {
    for (quirk, seen) in [
        (Quirk::LongNoticeAfter, "ENZI"),
        (Quirk::LongNoticeBefore, "NEZI"),
    ] {
        let (shared, server, mut c) = stale_setup(quirk, 2).await;
        let stored = shared.memory_used();
        run_statement(&mut c).await;
        let mut tags = String::new();
        for _ in 0..2 {
            let m = recv(&mut c).await;
            tags.push(m.tag as char);
            match m.tag {
                b'E' => assert_eq!(error_of(&m), ("ERROR".into(), "0A000".into())),
                _ => assert!(m.payload == long_error(b'N', "NOTICE", "00000")[5..]),
            }
        }
        tags += &until_ready(&mut c).await;
        assert_eq!(tags, seen);
        assert_eq!(*server.log.lock().unwrap(), "BDES", "sent once");
        assert_eq!(shared.memory_used(), stored);
        becomes(&shared, "counted", |s| {
            let p = &s.pools[0];
            let stale = (p.stale_statements_total, p.reprepared_total);
            (stale, p.server_lost_total) == ((1, 0), 1)
        })
        .await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while connections(&shared) > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the connection is discarded");
    }
}

/// The server answers the first statement at length before it reads the rest of the batch, and does not go on until the
/// client has some of the answer.
#[tokio::test]
async fn a_large_row_while_the_batch_is_written() {
    const BINDS: usize = 32;
    let arrived = Arc::new(Notify::new());
    let some = arrived.clone();
    let (shared, pool) = scripted(
        |_| {},
        move |mut s| {
            let some = some.clone();
            async move {
                let (mut buf, mut answered) = (BytesMut::new(), false);
                while let Ok(m) = read_message(&mut s, &mut buf).await {
                    let reply = match m.tag {
                        b'P' => framed(b'1', b""),
                        b'B' => framed(b'2', b""),
                        b'S' => framed(b'Z', b"I"),
                        b'E' => {
                            let row = long_row();
                            let (now, later) = row.split_at(LONG / 2);
                            s.write_all(now).await.unwrap();
                            if !std::mem::replace(&mut answered, true) {
                                some.notified().await;
                            }
                            [later, &command_complete("SELECT 1")].concat()
                        }
                        _ => continue,
                    };
                    s.write_all(&reply).await.unwrap();
                }
            }
        },
    )
    .await;
    let (c, _session) = logged_in(&shared).await;
    let (mut from_proxy, mut to_proxy) = tokio::io::split(c);
    let mut batch = framed(b'P', &parse_payload("s", 10));
    for _ in 0..BINDS {
        batch.extend(framed(b'B', &bind_payload(LONG)));
        batch.extend(framed(b'E', &[0; 5]));
    }
    batch.extend(framed(b'S', b""));
    tokio::spawn(async move { to_proxy.write_all(&batch).await });
    let all = async {
        let mut start = vec![0; 5 + 5 + LONG / 4];
        from_proxy.read_exact(&mut start).await.unwrap();
        assert!(start[..10] == [framed(b'1', b""), framed(b'2', b"")].concat());
        arrived.notify_one();
        let mut rest = vec![0; long_row().len() - LONG / 4];
        from_proxy.read_exact(&mut rest).await.unwrap();
        assert!([&start[10..], &rest[..]].concat() == long_row());
        let (mut buf, mut tags) = (BytesMut::new(), String::new());
        while !tags.ends_with('Z') {
            let m = read_message(&mut from_proxy, &mut buf).await.unwrap();
            assert!(m.tag != b'D' || m.payload == long_row()[5..]);
            tags.push(m.tag as char);
        }
        tags
    };
    let tags = tokio::time::timeout(Duration::from_secs(5), all).await;
    let tags = tags.expect("neither side waits for the other");
    assert_eq!(tags, format!("C{}Z", "2DC".repeat(BINDS - 1)));
    assert_eq!(pool.counters().server_lost.get(), 0);
}

/// An error that ends the server's connection is not passed on, however long.
#[tokio::test]
async fn a_large_fatal_error_is_a_lost_server() {
    for extended in [false, true] {
        let (shared, pool) = scripted(
            |_| {},
            |mut s| async move {
                let _ = read_message(&mut s, &mut BytesMut::new()).await;
                let _ = s.write_all(&long_error(b'E', "FATAL", "57P01")).await;
            },
        )
        .await;
        let (mut c, _session) = logged_in(&shared).await;
        match extended {
            false => send(&mut c, b'Q', b"SELECT\0").await,
            true => {
                send(&mut c, b'P', &parse_payload("", 10)).await;
                send(&mut c, b'S', b"").await;
            }
        }
        let told = recv(&mut c).await;
        assert_eq!(error_of(&told), ("FATAL".into(), "08006".into()));
        assert!(told.payload.len() < 200);
        ends_in_silence(&mut c).await;
        assert_eq!(pool.counters().server_lost.get(), 1);
    }
}

/// A kind that is read whole has a limit of its own, below the default of `max_server_message`: the client is told of both.
#[tokio::test]
async fn a_report_over_its_own_limit_is_told_as_it_is() {
    let (shared, _pool) = scripted(
        |_| {},
        |mut s| async move {
            let mut buf = BytesMut::new();
            let _ = read_message(&mut s, &mut buf).await;
            let header = [&b"S"[..], &(LONG as u32 + 1).to_be_bytes()].concat();
            s.write_all(&header).await.unwrap();
            let _ = read_message(&mut s, &mut buf).await;
        },
    )
    .await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"SELECT\0").await;
    let told = tokio::time::timeout(Duration::from_secs(5), recv(&mut c)).await;
    let told = told.expect("refused by its header");
    assert_eq!(error_of(&told), ("FATAL".into(), "08006".into()));
    let text = String::from_utf8_lossy(&told.payload).into_owned();
    assert!(text.contains("max_server_message"), "{text}");
    assert!(text.contains("1 MiB"), "{text}");
}
