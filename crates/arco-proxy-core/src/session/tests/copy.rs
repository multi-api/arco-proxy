use super::large::{ended, ends_in_silence, long_error, scripted};
use super::*;

use tokio::net::TcpStream;
use tokio::sync::Notify;

type Upstreams = (Arc<Shared<UpstreamConnector>>, Arc<Pool<UpstreamConnector>>);

/// What the client sends for a COPY in these tests, more than all the buffers on its way: in pieces that the proxy does
/// not pass on one by one.
const DATA: usize = 48 << 20;

/// A server that answers `COPY` with CopyInResponse and, once it has the first CopyData, sends `said` before it reads on:
/// which can be more than the buffers between it and the proxy hold. Then it goes on as PostgreSQL does. If `said` ended the COPY it
/// ignores what is left of the data, otherwise it takes it to CopyDone and says so. `SELECT` is answered.
async fn talkative(change: impl FnOnce(&mut NodeConfig), said: Vec<u8>, ends: bool) -> Upstreams {
    let said = Arc::new(said);
    let script = move |mut s: TcpStream| {
        let said = said.clone();
        async move {
            let (mut buf, mut copying, mut first) = (BytesMut::new(), false, true);
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                let reply = match m.tag {
                    b'Q' if m.payload.starts_with(b"COPY") => {
                        copying = true;
                        b"G\0\0\0\x07\0\0\0".to_vec()
                    }
                    b'Q' => done("SELECT 1"),
                    b'd' if std::mem::replace(&mut first, false) => {
                        copying = !ends;
                        // By then the proxy waits to write more, and reads this before it can.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        s.write_all(&said).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    b'c' if copying => done("COPY 1"),
                    b'd' | b'c' => continue,
                    tag => panic!("{}", tag as char),
                };
                if s.write_all(&reply).await.is_err() {
                    return;
                }
            }
        }
    };
    scripted(change, script).await
}

fn done(tag: &str) -> Vec<u8> {
    [&command_complete(tag)[..], &ready_for_query(b'I')].concat()
}

/// Notices of 100 bytes and of 1 MiB.
fn notices() -> Vec<u8> {
    let short = [b"N\0\0\0\x68".to_vec(), vec![b'x'; 100]].concat();
    [short, long_error(b'N', "NOTICE", "00000")]
        .concat()
        .repeat(16)
}

/// The messages of a COPY of `len` bytes, CopyDone the last.
fn copy_data(len: usize) -> Vec<u8> {
    let mut all = BytesMut::new();
    for size in [1000, 100_000].into_iter().cycle() {
        if all.len() >= len {
            break;
        }
        write_message(&mut all, b'd', &vec![b'x'; size]);
    }
    write_message(&mut all, b'c', b"");
    all.to_vec()
}

/// Starts a COPY and sends `data` while it reads what comes, up to a ReadyForQuery. Returns that, and the client once it has
/// sent all.
async fn copies(mut c: DuplexStream, data: Vec<u8>) -> (Vec<u8>, DuplexStream) {
    send(&mut c, b'Q', b"COPY\0").await;
    assert_eq!(recv(&mut c).await.tag, b'G');
    let (mut from_proxy, mut to_proxy) = tokio::io::split(c);
    let all = async {
        let read = async {
            let (mut buf, mut got) = (BytesMut::new(), BytesMut::new());
            loop {
                let m = read_message(&mut from_proxy, &mut buf).await.unwrap();
                write_message(&mut got, m.tag, &m.payload);
                if m.tag == b'Z' {
                    return got.to_vec();
                }
            }
        };
        let write = async { to_proxy.write_all(&data).await.unwrap() };
        tokio::join!(read, write).0
    };
    let got = tokio::time::timeout(Duration::from_secs(20), all).await;
    let got = got.expect("neither side waits for the other");
    (got, from_proxy.unsplit(to_proxy))
}

/// The client has gone on and its connection is back in the pool.
async fn goes_on(c: &mut DuplexStream, pool: &Pool<UpstreamConnector>) {
    send(c, b'Q', b"SELECT\0").await;
    let answered = tokio::time::timeout(Duration::from_secs(5), until_ready(c)).await;
    assert_eq!(answered.expect("answered"), "CZI");
    assert_eq!(pool.counters().server_lost.get(), 0);
    let (active, idle, closing) = pool.connections();
    assert_eq!((active, idle, closing), (0, 1, 0));
}

/// A server that does not read on before its notices are taken gets the rest of the data all the same, and the client has
/// each notice as it was sent, however long.
#[tokio::test]
async fn notices_during_copy_in_are_passed_on() {
    let (shared, pool) = talkative(|_| {}, notices(), false).await;
    let (c, _session) = logged_in(&shared).await;
    let (got, mut c) = copies(c, copy_data(DATA)).await;
    assert!(got == [notices(), done("COPY 1")].concat());
    goes_on(&mut c, &pool).await;
}

/// The server gives the COPY up while the client still sends. The client has the error and ReadyForQuery before it has
/// sent all, what it sends after that is nobody's, and the connection was left between two messages.
#[tokio::test]
async fn an_error_during_copy_in_ends_it() {
    let short = error_response("ERROR", "P0001", "no").to_vec();
    let long = long_error(b'E', "ERROR", "P0001");
    for (before, error) in [(vec![], &short), (notices(), &short), (notices(), &long)] {
        let said = [&before[..], error, &ready_for_query(b'I')].concat();
        let (shared, pool) = talkative(|_| {}, said.clone(), true).await;
        let (c, _session) = logged_in(&shared).await;
        let (got, mut c) = copies(c, copy_data(DATA)).await;
        assert!(got == said);
        goes_on(&mut c, &pool).await;
        // A client can also leave it at that, without a CopyDone.
        let mut unfinished = copy_data(DATA);
        unfinished.truncate(unfinished.len() - 5);
        let (shared, pool) = talkative(|_| {}, said.clone(), true).await;
        let (c, _session) = logged_in(&shared).await;
        let (got, mut c) = copies(c, unfinished).await;
        assert!(got == said);
        goes_on(&mut c, &pool).await;
    }
}

/// The client is told, unless it has a part of a notice.
#[tokio::test]
async fn a_server_lost_during_copy_in() {
    let half = long_error(b'N', "NOTICE", "00000")[..500_000].to_vec();
    for said in [vec![], half] {
        let (sent, read) = (Arc::new(said.clone()), Arc::new(Notify::new()));
        let gone = read.clone();
        let script = move |mut s: TcpStream| {
            let (sent, gone) = (sent.clone(), gone.clone());
            async move {
                let mut buf = BytesMut::new();
                read_message(&mut s, &mut buf).await.unwrap();
                s.write_all(b"G\0\0\0\x07\0\0\0").await.unwrap();
                read_message(&mut s, &mut buf).await.unwrap();
                s.write_all(&sent).await.unwrap();
                // With data it has not read, as when its process is killed.
                gone.notified().await;
            }
        };
        let (shared, pool) = scripted(|_| {}, script).await;
        let (mut c, session) = logged_in(&shared).await;
        send(&mut c, b'Q', b"COPY\0").await;
        assert_eq!(recv(&mut c).await.tag, b'G');
        let (mut from_proxy, mut to_proxy) = tokio::io::split(c);
        tokio::spawn(async move { to_proxy.write_all(&copy_data(DATA)).await });
        let mut start = vec![0; said.len()];
        let got = tokio::io::AsyncReadExt::read_exact(&mut from_proxy, &mut start);
        let got = tokio::time::timeout(Duration::from_secs(5), got).await;
        got.expect("passed on as it comes").unwrap();
        assert!(start == said);
        read.notify_one();
        if said.is_empty() {
            let told = read_message(&mut from_proxy, &mut BytesMut::new()).await;
            assert_eq!(error_of(&told.unwrap()), ("FATAL".into(), "08006".into()));
        }
        ends_in_silence(&mut from_proxy).await;
        assert!(matches!(ended(session).await, Err(SessionError::Server(_))));
        assert_eq!(pool.counters().server_lost.get(), 1);
        let (active, idle, _closing) = pool.connections();
        assert_eq!((active, idle), (0, 0));
    }
}

/// A client that has sent some of the data and waits is told at once, not when it goes on.
#[tokio::test]
async fn a_client_that_waits_during_copy_in_is_told() {
    let notice = [b"N\0\0\0\x68".to_vec(), vec![b'x'; 100]].concat();
    let error = error_response("ERROR", "P0001", "no").to_vec();
    let said = [notice, error, ready_for_query(b'I').to_vec()].concat();
    let (shared, pool) = talkative(|_| {}, said, true).await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"COPY\0").await;
    assert_eq!(recv(&mut c).await.tag, b'G');
    send(&mut c, b'd', b"1\n").await;
    let told = tokio::time::timeout(Duration::from_secs(5), until_ready(&mut c)).await;
    assert_eq!(told.expect("told"), "NEZI");
    // Too late: ignored, as PostgreSQL does.
    send(&mut c, b'd', b"2\n").await;
    send(&mut c, b'c', b"").await;
    goes_on(&mut c, &pool).await;
}

/// Notices are not kept for a client that sends and does not read: it is closed as any that does not read.
#[tokio::test]
async fn a_client_that_reads_no_notice_during_copy_in_is_closed() {
    let change = |n: &mut NodeConfig| n.client_write_timeout = Duration::from_millis(300);
    let (shared, pool) = talkative(change, notices(), false).await;
    let (mut c, session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"COPY\0").await;
    assert_eq!(recv(&mut c).await.tag, b'G');
    let _ = tokio::time::timeout(Duration::from_secs(5), c.write_all(&copy_data(DATA))).await;
    assert!(matches!(
        ended(session).await,
        Err(SessionError::ClientTimeout(CLIENT_WRITE_TIMEOUT))
    ));
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0));
    assert_eq!(pool.counters().server_lost.get(), 0);
}

/// An ordinary COPY takes to the server exactly what the client sent, and nothing else.
#[tokio::test]
async fn an_ordinary_copy_adds_no_message() {
    let log = Arc::new(Mutex::new(BytesMut::new()));
    let seen = log.clone();
    let script = move |mut s: TcpStream| {
        let seen = seen.clone();
        async move {
            let mut buf = BytesMut::new();
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                write_message(&mut seen.lock().unwrap(), m.tag, &m.payload);
                let reply = match m.tag {
                    b'Q' => b"G\0\0\0\x07\0\0\0".to_vec(),
                    b'c' => done("COPY 1"),
                    _ => continue,
                };
                s.write_all(&reply).await.unwrap();
            }
        }
    };
    let (shared, pool) = scripted(|_| {}, script).await;
    let (mut c, _session) = logged_in(&shared).await;
    let mut sent = BytesMut::new();
    for _ in 0..3 {
        for (tag, payload) in [
            (b'Q', &b"COPY\0"[..]),
            (b'd', b"1\n"),
            (b'd', b"2\n"),
            (b'c', b""),
        ] {
            write_message(&mut sent, tag, payload);
            send(&mut c, tag, payload).await;
            if tag == b'Q' {
                assert_eq!(recv(&mut c).await.tag, b'G');
            }
        }
        assert_eq!(until_ready(&mut c).await, "CZI");
    }
    assert_eq!(*log.lock().unwrap(), sent);
    let (active, idle, closing) = pool.connections();
    assert_eq!((active, idle, closing), (0, 1, 0));
}

#[tokio::test]
async fn copy_both_is_refused_without_hanging() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(copy_both_server(listener));
    let cfg = Arc::new(config(port));
    let shared = Arc::new(Shared::new(cfg, UpstreamConnector).await.unwrap());
    let pool = shared
        .registry
        .pool(&PoolKey {
            database: "d".into(),
            user: "u".into(),
        })
        .unwrap();
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    let session = tokio::spawn(serve_client(
        server_side,
        "127.0.0.1:1".parse().unwrap(),
        shared.clone(),
        shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        login(&mut c).await;

        // Outside a transaction: ERROR, the connection is dropped, the client stays.
        send(&mut c, b'Q', b"START_REPLICATION\0").await;
        assert_eq!(
            error_of(&recv(&mut c).await),
            ("ERROR".into(), "0A000".into())
        );
        let z = recv(&mut c).await;
        assert_eq!((z.tag, &z.payload[..]), (b'Z', &b"I"[..]));
        let (active, idle, _closing) = pool.connections();
        assert_eq!((active, idle), (0, 0), "connection discarded");

        // Inside a transaction the transaction is lost with the connection: FATAL, client closed.
        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(recv(&mut c).await.tag, b'C');
        assert_eq!(&recv(&mut c).await.payload[..], b"T");
        send(&mut c, b'Q', b"START_REPLICATION\0").await;
        assert_eq!(
            error_of(&recv(&mut c).await),
            ("FATAL".into(), "0A000".into())
        );
        assert!(
            read_message(&mut c, &mut BytesMut::new()).await.is_err(),
            "closed"
        );
    })
    .await
    .expect("the session must not hang on CopyBothResponse");
    let _ = session.await.unwrap();
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0));
    becomes(&shared, "let go of", |s| s.node.upstreams[0].servers == 0).await;
}
