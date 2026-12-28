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

/// Where a [`failing`] server gives up a COPY sent by the extended protocol.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Gives {
    /// As with a trigger for the whole statement: before it reads any data, and so before the `Sync` that came with the
    /// `Execute`, which it then answers.
    Before,
    /// The same after a while.
    BeforeSlowly,
    /// The same, once data waits to be written to it, and its answer to that `Sync` comes along.
    BeforeWithData,
    /// At the first CopyData. It has read that `Sync` as input of the COPY, and does not answer it.
    AtData,
    /// The same, once more data waits to be written to it.
    AtDataSlowly,
    /// At CopyDone.
    AtDone,
    /// Not at all.
    Never,
}

/// What a [`failing`] server does when it is sent a `Close`. Its next connection behaves.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Closing {
    Answers,
    /// It is gone.
    Hangs,
    /// It says nothing more.
    Silent,
    /// A CommandComplete.
    Other,
    Fails,
    Fatal,
    /// A ReadyForQuery too many before its reply.
    Twice,
    /// Two replies.
    Doubled,
    /// The ReadyForQuery after it has another status.
    Status,
    /// A notice, a notification and a parameter come before the reply, which is as it should be.
    Notices,
}

/// The tags of all that a server was sent, by all its connections.
type Tags = Arc<Mutex<String>>;

/// How long a [`failing`] server takes for a `Sync`.
const LATER: Duration = Duration::from_millis(60);

/// A server that goes through the messages in order as PostgreSQL does, and gives up each COPY as told. A query is answered
/// with a row that has its text.
async fn failing(gives: Gives, closing: Closing) -> (Upstreams, Tags) {
    let log = Tags::default();
    let (seen, opened) = (log.clone(), Arc::new(AtomicUsize::new(0)));
    let script = move |s: TcpStream| {
        let first = opened.fetch_add(1, Ordering::SeqCst) == 0;
        let closing = if first { closing } else { Closing::Answers };
        fails_copies(s, gives, closing, seen.clone())
    };
    (scripted(|_| {}, script).await, log)
}

async fn fails_copies(mut s: TcpStream, gives: Gives, closing: Closing, log: Tags) {
    let mut buf = BytesMut::new();
    let (mut status, mut skipping, mut copying) = (b'I', false, false);
    let error = error_response("ERROR", "P0001", "no").to_vec();
    let abort = |status: &mut u8| {
        if *status == b'T' {
            *status = b'E';
        }
    };
    while let Ok(m) = read_message(&mut s, &mut buf).await {
        log.lock().unwrap().push(m.tag as char);
        let mut reply = BytesMut::new();
        match m.tag {
            b'S' | b'H' if copying => {}
            b'S' => {
                tokio::time::sleep(LATER).await;
                skipping = false;
                reply.extend_from_slice(&ready_for_query(status));
            }
            _ if skipping => {}
            b'd' if copying && matches!(gives, Gives::AtData | Gives::AtDataSlowly) => {
                if gives == Gives::AtDataSlowly {
                    tokio::time::sleep(LATER).await;
                }
                (copying, skipping) = (false, true);
                abort(&mut status);
                reply.extend_from_slice(&error);
            }
            b'c' if copying && gives == Gives::AtDone => {
                (copying, skipping) = (false, true);
                abort(&mut status);
                reply.extend_from_slice(&error);
            }
            b'c' if copying => {
                copying = false;
                reply.extend_from_slice(&command_complete("COPY 1"));
            }
            b'd' | b'c' | b'H' => {}
            b'P' => write_message(&mut reply, b'1', b""),
            b'B' => write_message(&mut reply, b'2', b""),
            // The proxy asks for an error with a portal that does not exist.
            b'E' if m.payload[0] != 0 => {
                skipping = true;
                abort(&mut status);
                reply.extend_from_slice(&error_response("ERROR", "34000", "no portal"));
            }
            b'E' => {
                s.write_all(b"G\0\0\0\x07\0\0\0").await.unwrap();
                match gives {
                    Gives::AtData | Gives::AtDataSlowly | Gives::AtDone | Gives::Never => {
                        copying = true;
                        continue;
                    }
                    Gives::BeforeSlowly | Gives::BeforeWithData => tokio::time::sleep(LATER).await,
                    Gives::Before => {}
                }
                skipping = true;
                abort(&mut status);
                reply.extend_from_slice(&error);
                if gives == Gives::BeforeWithData {
                    assert_eq!(read_message(&mut s, &mut buf).await.unwrap().tag, b'S');
                    log.lock().unwrap().push('S');
                    skipping = false;
                    reply.extend_from_slice(&ready_for_query(status));
                    s.write_all(&reply).await.unwrap();
                    tokio::time::sleep(LATER).await;
                    continue;
                }
            }
            b'C' => match closing {
                Closing::Answers => write_message(&mut reply, b'3', b""),
                Closing::Hangs => return,
                Closing::Silent => std::future::pending().await,
                Closing::Other => reply.extend_from_slice(&command_complete("CLOSE")),
                Closing::Fails => reply.extend_from_slice(&error),
                Closing::Fatal => {
                    reply.extend_from_slice(&error_response("FATAL", "57P01", "going"));
                }
                Closing::Twice => {
                    reply.extend_from_slice(&ready_for_query(status));
                    reply.extend_from_slice(&ready_for_query(status));
                    write_message(&mut reply, b'3', b"");
                }
                Closing::Doubled => {
                    write_message(&mut reply, b'3', b"");
                    write_message(&mut reply, b'3', b"");
                }
                Closing::Status => {
                    status = b'T';
                    write_message(&mut reply, b'3', b"");
                }
                Closing::Notices => {
                    write_message(&mut reply, b'N', b"SNOTICE\0\0");
                    reply.extend_from_slice(&long_error(b'N', "NOTICE", "00000"));
                    write_message(&mut reply, b'A', b"\0\0\0\x01a\0\0");
                    reply.extend_from_slice(&parameter_status("in_hot_standby", "off"));
                    write_message(&mut reply, b'3', b"");
                }
            },
            b'Q' => {
                let text = m.payload.strip_suffix(b"\0").unwrap();
                let tag = match text {
                    b"BEGIN" => {
                        status = b'T';
                        "BEGIN"
                    }
                    b"ROLLBACK" => {
                        status = b'I';
                        "ROLLBACK"
                    }
                    _ => {
                        write_message(&mut reply, b'D', text);
                        "SELECT 1"
                    }
                };
                reply.extend_from_slice(&command_complete(tag));
                reply.extend_from_slice(&ready_for_query(status));
            }
            tag => panic!("{}", tag as char),
        }
        if s.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// `Parse`, `Bind` and `Execute` of a COPY, and `end`.
fn copy_batch(end: u8) -> Vec<u8> {
    let mut all = BytesMut::new();
    write_message(&mut all, b'P', b"\0COPY t FROM STDIN\0\0\0");
    write_message(&mut all, b'B', b"\0\0\0\0\0\0\0\0");
    write_message(&mut all, b'E', &[0; 5]);
    write_message(&mut all, end, b"");
    all.to_vec()
}

/// Messages without a payload.
fn bare(tags: &str) -> Vec<u8> {
    let mut all = BytesMut::new();
    for tag in tags.bytes() {
        write_message(&mut all, tag, b"");
    }
    all.to_vec()
}

/// Sends the batch of a COPY and reads up to CopyInResponse.
async fn starts_copy(c: &mut DuplexStream) {
    c.write_all(&copy_batch(b'S')).await.unwrap();
    for tag in *b"12G" {
        assert_eq!(recv(c).await.tag, tag);
    }
}

/// What a client gets until nothing comes for a while: the tags, the status of each ReadyForQuery, the text of a row or of a
/// command's end, the SQLSTATE of an error.
async fn told(c: &mut DuplexStream) -> String {
    let (mut buf, mut all) = (BytesMut::new(), Vec::new());
    let mut quiet = Duration::from_secs(10);
    while let Ok(Ok(m)) = tokio::time::timeout(quiet, read_message(c, &mut buf)).await {
        quiet = 8 * LATER;
        let text = match m.tag {
            b'E' => format!("E({})", error_of(&m).1),
            b'Z' | b'D' => format!("{}({})", m.tag as char, m.payload.escape_ascii()),
            b'C' => format!("C({})", m.payload.trim_ascii_end().escape_ascii()),
            tag => (tag as char).to_string(),
        };
        all.push(text.replace("\\x00", ""));
    }
    all.join(" ")
}

/// Each client gets the reply to its own query.
async fn each_its_own(clients: &mut [(&str, &mut DuplexStream)]) {
    for (name, c) in clients {
        send(c, b'Q', format!("SELECT {name}\0").as_bytes()).await;
        let expected = format!("D(SELECT {name}) C(SELECT 1) Z(I)");
        let got = told(c).await;
        // A parameter that the server changed for another client.
        let got = got.strip_prefix("S ").unwrap_or(&got);
        assert_eq!(got, expected, "client {name}");
    }
}

/// The server answered the `Sync` of a COPY it gave up, and the client leaves without another. A client that waits for the
/// connection gets the reply to its own query, and so does the one after it.
#[tokio::test]
async fn a_client_gone_after_a_failed_copy_leaves_no_reply_behind() {
    let ((shared, _pool), _log) = failing(Gives::Before, Closing::Answers).await;
    let (mut a, _a) = logged_in(&shared).await;
    let (mut b, _b) = logged_in(&shared).await;
    let (mut c, _c) = logged_in(&shared).await;
    starts_copy(&mut a).await;
    assert_eq!(recv(&mut a).await.tag, b'E');
    send(&mut b, b'Q', b"SELECT b\0").await;
    tokio::time::sleep(LATER / 5).await;
    drop(a);
    assert_eq!(told(&mut b).await, "D(SELECT b) C(SELECT 1) Z(I)");
    each_its_own(&mut [("c", &mut c), ("b", &mut b)]).await;
}

/// The client ends the COPY as if it had not failed.
#[tokio::test]
async fn a_failed_copy_and_a_later_sync_leave_no_reply_behind() {
    let ((shared, _pool), _log) = failing(Gives::Before, Closing::Answers).await;
    let (mut a, _a) = logged_in(&shared).await;
    let (mut b, _b) = logged_in(&shared).await;
    starts_copy(&mut a).await;
    assert_eq!(recv(&mut a).await.tag, b'E');
    send(&mut b, b'Q', b"SELECT b\0").await;
    tokio::time::sleep(LATER / 5).await;
    a.write_all(&bare("cS")).await.unwrap();
    assert_eq!(told(&mut b).await, "D(SELECT b) C(SELECT 1) Z(I)");
    assert_eq!(told(&mut a).await, "Z(I) Z(I)", "one for each of its Sync");
    each_its_own(&mut [("a", &mut a), ("b", &mut b)]).await;
}

/// Each statement after it in the same transaction gets its own reply.
#[tokio::test]
async fn a_failed_copy_in_a_transaction_stays_in_step() {
    for (gives, ready) in [(Gives::Before, "Z(E) Z(E)"), (Gives::AtData, "Z(E)")] {
        let ((shared, pool), _log) = failing(gives, Closing::Answers).await;
        let (mut a, _a) = logged_in(&shared).await;
        let (mut b, _b) = logged_in(&shared).await;
        send(&mut a, b'Q', b"BEGIN\0").await;
        assert_eq!(told(&mut a).await, "C(BEGIN) Z(T)");
        starts_copy(&mut a).await;
        send(&mut a, b'd', b"1\n").await;
        assert_eq!(recv(&mut a).await.tag, b'E');
        send(&mut b, b'Q', b"SELECT b\0").await;
        tokio::time::sleep(LATER / 5).await;
        a.write_all(&bare("cS")).await.unwrap();
        let mut replies = vec![told(&mut a).await];
        for sql in ["SELECT a", "ROLLBACK"] {
            send(&mut a, b'Q', format!("{sql}\0").as_bytes()).await;
            replies.push(told(&mut a).await);
        }
        let own = [ready, "D(SELECT a) C(SELECT 1) Z(E)", "C(ROLLBACK) Z(I)"];
        assert_eq!(replies, own, "{gives:?}");
        let waited = told(&mut b).await;
        assert_eq!(waited, "D(SELECT b) C(SELECT 1) Z(I)", "{gives:?}");
        each_its_own(&mut [("a", &mut a), ("b", &mut b)]).await;
        assert_eq!(pool.counters().server_lost.get(), 0);
    }
}

/// Whenever the error is read, before the client's own `Sync` is on its way or after it, the client has one ReadyForQuery for
/// each `Sync` that the server answered.
#[tokio::test]
async fn a_failed_copy_has_the_ready_for_query_of_the_server() {
    let mut cases = tokio::task::JoinSet::new();
    let data = |rest: &str| [&b"d\0\0\0\x061\n"[..], &bare(rest)].concat();
    for (gives, sent, then, expected) in [
        (Gives::Before, vec![], "cS", "E(P0001) Z(I)"),
        (Gives::BeforeSlowly, vec![], "cS", "E(P0001) Z(I)"),
        // The second is for the client's own.
        (Gives::BeforeSlowly, data("cS"), "", "E(P0001) Z(I) Z(I)"),
        (Gives::BeforeSlowly, data("cH"), "S", "E(P0001) Z(I)"),
        (Gives::AtData, data(""), "cS", "E(P0001)"),
        (Gives::AtData, data(""), "S", "E(P0001)"),
        (Gives::AtDataSlowly, data("cS"), "", "E(P0001) Z(I)"),
        (Gives::AtDone, data("cS"), "", "E(P0001) Z(I)"),
        (Gives::AtDone, data("cH"), "S", "E(P0001)"),
    ] {
        for closing in [Closing::Answers, Closing::Notices] {
            let sent = sent.clone();
            cases.spawn(has_the_ready_for_query(
                gives, closing, sent, then, expected,
            ));
        }
    }
    cases.join_all().await;
}

async fn has_the_ready_for_query(
    gives: Gives,
    closing: Closing,
    sent: Vec<u8>,
    then: &str,
    expected: &str,
) {
    let what = format!("{gives:?} {closing:?} {}", sent.escape_ascii());
    let ((shared, pool), _log) = failing(gives, closing).await;
    let (mut a, _a) = logged_in(&shared).await;
    let (mut b, _b) = logged_in(&shared).await;
    starts_copy(&mut a).await;
    a.write_all(&sent).await.unwrap();
    let mut got = told(&mut a).await;
    if closing == Closing::Notices {
        assert_eq!(got.matches(" N").count(), 2, "{what}: {got}");
        got = got.replace(" N", "").replace(" A", "").replace(" S", "");
    }
    assert_eq!(got, expected, "{what}");
    if !then.is_empty() {
        a.write_all(&bare(then)).await.unwrap();
        assert_eq!(told(&mut a).await, "Z(I)", "{what}");
    }
    each_its_own(&mut [("b", &mut b), ("a", &mut a)]).await;
    assert_eq!(pool.counters().server_lost.get(), 0, "{what}");
    let (active, idle, closing) = pool.connections();
    assert_eq!((active, idle, closing), (0, 1, 0), "{what}");
}

/// The error comes, with the answer to the first `Sync` or without it, while the data is being written.
#[tokio::test]
async fn a_copy_that_fails_while_data_is_written() {
    for (gives, expected) in [(Gives::BeforeWithData, "EZZ"), (Gives::AtDataSlowly, "EZ")] {
        let ((shared, pool), _log) = failing(gives, Closing::Answers).await;
        let (mut a, _a) = logged_in(&shared).await;
        starts_copy(&mut a).await;
        let (mut from_proxy, mut to_proxy) = tokio::io::split(a);
        let data = [copy_data(DATA), bare("S")].concat();
        let write = tokio::spawn(async move {
            to_proxy.write_all(&data).await.unwrap();
            to_proxy
        });
        let (mut buf, mut got) = (BytesMut::new(), String::new());
        while got.len() < expected.len() {
            let next = read_message(&mut from_proxy, &mut buf);
            let m = tokio::time::timeout(Duration::from_secs(10), next).await;
            got.push(m.expect("told").unwrap().tag as char);
        }
        assert_eq!(got, expected, "{gives:?}");
        let mut a = from_proxy.unsplit(write.await.unwrap());
        let (mut b, _b) = logged_in(&shared).await;
        each_its_own(&mut [("b", &mut b), ("a", &mut a)]).await;
        assert_eq!(pool.counters().server_lost.get(), 0, "{gives:?}");
    }
}

/// The error can come before the batch that holds the COPY is written to its end.
#[tokio::test]
async fn a_copy_that_fails_while_its_batch_is_written() {
    const LONG: usize = 32 << 20;
    let script = |mut s: TcpStream| async move {
        let mut buf = BytesMut::new();
        assert_eq!(read_message(&mut s, &mut buf).await.unwrap().tag, b'P');
        s.write_all(&bare("1")).await.unwrap();
        // It cannot have the rest of the batch yet.
        let mut header = [0; 5];
        let read = tokio::io::AsyncReadExt::read_exact(&mut s, &mut header);
        read.await.unwrap();
        let early = [
            &b"2\0\0\0\x04G\0\0\0\x07\0\0\0"[..],
            &error_response("ERROR", "P0001", "no"),
        ];
        s.write_all(&early.concat()).await.unwrap();
        tokio::time::sleep(LATER).await;
        let len = u32::from_be_bytes(*header.last_chunk().unwrap()) as usize;
        let read = tokio::io::AsyncReadExt::read_exact(&mut s, &mut vec![0; len - 4]).await;
        assert_eq!((header[0], read.unwrap()), (b'B', len - 4));
        while let Ok(m) = read_message(&mut s, &mut buf).await {
            let reply = match m.tag {
                b'S' => ready_for_query(b'I').to_vec(),
                b'C' => bare("3"),
                b'E' => continue,
                b'Q' => done("SELECT 1"),
                tag => panic!("{}", tag as char),
            };
            s.write_all(&reply).await.unwrap();
        }
    };
    let (shared, pool) = scripted(|_| {}, script).await;
    let (c, _session) = logged_in(&shared).await;
    let mut batch = BytesMut::new();
    write_message(&mut batch, b'P', b"s\0COPY t FROM STDIN\0\0\0");
    write_message(&mut batch, b'B', &bind_payload(LONG));
    write_message(&mut batch, b'E', &[0; 5]);
    write_message(&mut batch, b'S', b"");
    let (mut from_proxy, mut to_proxy) = tokio::io::split(c);
    let write = tokio::spawn(async move {
        to_proxy.write_all(&batch).await.unwrap();
        to_proxy
    });
    let mut buf = BytesMut::new();
    for tag in *b"12GEZ" {
        let next = read_message(&mut from_proxy, &mut buf);
        let m = tokio::time::timeout(Duration::from_secs(10), next).await;
        let m = m.expect("told").unwrap();
        assert_eq!(m.tag, tag, "{:?}", String::from_utf8_lossy(&m.payload));
    }
    let mut c = from_proxy.unsplit(write.await.unwrap());
    goes_on(&mut c, &pool).await;
}

/// What the server answers to the proxy's own question is not what it must be: the connection is closed, the client is told
/// that the server was lost, and gets nothing of what was not for it.
#[tokio::test]
async fn a_failed_copy_with_an_unclear_end_loses_the_connection() {
    let mut cases = tokio::task::JoinSet::new();
    for closing in [
        Closing::Hangs,
        Closing::Silent,
        Closing::Other,
        Closing::Fails,
        Closing::Fatal,
        Closing::Twice,
        Closing::Doubled,
        Closing::Status,
    ] {
        for gives in [Gives::Before, Gives::AtData] {
            cases.spawn(loses_the_connection(gives, closing));
        }
    }
    cases.join_all().await;
}

async fn loses_the_connection(gives: Gives, closing: Closing) {
    let what = format!("{closing:?} {gives:?}");
    let ((shared, pool), _log) = failing(gives, closing).await;
    let (mut a, session) = logged_in(&shared).await;
    let (mut b, _b) = logged_in(&shared).await;
    starts_copy(&mut a).await;
    send(&mut a, b'd', b"1\n").await;
    let waited = async {
        assert_eq!(error_of(&recv(&mut a).await).1, "P0001", "{what}");
        let lost = error_of(&recv(&mut a).await);
        assert_eq!(lost, ("FATAL".into(), "08006".into()), "{what}");
    };
    let limit = ROLLBACK_TIMEOUT + Duration::from_secs(5);
    let waited = tokio::time::timeout(limit, waited).await;
    waited.unwrap_or_else(|_| panic!("{what}: the client is told"));
    ends_in_silence(&mut a).await;
    let end = ended(session).await;
    assert!(matches!(end, Err(SessionError::Server(_))), "{what}");
    assert_eq!(pool.counters().server_lost.get(), 1, "{what}");
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0), "{what}");
    each_its_own(&mut [("b", &mut b)]).await;
}

/// The client is gone before the proxy has read how its COPY ended: nobody gets the connection.
#[tokio::test]
async fn a_client_gone_before_its_copy_ended_loses_the_connection() {
    let ((shared, pool), _log) = failing(Gives::BeforeSlowly, Closing::Answers).await;
    let (mut a, session) = logged_in(&shared).await;
    let (mut b, _b) = logged_in(&shared).await;
    let (mut c, _c) = logged_in(&shared).await;
    starts_copy(&mut a).await;
    send(&mut a, b'c', b"").await;
    tokio::time::sleep(LATER / 5).await;
    drop(a);
    ended(session).await.unwrap();
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0));
    each_its_own(&mut [("b", &mut b), ("c", &mut c)]).await;
}

/// Nor does anybody get it if the session ends when it has the error and has not found out what follows.
#[tokio::test]
async fn a_session_that_ends_before_a_copy_is_settled_loses_the_connection() {
    let ((shared, pool), _log) = failing(Gives::Before, Closing::Answers).await;
    for (replies, kept) in [(Replies::default(), 1), (Replies::of_failed_copy(), 0)] {
        let (_c, mut session) = direct(&shared, &pool, 1024);
        let conn = pool.checkout(Duration::from_secs(5)).await;
        session.checkout = Some(conn.unwrap());
        (session.replies, session.unsynced) = (replies, true);
        session.end().await;
        let (active, idle, _closing) = pool.connections();
        assert_eq!((active, idle), (0, kept));
    }
}

/// What the client sends behind CopyDone without waiting is skipped with the COPY if the server read the first `Sync` as
/// its input. If not, the server ran it, against what the proxy recorded: the connection is closed.
#[tokio::test]
async fn a_batch_sent_behind_a_failed_copy() {
    let mut batch = BytesMut::from(&bare("c")[..]);
    write_message(&mut batch, b'P', b"\0SELECT 1\0\0\0");
    write_message(&mut batch, b'S', b"");
    let mut close = BytesMut::from(&bare("c")[..]);
    write_message(&mut close, b'C', b"Pnone\0");
    write_message(&mut close, b'H', b"");
    for (gives, sent, expected) in [
        (Gives::AtDone, &batch, "E(P0001) Z(I)"),
        (Gives::BeforeSlowly, &batch, "E(P0001) E(08006)"),
        // Its reply could be taken for that to the proxy's own `Close`.
        (Gives::BeforeSlowly, &close, "E(P0001) E(08006)"),
        (Gives::AtDone, &close, "E(P0001) E(08006)"),
    ] {
        let ((shared, pool), _log) = failing(gives, Closing::Answers).await;
        let (mut a, _a) = logged_in(&shared).await;
        let (mut b, _b) = logged_in(&shared).await;
        starts_copy(&mut a).await;
        a.write_all(sent).await.unwrap();
        assert_eq!(told(&mut a).await, expected, "{gives:?}");
        each_its_own(&mut [("b", &mut b)]).await;
        let lost = u64::from(expected.contains("08006"));
        assert_eq!(pool.counters().server_lost.get(), lost, "{gives:?}");
    }
}

/// `CopyDone`, then a message of `tag` that the proxy answers itself, as the server has the statement of its text already or
/// is not to lose it, and `end`.
fn answered_by_the_proxy(tag: u8, end: u8) -> Vec<u8> {
    let mut all = BytesMut::from(&bare("c")[..]);
    match tag {
        b'C' => write_message(&mut all, b'C', b"Sx\0"),
        _ => write_message(&mut all, tag, b"y\0SELECT 7\0\0\0"),
    }
    write_message(&mut all, end, b"");
    all.to_vec()
}

/// A client that has prepared `x`.
async fn has_x(shared: &Arc<Shared<UpstreamConnector>>) -> DuplexStream {
    let (mut c, _session) = logged_in(shared).await;
    send(&mut c, b'P', b"x\0SELECT 7\0\0\0").await;
    send(&mut c, b'S', b"").await;
    assert_eq!(told(&mut c).await, "1 Z(I)");
    c
}

/// The server does not see what the proxy answers itself, so its replies are those to a bare `Sync`. But it answered the first
/// one, so a client of its own would have had the reply to that message too: the connection is closed, as it is for a
/// message that is passed on.
#[tokio::test]
async fn a_batch_behind_a_failed_copy_that_the_proxy_answers_itself() {
    let mut cases = tokio::task::JoinSet::new();
    for tag in *b"CP" {
        for end in *b"SH" {
            cases.spawn(async move {
                let ((shared, pool), _log) = failing(Gives::BeforeSlowly, Closing::Answers).await;
                let mut a = has_x(&shared).await;
                let (mut b, _b) = logged_in(&shared).await;
                starts_copy(&mut a).await;
                a.write_all(&answered_by_the_proxy(tag, end)).await.unwrap();
                let got = told(&mut a).await;
                let (active, idle, _closing) = pool.connections();
                let lost = pool.counters().server_lost.get();
                each_its_own(&mut [("b", &mut b)]).await;
                let sent = format!("{}{}", tag as char, end as char);
                (sent, got, (active, idle), lost, a)
            });
        }
    }
    let mut wrong = Vec::new();
    for (sent, got, connections, lost, mut a) in cases.join_all().await {
        if (got.as_str(), connections, lost) == ("E(P0001) E(08006)", (0, 0), 1) {
            ends_in_silence(&mut a).await;
        } else {
            wrong.push((sent, got, connections, lost));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// If the server read the first `Sync` as input it skips all up to the next, and so does the proxy with what it would have
/// answered: `x` is still there, and `y` never was.
#[tokio::test]
async fn a_batch_behind_a_failed_copy_that_is_skipped() {
    let mut cases = tokio::task::JoinSet::new();
    for tag in *b"CP" {
        for end in *b"SH" {
            cases.spawn(async move {
                let what = format!("{} {}", tag as char, end as char);
                let ((shared, pool), _log) = failing(Gives::AtDone, Closing::Answers).await;
                let mut a = has_x(&shared).await;
                starts_copy(&mut a).await;
                a.write_all(&answered_by_the_proxy(tag, end)).await.unwrap();
                if end == b'H' {
                    assert_eq!(told(&mut a).await, "E(P0001)", "{what}");
                    send(&mut a, b'S', b"").await;
                    assert_eq!(told(&mut a).await, "Z(I)", "{what}");
                } else {
                    assert_eq!(told(&mut a).await, "E(P0001) Z(I)", "{what}");
                }
                for (tag, payload, expected) in [
                    (b'B', &b"\0x\0\0\0\0\0\0\0"[..], "2 Z(I)"),
                    (b'P', b"x\0SELECT 7\0\0\0", "E(42P05) Z(I)"),
                    (b'B', b"\0y\0\0\0\0\0\0\0", "E(26000) Z(I)"),
                    (b'P', b"y\0SELECT 7\0\0\0", "1 Z(I)"),
                    (b'C', b"Sx\0", "3 Z(I)"),
                    (b'P', b"x\0SELECT 7\0\0\0", "1 Z(I)"),
                ] {
                    send(&mut a, tag, payload).await;
                    send(&mut a, b'S', b"").await;
                    let sent = format!("{} {}", tag as char, payload.escape_ascii());
                    assert_eq!(told(&mut a).await, expected, "{what}: {sent}");
                }
                assert_eq!(pool.counters().server_lost.get(), 0, "{what}");
            });
        }
    }
    cases.join_all().await;
}

/// The proxy asks nothing about a COPY that did well, nor about one that no `Sync` was sent with.
#[tokio::test]
async fn only_a_copy_that_failed_adds_messages() {
    for (gives, end, expected, sent) in [
        (Gives::Never, b'S', "C(COPY 1) Z(I)", "PBESdcS"),
        (Gives::Never, b'H', "C(COPY 1) Z(I)", "PBEHdcS"),
        (Gives::AtData, b'H', "E(P0001) Z(I)", "PBEHdS"),
        // The error is there for the `Sync` that follows CopyDone: `Sync`, `Close`, `Sync` come after it.
        (Gives::AtDone, b'S', "E(P0001) Z(I)", "PBESdcSSCS"),
    ] {
        let ((shared, pool), log) = failing(gives, Closing::Answers).await;
        let (mut a, _a) = logged_in(&shared).await;
        for _ in 0..2 {
            log.lock().unwrap().clear();
            a.write_all(&copy_batch(end)).await.unwrap();
            for tag in *b"12G" {
                assert_eq!(recv(&mut a).await.tag, tag);
            }
            send(&mut a, b'd', b"1\n").await;
            tokio::time::sleep(LATER / 3).await;
            a.write_all(&bare("cS")).await.unwrap();
            assert_eq!(told(&mut a).await, expected, "{gives:?}");
            assert_eq!(*log.lock().unwrap(), sent, "{gives:?}");
        }
        assert_eq!(pool.counters().server_lost.get(), 0);
    }
}
