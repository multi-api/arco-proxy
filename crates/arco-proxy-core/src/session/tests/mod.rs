use super::batch::{batch_cost, is_fatal};
use super::*;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::time::Instant;

use crate::auth::ScramClient;
use crate::config::{
    ClientTls, Config, ConfigError, NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls,
};
use crate::connector::UpstreamConnector;
use crate::protocol::{command_complete, read_message, read_startup, write_message};
use crate::secret::Secret;
use crate::server::ServerError;
use crate::session::statements::STATEMENT_OVERHEAD;
use crate::stats::{ClientState, PoolSnapshot, ServerState, Snapshot};

mod copy;
mod counters;
mod doubt;
mod errors;
mod large;
mod login;
mod memory;
mod reload;
mod shutdown;
mod stale;
mod stall;

/// A scripted PostgreSQL: trust login; `BEGIN` opens a transaction; any other query answers CopyBothResponse
/// and then waits for the client, as a walsender would.
async fn copy_both_server(listener: TcpListener) {
    loop {
        let (mut s, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&parameter_status("server_version", "16.0"));
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let mut buf = BytesMut::new();
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                let reply = match m.tag {
                    b'Q' if m.payload.starts_with(b"BEGIN") => {
                        let mut r = command_complete("BEGIN").to_vec();
                        r.extend_from_slice(&ready_for_query(b'T'));
                        r
                    }
                    b'Q' => {
                        let mut r = BytesMut::new();
                        write_message(&mut r, b'W', &[0, 0, 0]);
                        r.to_vec()
                    }
                    _ => continue,
                };
                if s.write_all(&reply).await.is_err() {
                    break;
                }
            }
        });
    }
}

fn config(port: u16) -> Config {
    let mut upstreams = BTreeMap::new();
    upstreams.insert(
        "main".to_string(),
        Upstream {
            host: "127.0.0.1".into(),
            port,
            upstream_max: 2,
            tls: UpstreamTls::Disable,
        },
    );
    Config {
        node: NodeConfig::default(),
        upstreams,
        pools: vec![PoolConfig {
            key: PoolKey {
                database: "d".into(),
                user: "u".into(),
            },
            upstream: "main".into(),
            upstream_database: "d".into(),
            password: Secret::new("pw".into()),
            pool_size: 1,
            max_clients: None,
        }],
        admin: None,
        http: None,
    }
}

async fn send(c: &mut DuplexStream, tag: u8, payload: &[u8]) {
    let mut out = BytesMut::new();
    write_message(&mut out, tag, payload);
    c.write_all(&out).await.unwrap();
}

async fn recv(c: &mut DuplexStream) -> Message {
    read_message(c, &mut BytesMut::new()).await.unwrap()
}

/// (severity, SQLSTATE) of an ErrorResponse.
fn error_of(m: &Message) -> (String, String) {
    assert_eq!(m.tag, b'E', "expected ErrorResponse, got {m:?}");
    let (mut sev, mut code) = (String::new(), String::new());
    for f in m.payload.split(|b| *b == 0) {
        match f.split_first() {
            Some((b'S', v)) => sev = String::from_utf8_lossy(v).into(),
            Some((b'C', v)) => code = String::from_utf8_lossy(v).into(),
            _ => {}
        }
    }
    (sev, code)
}

type Direct = Session<DuplexStream, UpstreamConnector>;

/// Half a DataRow of a hundred bytes: what a client has of a message that is partly sent.
const HALF: &[u8] = b"D\0\0\0\x68\0\x01\0\0\0\x5ehalf of a row";

/// A session driven by the test itself, past its login, and the client's end of its stream, which holds `room` bytes.
fn direct(
    shared: &Arc<Shared<UpstreamConnector>>,
    pool: &Arc<Pool<UpstreamConnector>>,
    room: usize,
) -> (DuplexStream, Direct) {
    let (c, server_side) = tokio::io::duplex(room);
    let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let counters = pool.counters().clone();
    let client = stats::Client::new(counters.clone(), peer, false, Instant::now());
    let client = Arc::new(client);
    let cancel = shared.cancels.register(4, client.clone());
    let session = Session {
        stream: Counted::new(stream::ClientStream::Plain(server_side), counters),
        reader: FrontendReader::new(),
        out: BytesMut::new(),
        most_out: 0,
        shared: shared.clone(),
        pool: pool.clone(),
        checkout: None,
        statements: ClientStatements::new(),
        batch: Vec::new(),
        batch_bytes: 0,
        batch_memory: None,
        replies_memory: None,
        replies: Replies::default(),
        retry: None,
        unsynced: false,
        poisoned: false,
        mid_message: false,
        params: SessionParams::new(Default::default()),
        cancel_pid: cancel.pid(),
        client,
        peer,
        shutdown: shared.shutdown.subscribe(),
    };
    (c, session)
}

/// Sends the client [`HALF`], after which the session is in the middle of a message with more of it waiting.
async fn half_sent(session: &mut Direct) {
    session.out.extend_from_slice(HALF);
    session.flush().await.unwrap();
    session.mid_message = true;
    session.out.extend_from_slice(b"and the rest of it");
}

/// The client reads exactly [`HALF`], and then the end of the stream.
async fn expect_half_then_end(c: &mut DuplexStream) {
    let mut got = Vec::new();
    let read = tokio::io::AsyncReadExt::read_to_end(c, &mut got);
    tokio::time::timeout(Duration::from_secs(3), read)
        .await
        .expect("the client's stream is closed")
        .unwrap();
    assert_eq!(got, HALF);
}

async fn login(c: &mut DuplexStream) {
    let proof = login_until_proof(c).await;
    send(c, b'p', &proof).await;
    loop {
        if recv(c).await.tag == b'Z' {
            return;
        }
    }
}

/// Logs in up to the server's challenge; returns the client-final message that answers it.
async fn login_until_proof(c: &mut DuplexStream) -> Vec<u8> {
    login_until_proof_of(c, "pw", "").await
}

/// `params`: more of the startup packet, as `name NUL value NUL`.
async fn login_until_proof_of(c: &mut DuplexStream, password: &str, params: &str) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    body.extend_from_slice(b"user\0u\0database\0d\0");
    body.extend_from_slice(params.as_bytes());
    body.push(0);
    let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    packet.extend_from_slice(&body);
    c.write_all(&packet).await.unwrap();
    assert_eq!(recv(c).await.tag, b'R');
    let mut scram = ScramClient::new(&Secret::new(password.into()));
    let first = scram.client_first();
    let mut p = b"SCRAM-SHA-256\0".to_vec();
    p.extend_from_slice(&(first.len() as i32).to_be_bytes());
    p.extend_from_slice(&first);
    send(c, b'p', &p).await;
    let m = recv(c).await;
    scram.handle_server_first(&m.payload[4..]).unwrap()
}

/// A scripted PostgreSQL for the extended protocol: trust login; `Parse`, `Bind` and `Close` succeed; an
/// `Execute` of the proxy's probe portal fails and everything up to `Sync` is skipped; `BEGIN` opens a
/// transaction, which a failure aborts and `ROLLBACK` ends; a `SET` of a parameter of class `refused` fails.
async fn extended_server(listener: TcpListener) {
    loop {
        let (mut s, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&parameter_status("server_version", "16.0"));
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let mut buf = BytesMut::new();
            let (mut status, mut skipping) = (b'I', false);
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                let mut r = BytesMut::new();
                match m.tag {
                    b'Q' if m.payload.starts_with(b"SET refused.") => {
                        r.extend_from_slice(&error_response("ERROR", "42704", "no such"));
                        r.extend_from_slice(&ready_for_query(status));
                    }
                    b'Q' => {
                        status = if m.payload.starts_with(b"BEGIN") {
                            b'T'
                        } else {
                            b'I'
                        };
                        r.extend_from_slice(&command_complete("OK"));
                        r.extend_from_slice(&ready_for_query(status));
                    }
                    b'S' => {
                        skipping = false;
                        r.extend_from_slice(&ready_for_query(status));
                    }
                    _ if skipping => {}
                    b'P' => write_message(&mut r, b'1', &[]),
                    b'C' => write_message(&mut r, b'3', &[]),
                    b'E' => {
                        skipping = true;
                        if status == b'T' {
                            status = b'E';
                        }
                        r.extend_from_slice(&error_response("ERROR", "34000", "no portal"));
                    }
                    _ => {}
                }
                if s.write_all(&r).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// The budget of the memory tests: far below the validated minimum, so that a few KiB fill it.
const LIMIT: usize = 2 * SHARE;

/// What one pool may have of it.
const SHARE: usize = 16 * 1024;

async fn memory_setup() -> Arc<Shared<UpstreamConnector>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(extended_server(listener));
    let cfg = Arc::new(config(port));
    let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
    let little = |c: &mut Config| c.node.memory_limit = LIMIT;
    shared.registry.force_config(little);
    Arc::new(shared)
}

async fn logged_in(
    shared: &Arc<Shared<UpstreamConnector>>,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<Result<(), SessionError>>,
) {
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    let session = tokio::spawn(serve_client(
        server_side,
        "127.0.0.1:1".parse().unwrap(),
        shared.clone(),
        shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
    ));
    login(&mut c).await;
    (c, session)
}

/// A `Parse` of `len` bytes of text.
fn parse_payload(name: &str, len: usize) -> Vec<u8> {
    let mut p = name.as_bytes().to_vec();
    p.push(0);
    p.extend_from_slice(&vec![b'x'; len]);
    p.extend_from_slice(&[0, 0, 0]);
    p
}

async fn used_becomes(shared: &Shared<UpstreamConnector>, done: impl Fn(usize) -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done(shared.memory_used()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("memory used stayed at {}", shared.memory_used()));
}

/// The tags of the messages up to ReadyForQuery, its status appended.
async fn until_ready(c: &mut DuplexStream) -> String {
    let mut tags = String::new();
    loop {
        let m = recv(c).await;
        tags.push(m.tag as char);
        if m.tag == b'Z' {
            tags.push(m.payload[0] as char);
            return tags;
        }
    }
}

async fn expect_refusal(c: &mut DuplexStream) {
    let m = recv(c).await;
    assert_eq!(error_of(&m), ("ERROR".into(), "53200".into()));
    let text = b"Mout of memory: the proxy's memory_limit is reached\0";
    assert!(m.payload.windows(text.len()).any(|w| w == text), "{m:?}");
}

/// Starts a message whose body is `len` bytes long.
async fn send_header(c: &mut DuplexStream, tag: u8, len: usize) {
    let mut header = vec![tag];
    header.extend_from_slice(&(len as u32 + 4).to_be_bytes());
    c.write_all(&header).await.unwrap();
}

/// What [`stale_server`] does around the error for a stale statement.
#[derive(Clone, Copy, PartialEq)]
enum Quirk {
    None,
    /// A ParameterStatus comes just before the error.
    StatusBefore,
    /// A ParameterStatus and a notice come between the error and ReadyForQuery.
    StatusAfter,
    /// The ReadyForQuery after the error reports a failed transaction.
    NotIdle,
    /// The `Close` of the stale statement fails.
    CloseFails,
    /// A notice of 1 MiB comes between the error and ReadyForQuery.
    LongNoticeAfter,
    /// One comes just before the error.
    LongNoticeBefore,
    /// No statement is stale; each `Execute` is followed by a notice.
    Fresh,
}

struct StaleServer {
    quirk: Quirk,
    /// The tags of all messages received after login.
    log: Mutex<String>,
    /// Each `Bind` takes a permit before it is answered.
    binds: tokio::sync::Semaphore,
}

/// A scripted PostgreSQL on which the first `Bind` finds its statement stale, and every one after it until the
/// statement is closed.
async fn stale_server(listener: TcpListener, server: Arc<StaleServer>) {
    loop {
        let (mut s, _) = listener.accept().await.unwrap();
        let server = server.clone();
        tokio::spawn(async move {
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&parameter_status("server_version", "16.0"));
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let mut buf = BytesMut::new();
            let fresh = server.quirk == Quirk::Fresh;
            let (mut stale, mut skipping, mut status) = (!fresh, false, b'I');
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                server.log.lock().unwrap().push(m.tag as char);
                let mut r = BytesMut::new();
                match m.tag {
                    b'S' => {
                        skipping = false;
                        r.extend_from_slice(&ready_for_query(status));
                    }
                    _ if skipping => {}
                    b'P' => write_message(&mut r, b'1', &[]),
                    b'B' => {
                        server.binds.acquire().await.unwrap().forget();
                        if !stale {
                            write_message(&mut r, b'2', &[]);
                        } else {
                            if server.quirk == Quirk::StatusBefore {
                                r.extend_from_slice(&parameter_status("a", "1"));
                            }
                            if server.quirk == Quirk::LongNoticeBefore {
                                r.extend_from_slice(&large::long_error(b'N', "NOTICE", "00000"));
                            }
                            r.extend_from_slice(&error_response("ERROR", "0A000", "stale"));
                            if server.quirk == Quirk::LongNoticeAfter {
                                r.extend_from_slice(&large::long_error(b'N', "NOTICE", "00000"));
                            }
                            if server.quirk == Quirk::StatusAfter {
                                r.extend_from_slice(&parameter_status("a", "1"));
                                write_message(&mut r, b'N', b"SNOTICE\0\0");
                            }
                            if server.quirk == Quirk::NotIdle {
                                status = b'E';
                            }
                            skipping = true;
                        }
                    }
                    b'C' if server.quirk == Quirk::CloseFails => {
                        r.extend_from_slice(&error_response("ERROR", "57014", "canceled"));
                        skipping = true;
                    }
                    b'C' => {
                        stale = false;
                        write_message(&mut r, b'3', &[]);
                    }
                    b'D' => write_message(&mut r, b'n', &[]),
                    b'E' => {
                        r.extend_from_slice(&command_complete("SELECT 0"));
                        if fresh {
                            write_message(&mut r, b'N', b"SNOTICE\0\0");
                        }
                    }
                    _ => {}
                }
                if s.write_all(&r).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// A client that prepared `s` on the pool's only connection, where the statement has gone stale.
async fn stale_setup(
    quirk: Quirk,
    binds: usize,
) -> (
    Arc<Shared<UpstreamConnector>>,
    Arc<StaleServer>,
    DuplexStream,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Arc::new(StaleServer {
        quirk,
        log: Mutex::default(),
        binds: tokio::sync::Semaphore::new(binds),
    });
    tokio::spawn(stale_server(listener, server.clone()));
    let cfg = Arc::new(config(port));
    let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
    let shared = Arc::new(shared);
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("s", 1000)).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    server.log.lock().unwrap().clear();
    (shared, server, c)
}

/// `Bind` of `s` with a parameter of `len` bytes.
fn bind_payload(len: usize) -> Vec<u8> {
    let mut bind = b"\0s\0\0\0\0\x01".to_vec();
    bind.extend_from_slice(&(len as i32).to_be_bytes());
    bind.extend_from_slice(&vec![b'x'; len]);
    bind.extend_from_slice(&[0, 0]);
    bind
}

/// `Bind` of `s` with a parameter of 1000 bytes, `Describe` of its portal, `Execute`, `Sync`.
async fn run_statement(c: &mut DuplexStream) {
    send(c, b'B', &bind_payload(1000)).await;
    send(c, b'D', b"P\0").await;
    send(c, b'E', &[0; 5]).await;
    send(c, b'S', b"").await;
}

fn connections(shared: &Shared<UpstreamConnector>) -> usize {
    let key = PoolKey {
        database: "d".into(),
        user: "u".into(),
    };
    let stats = shared.registry.pool(&key).unwrap().stats();
    stats.active + stats.idle
}

/// Size of the large replies of [`stall_server`]: far beyond the client buffer of [`stalled_client`], far below
/// [`FLUSH_AT`], so the whole reply up to ReadyForQuery is buffered and first written at the release-time flush.
const BIG: usize = 16 * 1024;

/// A scripted PostgreSQL that logs every simple query it gets: trust login; each `;`-separated statement
/// answers its CommandComplete, `SELECT big` after one DataRow of [`BIG`] bytes. Every reply ends idle, except
/// that of a query starting with `BEGIN`.
async fn stall_server(listener: TcpListener, log: Arc<Mutex<Vec<String>>>) {
    loop {
        let (mut s, _) = listener.accept().await.unwrap();
        let log = log.clone();
        tokio::spawn(async move {
            read_startup(&mut s).await.unwrap();
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&parameter_status("server_version", "16.0"));
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let mut buf = BytesMut::new();
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                if m.tag != b'Q' {
                    continue;
                }
                let q = String::from_utf8_lossy(&m.payload)
                    .trim_end_matches('\0')
                    .to_string();
                log.lock().unwrap().push(q.clone());
                let mut r = BytesMut::new();
                for stmt in q.split(';').map(str::trim) {
                    if stmt == "SELECT big" {
                        let mut row = 1i16.to_be_bytes().to_vec();
                        row.extend_from_slice(&(BIG as i32).to_be_bytes());
                        row.extend_from_slice(&vec![b'x'; BIG]);
                        write_message(&mut r, b'D', &row);
                        r.extend_from_slice(&command_complete("SELECT 1"));
                    } else if stmt.starts_with("SET") {
                        r.extend_from_slice(&command_complete("SET"));
                    } else if stmt.starts_with("RESET") {
                        r.extend_from_slice(&command_complete("RESET"));
                    } else {
                        r.extend_from_slice(&command_complete("SELECT 0"));
                    }
                }
                let in_transaction = q.starts_with("BEGIN");
                r.extend_from_slice(&ready_for_query(if in_transaction { b'T' } else { b'I' }));
                if s.write_all(&r).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// A proxy with one pool of size 1 on [`stall_server`]; returns it, the pool and the server's query log.
async fn stall_setup() -> (
    Arc<Shared<UpstreamConnector>>,
    Arc<Pool<UpstreamConnector>>,
    Arc<Mutex<Vec<String>>>,
) {
    stall_setup_with(|_| {}).await
}

/// As [`stall_setup`] with `node` changed after validation, so that a timeout may be below its lower bound.
async fn stall_setup_with(
    change: impl FnOnce(&mut NodeConfig),
) -> (
    Arc<Shared<UpstreamConnector>>,
    Arc<Pool<UpstreamConnector>>,
    Arc<Mutex<Vec<String>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(stall_server(listener, log.clone()));
    let cfg = Arc::new(config(port));
    let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
    shared.registry.force_config(|c| change(&mut c.node));
    let shared = Arc::new(shared);
    let pool = shared
        .registry
        .pool(&PoolKey {
            database: "d".into(),
            user: "u".into(),
        })
        .unwrap();
    (shared, pool, log)
}

/// A logged-in client whose stream holds only a few hundred bytes and that sends `query` and never reads
/// again: the proxy's write of a large reply never completes. Returns the client end and the session task.
async fn stalled_client(
    shared: &Arc<Shared<UpstreamConnector>>,
    query: &[u8],
) -> (
    DuplexStream,
    tokio::task::JoinHandle<Result<(), SessionError>>,
) {
    let (mut c, server_side) = tokio::io::duplex(512);
    let session = tokio::spawn(serve_client(
        server_side,
        "127.0.0.1:1".parse().unwrap(),
        shared.clone(),
        shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
    ));
    login(&mut c).await;
    send(&mut c, b'Q', query).await;
    (c, session)
}

/// Logs in a second client and runs one query to its ReadyForQuery.
async fn second_client_query(shared: &Arc<Shared<UpstreamConnector>>) {
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(serve_client(
        server_side,
        "127.0.0.1:2".parse().unwrap(),
        shared.clone(),
        shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
    ));
    login(&mut c).await;
    send(&mut c, b'Q', b"SELECT 1\0").await;
    loop {
        let m = recv(&mut c).await;
        assert_ne!(m.tag, b'E', "the second client's query failed");
        if m.tag == b'Z' {
            return;
        }
    }
}

/// Waits for the session of a client that does not read to end; the client must find the few bytes its stream
/// holds, all from the reply it was being sent, and then the end of the stream.
async fn assert_cut(
    mut stalled: DuplexStream,
    session: tokio::task::JoinHandle<Result<(), SessionError>>,
    timeout: &'static str,
) {
    let ended = tokio::time::timeout(Duration::from_secs(3), session)
        .await
        .expect("the session of a client that does not read must end")
        .unwrap();
    assert!(
        matches!(ended, Err(SessionError::ClientTimeout(t)) if t == timeout),
        "{ended:?}"
    );
    let mut got = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stalled, &mut got)
        .await
        .unwrap();
    assert!(got.len() <= 512, "written to after the timeout");
    assert!(got.starts_with(b"D"), "the start of the first row");
    assert!(got[20..].iter().all(|b| *b == b'x'), "only the first row");
}

/// A node with one pool, on [`extended_server`], after `change`.
async fn counted_setup(change: impl FnOnce(&mut Config)) -> Arc<Shared<UpstreamConnector>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(extended_server(listener));
    let mut cfg = config(port);
    change(&mut cfg);
    let cfg = Arc::new(cfg);
    Arc::new(Shared::new(cfg, UpstreamConnector).await.unwrap())
}

/// The snapshot of the only pool.
fn pool_now(shared: &Shared<UpstreamConnector>) -> PoolSnapshot {
    shared.snapshot().pools.remove(0)
}

async fn becomes(shared: &Shared<UpstreamConnector>, what: &str, done: impl Fn(&Snapshot) -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done(&shared.snapshot()) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never {what}: {:?}", shared.snapshot()));
}

/// Sends a startup packet and, if asked for one, a wrong proof; returns the SQLSTATE of the refusal.
async fn fail_login(shared: &Arc<Shared<UpstreamConnector>>, database: &str) -> String {
    let peer = "127.0.0.1:1".parse().unwrap();
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    let admitted = shared.admit(peer).unwrap();
    let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
    let mut body = 196_608u32.to_be_bytes().to_vec();
    body.extend_from_slice(format!("user\0u\0database\0{database}\0\0").as_bytes());
    let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    packet.extend_from_slice(&body);
    c.write_all(&packet).await.unwrap();
    let mut scram = ScramClient::new(&Secret::new("wrong".into()));
    let mut m = recv(&mut c).await;
    if m.tag == b'R' {
        let first = scram.client_first();
        let mut p = b"SCRAM-SHA-256\0".to_vec();
        p.extend_from_slice(&(first.len() as i32).to_be_bytes());
        p.extend_from_slice(&first);
        send(&mut c, b'p', &p).await;
        let challenge = recv(&mut c).await;
        let proof = scram.handle_server_first(&challenge.payload[4..]).unwrap();
        send(&mut c, b'p', &proof).await;
        m = recv(&mut c).await;
    }
    let _ = session.await.unwrap();
    error_of(&m).1
}

fn refusals(shared: &Shared<UpstreamConnector>) -> [u64; 4] {
    shared.snapshot().node.refused_total.map(|(_, n)| n)
}

/// A scripted PostgreSQL that says who it is, as `server_version` and in each CommandComplete: trust login; `BEGIN`
/// opens a transaction and anything else leaves it, and `PROMOTE` reports two parameters. Counts the cancel requests
/// it gets.
async fn named_server(name: &'static str) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cancels = Arc::new(AtomicUsize::new(0));
    let seen = cancels.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let cancels = cancels.clone();
            tokio::spawn(async move {
                if let crate::protocol::Startup::Cancel { .. } = read_startup(&mut s).await.unwrap()
                {
                    cancels.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let mut out = BytesMut::new();
                write_message(&mut out, b'R', &0i32.to_be_bytes());
                out.extend_from_slice(&parameter_status("server_version", name));
                out.extend_from_slice(&backend_key_data(1, &[0; 4]));
                out.extend_from_slice(&ready_for_query(b'I'));
                s.write_all(&out).await.unwrap();
                let mut buf = BytesMut::new();
                while let Ok(m) = read_message(&mut s, &mut buf).await {
                    if m.tag != b'Q' {
                        continue;
                    }
                    let begins = m.payload.starts_with(b"BEGIN");
                    let mut r = command_complete(name).to_vec();
                    if m.payload.starts_with(b"PROMOTE") {
                        r.extend_from_slice(&parameter_status("in_hot_standby", "off"));
                        r.extend_from_slice(&parameter_status("TimeZone", "Asia/Tokyo"));
                    }
                    r.extend_from_slice(&ready_for_query(if begins { b'T' } else { b'I' }));
                    if s.write_all(&r).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, seen)
}

async fn named_setup(name: &'static str) -> (Arc<Shared<UpstreamConnector>>, Arc<AtomicUsize>) {
    let (port, cancels) = named_server(name).await;
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    (Arc::new(shared.await.unwrap()), cancels)
}

/// Puts what `change` makes of the configuration in force.
async fn reconfigure(shared: &Shared<UpstreamConnector>, change: impl FnOnce(&mut Config)) {
    let old = shared.config();
    let mut new = Config::clone(&old);
    change(&mut new);
    let diff = old.diff(&new);
    shared.registry.apply(Arc::new(new), &diff).await.unwrap();
}

fn connect(
    shared: &Arc<Shared<UpstreamConnector>>,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<Result<(), SessionError>>,
) {
    let (c, server_side) = tokio::io::duplex(64 * 1024);
    let peer = "127.0.0.1:1".parse().unwrap();
    let admitted = shared.admit(peer).unwrap();
    let session = serve_client(server_side, peer, shared.clone(), admitted);
    (c, tokio::spawn(session))
}

/// Answers the challenge with `proof`: the messages after AuthenticationOk up to ReadyForQuery, or the error.
async fn finish_login(
    c: &mut DuplexStream,
    proof: &[u8],
) -> Result<Vec<Message>, (String, String)> {
    send(c, b'p', proof).await;
    let mut messages = Vec::new();
    loop {
        let m = recv(c).await;
        match m.tag {
            b'E' => return Err(error_of(&m)),
            b'R' => {}
            b'Z' => return Ok(messages),
            _ => messages.push(m),
        }
    }
}

async fn login_with(
    shared: &Arc<Shared<UpstreamConnector>>,
    password: &str,
) -> Result<(DuplexStream, Vec<Message>), (String, String)> {
    let (mut c, _session) = connect(shared);
    let proof = login_until_proof_of(&mut c, password, "").await;
    let messages = finish_login(&mut c, &proof).await?;
    Ok((c, messages))
}

/// Runs a query; which server answered, and the transaction status.
async fn answer(c: &mut DuplexStream, sql: &[u8]) -> (String, u8) {
    send(c, b'Q', sql).await;
    let complete = recv(c).await;
    assert_eq!(complete.tag, b'C', "{complete:?}");
    let name = String::from_utf8_lossy(&complete.payload);
    let ready = recv(c).await;
    (name.trim_end_matches('\0').to_string(), ready.payload[0])
}

async fn expect_removed(c: &mut DuplexStream) {
    let told = tokio::time::timeout(Duration::from_secs(5), recv(c));
    let m = told.await.expect("told in time");
    assert_eq!(error_of(&m), ("FATAL".into(), "57P01".into()));
    let end = read_message(c, &mut BytesMut::new()).await;
    assert!(end.is_err(), "closed");
}

fn wrong_password() -> (String, String) {
    ("FATAL".into(), "28P01".into())
}

async fn expect_shutdown(c: &mut DuplexStream) {
    let m = recv(c).await;
    assert_eq!(error_of(&m), ("FATAL".into(), "57P01".into()));
    let text = String::from_utf8_lossy(&m.payload).into_owned();
    assert!(text.contains(SHUTTING_DOWN), "{text}");
    assert!(read_message(c, &mut BytesMut::new()).await.is_err());
}

/// A scripted PostgreSQL for one connection that answers `BEGIN` and nothing else. Returns the tags of the messages
/// it got.
async fn stuck_server() -> (u16, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        read_startup(&mut s).await.unwrap();
        let mut out = BytesMut::new();
        write_message(&mut out, b'R', &0i32.to_be_bytes());
        out.extend_from_slice(&backend_key_data(1, &[0; 4]));
        out.extend_from_slice(&ready_for_query(b'I'));
        s.write_all(&out).await.unwrap();
        let (mut buf, mut tags) = (BytesMut::new(), String::new());
        while let Ok(m) = read_message(&mut s, &mut buf).await {
            tags.push(m.tag as char);
            if m.payload.starts_with(b"BEGIN") {
                let mut r = command_complete("BEGIN").to_vec();
                r.extend_from_slice(&ready_for_query(b'T'));
                s.write_all(&r).await.unwrap();
            }
        }
        tags
    });
    (port, server)
}
