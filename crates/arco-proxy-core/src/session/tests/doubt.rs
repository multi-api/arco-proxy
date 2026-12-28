//! The question about the settings of a session, asked of a scripted server at the end of a transaction in doubt.

use super::*;
use crate::cancel::SETTLE_TIMEOUT;
use crate::protocol::Startup;
use crate::session::statements::split_cstr;

/// How [`zone_server`] answers the question.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Answer {
    Truth,
    /// The truth, along with a notice, a notification and a parameter that changed meanwhile.
    Chatty,
    /// An error with this SQLSTATE.
    Error(&'static str),
    /// A row of one column.
    Malformed,
    /// The value of another parameter is missing.
    RowMissing,
    /// Nothing.
    Silence,
    /// Closes the connection.
    End,
}

struct ZoneServer {
    answer: Answer,
    /// The statements it ran, whatever the protocol, `question` and `cancel`.
    log: Mutex<Vec<String>>,
    /// Each question takes a permit before it is answered, and each cancel request before its connection is closed.
    questions: tokio::sync::Semaphore,
    cancels: tokio::sync::Semaphore,
    /// Connections opened from now on report nothing of `TimeZone`.
    silent: std::sync::atomic::AtomicBool,
}

impl ZoneServer {
    fn count(&self, what: &str) -> usize {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| *l == what)
            .count()
    }

    async fn logs(&self, what: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.count(what) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {what}: {:?}", self.log.lock().unwrap()));
    }
}

const DEFAULT_ZONE: &str = "UTC";

/// One session of [`zone_server`]: a transaction status and one parameter, `TimeZone`.
struct Zone {
    status: u8,
    now: String,
    /// At `BEGIN`, and at each savepoint since.
    saved: Vec<String>,
    /// As last reported.
    told: String,
    reports: bool,
}

impl Zone {
    /// Runs one statement: its reply, without ReadyForQuery.
    fn run(&mut self, sql: &str) -> BytesMut {
        let tag = if sql == "BEGIN" {
            self.status = b'T';
            self.saved = vec![self.now.clone()];
            "BEGIN"
        } else if sql == "SAVEPOINT s" {
            self.saved.push(self.now.clone());
            "SAVEPOINT"
        } else if sql == "ROLLBACK TO s" {
            self.now = self.saved.last().expect("a savepoint").clone();
            "ROLLBACK"
        } else if sql == "ROLLBACK" {
            self.status = b'I';
            self.now = self.saved.drain(..).next().expect("a transaction");
            "ROLLBACK"
        } else if sql == "COMMIT" {
            self.status = b'I';
            "COMMIT"
        } else if sql.starts_with("SET timezone") {
            self.now = sql.split('\'').nth(1).expect("a value").into();
            "SET"
        } else if sql.starts_with("RESET") {
            self.now = DEFAULT_ZONE.into();
            "RESET"
        } else if let Some(zone) = sql.strip_prefix("SELECT leaves ") {
            self.now = zone.into();
            "SELECT 1"
        } else if sql == "SELECT clears" {
            "DEALLOCATE ALL"
        } else {
            "SELECT 0"
        };
        command_complete(tag).into()
    }

    /// ReadyForQuery, after what changed.
    fn ready(&mut self, out: &mut BytesMut) {
        if self.reports && self.now != self.told {
            out.extend_from_slice(&parameter_status("TimeZone", &self.now));
            self.told.clone_from(&self.now);
        }
        out.extend_from_slice(&ready_for_query(self.status));
    }

    /// The rows for the names of the question.
    fn rows(&self, question: &str) -> Vec<Vec<Option<String>>> {
        let hex = |v: &str| v.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        let values = question.split_once("VALUES ").expect("VALUES").1;
        let names = values.split('\'').skip(1).step_by(2);
        // The collation and the rest have no quotes, up to the end.
        names
            .enumerate()
            .map(|(i, name)| {
                let (source, value) = match name {
                    "timezone" if self.now == DEFAULT_ZONE => (Some("default"), Some(&*self.now)),
                    "timezone" => (Some("session"), Some(&*self.now)),
                    "server_encoding" => (Some("default"), Some("UTF8")),
                    _ => (None, None),
                };
                vec![
                    Some(i.to_string()),
                    source.map(String::from),
                    value.map(|v| v.len().to_string()),
                    value.map(hex),
                    source.map(|_| "string".into()),
                    None,
                    None,
                    source.map(|s| if s == "default" { "t" } else { "f" }.into()),
                ]
            })
            .collect()
    }
}

fn data_row(row: &[Option<String>]) -> BytesMut {
    let mut p = (row.len() as i16).to_be_bytes().to_vec();
    for value in row {
        match value {
            Some(v) => {
                p.extend_from_slice(&(v.len() as i32).to_be_bytes());
                p.extend_from_slice(v.as_bytes());
            }
            None => p.extend_from_slice(&(-1i32).to_be_bytes()),
        }
    }
    let mut out = BytesMut::new();
    write_message(&mut out, b'D', &p);
    out
}

/// A scripted PostgreSQL that has one setting, for both protocols, savepoints included.
async fn zone_server(listener: TcpListener, server: Arc<ZoneServer>) {
    loop {
        let (mut s, _) = listener.accept().await.unwrap();
        let server = server.clone();
        tokio::spawn(async move {
            let log = |what: &str| server.log.lock().unwrap().push(what.to_string());
            if let Startup::Cancel { .. } = read_startup(&mut s).await.unwrap() {
                log("cancel");
                server.cancels.acquire().await.unwrap().forget();
                return;
            }
            let mut out = BytesMut::new();
            write_message(&mut out, b'R', &0i32.to_be_bytes());
            out.extend_from_slice(&parameter_status("server_version", "16.0"));
            let reports = !server.silent.load(std::sync::atomic::Ordering::Relaxed);
            if reports {
                out.extend_from_slice(&parameter_status("TimeZone", DEFAULT_ZONE));
            }
            out.extend_from_slice(&backend_key_data(1, &[0; 4]));
            out.extend_from_slice(&ready_for_query(b'I'));
            s.write_all(&out).await.unwrap();
            let mut zone = Zone {
                status: b'I',
                now: DEFAULT_ZONE.into(),
                saved: Vec::new(),
                told: DEFAULT_ZONE.into(),
                reports,
            };
            let mut statements: BTreeMap<String, String> = BTreeMap::new();
            let mut bound = String::new();
            let mut buf = BytesMut::new();
            let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
            while let Ok(m) = read_message(&mut s, &mut buf).await {
                let mut r = BytesMut::new();
                match m.tag {
                    b'Q' => {
                        let sql = text(split_cstr(&m.payload).unwrap().0);
                        if sql.starts_with("SELECT v.i") {
                            log("question");
                            server.questions.acquire().await.unwrap().forget();
                            match server.answer {
                                Answer::Silence => continue,
                                Answer::End => return,
                                Answer::Error(code) => {
                                    r.extend_from_slice(&error_response("ERROR", code, "no"));
                                }
                                Answer::Malformed => {
                                    r.extend_from_slice(&data_row(&[Some("0".into())]));
                                }
                                Answer::Truth | Answer::Chatty | Answer::RowMissing => {
                                    if server.answer == Answer::Chatty {
                                        write_message(&mut r, b'N', b"SNOTICE\0\0");
                                        write_message(&mut r, b'A', b"\0\0\0\x01c\0\0");
                                        r.extend_from_slice(&parameter_status("a", "1"));
                                    }
                                    let mut rows = zone.rows(&sql);
                                    if server.answer == Answer::RowMissing {
                                        rows.remove(0);
                                    }
                                    rows.iter()
                                        .for_each(|row| r.extend_from_slice(&data_row(row)));
                                    r.extend_from_slice(&command_complete("SELECT 2"));
                                }
                            }
                        } else {
                            log(&sql);
                            if sql == "SELECT dies" {
                                return;
                            }
                            r = zone.run(&sql);
                        }
                        zone.ready(&mut r);
                    }
                    b'P' => {
                        let (name, rest) = split_cstr(&m.payload).unwrap();
                        statements.insert(text(name), text(split_cstr(rest).unwrap().0));
                        write_message(&mut r, b'1', &[]);
                    }
                    b'B' => {
                        let (_, rest) = split_cstr(&m.payload).unwrap();
                        bound = statements[&text(split_cstr(rest).unwrap().0)].clone();
                        write_message(&mut r, b'2', &[]);
                    }
                    b'E' => {
                        log(&bound);
                        r = zone.run(&bound);
                    }
                    b'C' => write_message(&mut r, b'3', &[]),
                    b'S' => zone.ready(&mut r),
                    _ => {}
                }
                if s.write_all(&r).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// A proxy with one pool of size 1 on a [`zone_server`] that answers the first `questions` of them.
async fn zone_setup(
    answer: Answer,
    questions: usize,
) -> (Arc<Shared<UpstreamConnector>>, Arc<ZoneServer>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Arc::new(ZoneServer {
        answer,
        log: Mutex::default(),
        questions: tokio::sync::Semaphore::new(questions),
        cancels: tokio::sync::Semaphore::new(0),
        silent: false.into(),
    });
    tokio::spawn(zone_server(listener, server.clone()));
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    (Arc::new(shared.await.unwrap()), server)
}

/// What the client gets up to ReadyForQuery: the types, a parameter with its value, and the transaction status.
async fn told(c: &mut DuplexStream) -> String {
    let mut seen = String::new();
    loop {
        let m = recv(c).await;
        match m.tag {
            b'S' => {
                let text = String::from_utf8_lossy(&m.payload).into_owned();
                let (name, value) = text.trim_end_matches('\0').split_once('\0').unwrap();
                seen += &format!("[{name}={value}]");
            }
            tag => seen.push(tag as char),
        }
        if m.tag == b'Z' {
            seen.push(m.payload[0] as char);
            return seen;
        }
    }
}

async fn ask(c: &mut DuplexStream, sql: &str) -> String {
    send(c, b'Q', format!("{sql}\0").as_bytes()).await;
    told(c).await
}

/// `sql` in one batch, each from the unnamed statement, before a Sync.
fn batch(sql: &[&str]) -> BytesMut {
    let mut out = BytesMut::new();
    for sql in sql {
        write_message(&mut out, b'P', format!("\0{sql}\0\0\0").as_bytes());
        write_message(&mut out, b'B', &[0; 8]);
        write_message(&mut out, b'E', &[0; 5]);
    }
    write_message(&mut out, b'S', &[]);
    out
}

const TOKYO: &str = "SET timezone = 'Asia/Tokyo'";
const ROME: &str = "SET timezone = 'Europe/Rome'";

/// A transaction that has set the zone to Tokyo, with a savepoint it went back to: only the server knows what is left.
async fn open_doubt(c: &mut DuplexStream) {
    assert_eq!(ask(c, "BEGIN").await, "CZT");
    assert_eq!(ask(c, TOKYO).await, "C[TimeZone=Asia/Tokyo]ZT");
    assert_eq!(ask(c, "SAVEPOINT s").await, "CZT");
    assert_eq!(ask(c, ROME).await, "C[TimeZone=Europe/Rome]ZT");
    assert_eq!(ask(c, "ROLLBACK TO s").await, "C[TimeZone=Asia/Tokyo]ZT");
}

/// By a simple Query and in a batch: the client's ReadyForQuery waits for the answer, and nothing of the answer
/// reaches it. The reset comes after.
#[tokio::test]
async fn the_question_comes_before_the_ready_for_query() {
    for extended in [false, true] {
        let (shared, server) = zone_setup(Answer::Chatty, 0).await;
        let (mut c, _session) = logged_in(&shared).await;
        open_doubt(&mut c).await;
        let queries = pool_now(&shared).queries_total;
        assert_eq!(server.count("question"), 0);
        let expected = if extended {
            c.write_all(&batch(&["COMMIT"])).await.unwrap();
            "12CZI"
        } else {
            send(&mut c, b'Q', b"COMMIT\0").await;
            "CZI"
        };
        server.logs("question").await;
        let early = tokio::time::timeout(Duration::from_millis(50), recv(&mut c)).await;
        assert!(early.is_err(), "answered before the server: {early:?}");
        server.questions.add_permits(1);
        assert_eq!(told(&mut c).await, expected, "extended: {extended}");
        // What came along with the answer is told as after any change between two transactions.
        let next = ask(&mut c, "SELECT 1").await;
        assert_eq!(next, "[a=1]CZI", "the zone is kept");
        let log = server.log.lock().unwrap().clone();
        let from = log.iter().position(|l| l == "COMMIT").unwrap();
        assert_eq!(
            log[from..],
            [
                "COMMIT",
                "question",
                crate::session::params::RESET_SESSION,
                "SET timezone = E'Asia/Tokyo'",
                "SELECT 1"
            ]
        );
        let p = pool_now(&shared);
        assert_eq!(p.queries_total, queries + 2, "the client's");
        assert_eq!((p.transactions_total, p.server_lost_total), (2, 0));
        // In no doubt nothing is asked.
        assert_eq!(ask(&mut c, ROME).await, "C[TimeZone=Europe/Rome]ZI");
        assert_eq!(server.count("question"), 1);
    }
}

/// The transaction was answered, so its client gets no error, whatever becomes of the question. It has what it had before,
/// and hears of it.
#[tokio::test]
async fn a_question_that_fails_goes_back_to_the_record_before() {
    for (answer, kept) in [
        (Answer::Error("42501"), true),
        // As the client's own statement_timeout does.
        (Answer::Error("57014"), true),
        (Answer::Malformed, true),
        (Answer::RowMissing, true),
        (Answer::Silence, false),
        (Answer::End, false),
    ] {
        for before in [None, Some("Asia/Tokyo"), Some("Europe/Rome")] {
            let (shared, server) = zone_setup(answer, 1).await;
            let (mut c, _session) = logged_in(&shared).await;
            if let Some(zone) = before {
                ask(&mut c, &format!("SET timezone = '{zone}'")).await;
            }
            for sql in ["BEGIN", TOKYO, "SAVEPOINT s", ROME, "ROLLBACK TO s"] {
                ask(&mut c, sql).await;
            }
            send(&mut c, b'Q', b"COMMIT\0").await;
            server.logs("question").await;
            if answer == Answer::Silence {
                tokio::time::pause();
                tokio::time::advance(ROLLBACK_TIMEOUT).await;
                tokio::time::resume();
            }
            // In force is Tokyo.
            let zone = before.unwrap_or(DEFAULT_ZONE);
            let expected = match zone {
                "Asia/Tokyo" => "CZI".to_string(),
                zone => format!("C[TimeZone={zone}]ZI"),
            };
            assert_eq!(told(&mut c).await, expected, "{answer:?} {before:?}");
            assert_eq!(ask(&mut c, "SELECT 1").await, "CZI", "{answer:?}");
            let log = server.log.lock().unwrap().clone();
            let from = log.iter().position(|l| l == "question").unwrap() + 1;
            let reset = log[from..].iter().any(|l| l.starts_with("RESET SESSION"));
            assert_eq!(reset, kept, "{answer:?}: a new connection needs none");
            let replay = format!("SET timezone = '{zone}'");
            assert_eq!(log[from..].contains(&replay), before.is_some());
            assert_eq!(connections(&shared), 1);
            let lost = pool_now(&shared).server_lost_total;
            assert_eq!(lost, u64::from(!kept), "{answer:?}");
        }
    }
}

/// The server a client logged in to reported the parameter, and the one behind the pool now does not (`search_path`,
/// from PostgreSQL 18 to an older one). What a function of another client left there comes without a word, so the answer
/// of that connection is no authority on it, whatever the client has been told before.
#[tokio::test]
async fn what_the_connection_in_hand_does_not_report_is_not_taken_from_it() {
    let (shared, server) = zone_setup(Answer::Truth, 1).await;
    let (mut b, _session) = logged_in(&shared).await;
    assert_eq!(ask(&mut b, "SELECT 1").await, "CZI");
    let (mut other, _session) = logged_in(&shared).await;
    server
        .silent
        .store(true, std::sync::atomic::Ordering::Relaxed);
    send(&mut other, b'Q', b"SELECT dies\0").await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while pool_now(&shared).server_lost_total == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the connection is lost");

    let (mut a, _session) = logged_in(&shared).await;
    assert_eq!(ask(&mut a, "SELECT leaves Europe/Rome").await, "CZI");
    for (sql, reply) in [
        ("BEGIN", "CZT"),
        ("SAVEPOINT s", "CZT"),
        (TOKYO, "CZT"),
        ("ROLLBACK TO s", "CZT"),
        ("COMMIT", "CZI"),
        ("SELECT 1", "CZI"),
    ] {
        assert_eq!(ask(&mut b, sql).await, reply, "{sql}");
    }
    let log = server.log.lock().unwrap().clone();
    assert!(log.iter().any(|l| l == "question"), "{log:?}");
    let adopted = log.iter().any(|l| l.contains("E'Europe/Rome'"));
    assert!(!adopted, "{log:?}");
}

/// A cancel request that is on its way could hit the question.
#[tokio::test]
async fn a_cancel_under_way_is_waited_for() {
    for arrives in [true, false] {
        let (shared, server) = zone_setup(Answer::Truth, 1).await;
        let (mut c, _session) = connect(&shared);
        let proof = login_until_proof(&mut c).await;
        let messages = finish_login(&mut c, &proof).await.unwrap();
        let key = messages.iter().find(|m| m.tag == b'K').unwrap();
        let (pid, key) = key.payload.split_first_chunk::<4>().unwrap();
        open_doubt(&mut c).await;
        let (registry, key) = (shared.cancels.clone(), key.to_vec());
        let pid = i32::from_be_bytes(*pid);
        let cancel = tokio::spawn(async move { registry.cancel(pid, &key, 1).await });
        server.logs("cancel").await;
        send(&mut c, b'Q', b"COMMIT\0").await;
        server.logs("COMMIT").await;
        let early = tokio::time::timeout(Duration::from_millis(50), recv(&mut c)).await;
        assert!(early.is_err(), "{early:?}");
        assert_eq!(server.count("question"), 0);
        if arrives {
            server.cancels.add_permits(1);
            assert_eq!(told(&mut c).await, "CZI");
            assert_eq!(server.count("question"), 1);
            assert_eq!(ask(&mut c, "SELECT 1").await, "CZI");
            cancel.await.unwrap();
        } else {
            tokio::time::pause();
            tokio::time::advance(SETTLE_TIMEOUT).await;
            tokio::time::resume();
            // It may still land: nothing more runs on that connection.
            assert_eq!(told(&mut c).await, "C[TimeZone=UTC]ZI");
            assert_eq!(ask(&mut c, "SELECT 1").await, "CZI");
            let log = server.log.lock().unwrap().clone();
            assert_eq!(log[log.len() - 2..], ["COMMIT", "SELECT 1"]);
        }
    }
}

/// Only the reset is needed then, for the next client.
#[tokio::test]
async fn nobody_asks_for_a_client_that_left() {
    let (shared, server) = zone_setup(Answer::Truth, 1).await;
    let (mut c, session) = logged_in(&shared).await;
    open_doubt(&mut c).await;
    drop(c);
    let _ = session.await.unwrap();
    server.logs(crate::session::params::RESET_SESSION).await;
    let log = server.log.lock().unwrap().clone();
    assert_eq!(
        log[log.len() - 2..],
        ["ROLLBACK", crate::session::params::RESET_SESSION]
    );
    assert_eq!(server.count("question"), 0);
}

/// Two batches at once, of which the first leaves the doubt and the second ends the transaction. The client gets all of the
/// first before anything is asked.
#[tokio::test]
async fn no_question_while_replies_are_owed() {
    let (shared, server) = zone_setup(Answer::Truth, 0).await;
    let (mut c, _session) = logged_in(&shared).await;
    let mut both = batch(&["BEGIN", TOKYO, "SAVEPOINT s", ROME, "ROLLBACK TO s"]);
    both.extend_from_slice(&batch(&["COMMIT"]));
    c.write_all(&both).await.unwrap();
    let first = told(&mut c).await;
    assert_eq!(first, "12C12C12C12C12C[TimeZone=Asia/Tokyo]ZT");
    server.logs("question").await;
    server.questions.add_permits(10);
    assert_eq!(told(&mut c).await, "12CZI");
    assert_eq!(server.count("question"), 1);
    let log = server.log.lock().unwrap().clone();
    let at = |what: &str| log.iter().position(|l| l == what).unwrap();
    assert!(at("COMMIT") < at("question"), "{log:?}");
}

/// Its replies were not those of the batch, so what it would answer is not trusted, and it is closed anyway.
#[tokio::test]
async fn a_connection_about_to_be_closed_is_not_asked() {
    let (shared, server) = zone_setup(Answer::Truth, 1).await;
    let (mut c, _session) = logged_in(&shared).await;
    open_doubt(&mut c).await;
    let mut out = BytesMut::new();
    write_message(&mut out, b'P', b"\0SELECT clears\0\0\0");
    write_message(&mut out, b'B', &[0; 8]);
    write_message(&mut out, b'E', &[0; 5]);
    write_message(&mut out, b'P', b"n\0SELECT 2\0\0\0");
    write_message(&mut out, b'B', b"\0n\0\0\0\0\0\0\0");
    write_message(&mut out, b'E', &[0; 5]);
    write_message(&mut out, b'S', &[]);
    c.write_all(&out).await.unwrap();
    assert_eq!(told(&mut c).await, "12C12CZT");
    assert_eq!(ask(&mut c, "COMMIT").await, "C[TimeZone=UTC]ZI");
    assert_eq!(ask(&mut c, "SELECT 1").await, "CZI");
    let log = server.log.lock().unwrap().clone();
    assert_eq!(log[log.len() - 2..], ["COMMIT", "SELECT 1"]);
    assert_eq!(pool_now(&shared).server_lost_total, 1);
}
