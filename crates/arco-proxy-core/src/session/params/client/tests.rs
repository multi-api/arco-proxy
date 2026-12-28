use super::super::tests::{pairs, state};
use super::super::{MAX_PARAMS, startup_state};
use super::*;
use crate::session::statements::PathInForce;

fn cc(tag: &str) -> Message {
    let mut p = tag.as_bytes().to_vec();
    p.push(0);
    Message {
        tag: b'C',
        payload: p.into(),
    }
}

fn err() -> Message {
    Message {
        tag: b'E',
        payload: bytes::Bytes::from_static(b"SERROR\0C22012\0Mx\0\0"),
    }
}

fn rfq(status: u8) -> Message {
    Message {
        tag: b'Z',
        payload: vec![status].into(),
    }
}

fn timeout(v: &str) -> SetStmt {
    SetStmt::Set {
        name: "statement_timeout".into(),
        value: v.into(),
    }
}

/// What a connection does with a message of its server, of whose values `reported` is what it last said.
fn arrives(m: &Message, srv: &mut ServerSession, reported: &mut BTreeMap<String, String>) {
    if m.tag != b'S' {
        return;
    }
    let mut parts = m.payload.split(|b| *b == 0).map(std::str::from_utf8);
    match (parts.next().unwrap(), parts.next().unwrap()) {
        (Ok(name), Ok(value)) => {
            let before = reported.insert(name.into(), value.into());
            srv.reported(name.into(), before);
        }
        _ => srv.reported_unreadable(),
    }
}

/// The connection in hand reports what the client has been told of.
fn in_doubt(p: &SessionParams) -> bool {
    p.in_doubt(&p.told)
}

fn compared(p: &mut SessionParams, names: &[String]) {
    let reported = p.told.clone();
    p.compared(names, &reported);
}

/// Feeds a simple Query `sql` and its replies. As with the session, what is kept of a transaction goes at its end, unless
/// it is in doubt.
fn run(p: &mut SessionParams, server: &mut ServerSession, sql: &str, replies: &[Message]) {
    p.start_query(sql.as_bytes());
    for m in replies {
        p.on_query_reply(m, server);
    }
    let idle = |m: &Message| m.tag == b'Z' && m.payload[..] == b"I"[..];
    if replies.last().is_some_and(idle) && !in_doubt(p) {
        p.transaction_over();
    }
}

/// Only what stays changed after a transaction and was not tracked costs a reset.
#[test]
fn a_reported_change_nobody_tracked_marks_the_connection() {
    let status = |value: &str| Message {
        tag: b'S',
        payload: format!("TimeZone\0{value}\0").into_bytes().into(),
    };
    let mut p = SessionParams::new(ParamState::default());
    p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
    let mut srv = ServerSession::default();
    let mut reported = BTreeMap::from([("TimeZone".to_string(), "UTC".to_string())]);
    let mut step = |sql: &str, replies: &[Message]| {
        p.start_query(sql.as_bytes());
        for m in replies {
            arrives(m, &mut srv, &mut reported);
            p.on_query_reply(m, &mut srv);
            if m.tag == b'S' {
                p.relay_status(m, &mut BytesMut::new());
            }
        }
        if replies.last().unwrap().payload[..] == b"I"[..] {
            srv.compare(&reported);
        }
        let dirty = srv.is_dirty();
        srv.dirty = false;
        dirty
    };
    let (idle, open) = (rfq(b'I'), rfq(b'T'));
    // Tracked, whichever name the statement gives it.
    for (sql, tag, value) in [
        ("set timezone = 'Asia/Tokyo'", "SET", "Asia/Tokyo"),
        ("set time zone 'Europe/Rome'", "SET", "Europe/Rome"),
        ("reset timezone", "RESET", "UTC"),
        ("set TimeZone to 'Asia/Tokyo'", "SET", "Asia/Tokyo"),
        ("reset all", "RESET", "UTC"),
        ("set TimeZone to 'Asia/Tokyo'", "SET", "Asia/Tokyo"),
        ("discard all", "DISCARD ALL", "UTC"),
    ] {
        assert!(!step(sql, &[cc(tag), status(value), idle.clone()]), "{sql}");
    }
    // Undone by the end of the transaction.
    assert!(!step("begin", &[cc("BEGIN"), open.clone()]));
    let local = [cc("SET"), status("Asia/Tokyo"), open.clone()];
    assert!(!step("set local timezone = 'Asia/Tokyo'", &local));
    assert!(!step(
        "commit",
        &[cc("COMMIT"), status("UTC"), idle.clone()]
    ));
    // By a function, at once and in a block.
    let call = "select moves_the_time_zone()";
    assert!(step(
        call,
        &[cc("SELECT 1"), status("Asia/Tokyo"), idle.clone()]
    ));
    assert!(!step("begin", &[cc("BEGIN"), open.clone()]));
    assert!(!step(call, &[cc("SELECT 1"), status("UTC"), open]));
    assert!(step("commit", &[cc("COMMIT"), idle.clone()]));
    assert!(!step("select 1", &[cc("SELECT 1"), idle]));
}

/// The value a tracked statement gives is known only from a ReadyForQuery before which nothing else ran.
#[test]
fn a_tracked_statement_vouches_only_for_what_it_was_seen_to_give() {
    let status = |name: &str, value: &str| Message {
        tag: b'S',
        payload: format!("{name}\0{value}\0").into_bytes().into(),
    };
    let tz = |value: &str| status("TimeZone", value);
    // Each inner list ends with a ReadyForQuery; whether the connection is to be reset at the end.
    let dirty = |cycles: &[(&str, &[Message])]| {
        let mut p = SessionParams::new(ParamState::default());
        let login = pairs(&[("TimeZone", "UTC"), ("is_superuser", "off")]);
        p.told_at_login(&login);
        let mut reported = login.into_iter().collect();
        let mut srv = ServerSession::default();
        for (sql, replies) in cycles {
            p.start_query(sql.as_bytes());
            for m in *replies {
                arrives(m, &mut srv, &mut reported);
                p.on_query_reply(m, &mut srv);
                if m.tag == b'S' {
                    p.relay_status(m, &mut BytesMut::new());
                }
            }
        }
        srv.compare(&reported);
        assert!(p.held.is_empty() && srv.due.is_empty() && !p.mixed);
        srv.is_dirty()
    };
    let (idle, open) = (rfq(b'I'), rfq(b'T'));
    let begin: (&str, &[Message]) = ("begin", &[cc("BEGIN"), open.clone()]);
    let set: (&str, &[Message]) = (
        "set timezone = 'Asia/Tokyo'",
        &[cc("SET"), tz("Asia/Tokyo"), open.clone()],
    );
    let commit: (&str, &[Message]) = ("commit", &[cc("COMMIT"), idle.clone()]);
    let chain: (&str, &[Message]) = ("commit and chain", &[cc("COMMIT"), open.clone()]);

    assert!(!dirty(&[begin, set, commit]));
    assert!(!dirty(&[begin, set, chain, commit]));
    assert!(!dirty(&[
        begin,
        set,
        ("select 1", &[cc("SELECT 1"), open.clone()]),
        commit
    ]));
    // Undone, and reported so.
    let rollback: (&str, &[Message]) = ("rollback", &[cc("ROLLBACK"), tz("UTC"), idle.clone()]);
    assert!(!dirty(&[begin, set, rollback]));

    let call: (&str, &[Message]) = (
        "select f()",
        &[cc("SELECT 1"), tz("Europe/Rome"), open.clone()],
    );
    assert!(dirty(&[begin, set, call, commit]));
    assert!(dirty(&[begin, set, chain, call, commit]));
    // Set back by the client itself.
    assert!(!dirty(&[begin, call, set, commit]));
    // Along with something else, whether or not that changed it: a report, or none, does not tell.
    assert!(dirty(&[(
        set.0,
        &[cc("SET"), cc("SELECT 1"), idle.clone()]
    )]));
    // But one that is never reported leaves nothing to compare.
    let other = "set statement_timeout = 1";
    assert!(!dirty(&[(
        other,
        &[cc("SET"), cc("SELECT 1"), idle.clone()]
    )]));
    // `RESET ALL` does not reset who the user is.
    let user: (&str, &[Message]) = (
        "select f()",
        &[cc("SELECT 1"), status("is_superuser", "on"), open.clone()],
    );
    assert!(dirty(&[
        begin,
        user,
        ("reset all", &[cc("RESET"), open.clone()]),
        commit
    ]));
    assert!(dirty(&[(
        "discard all",
        &[
            cc("DISCARD ALL"),
            cc("SELECT 1"),
            tz("Europe/Rome"),
            idle.clone()
        ]
    )]));
    // A value that is not text.
    let bytes = Message {
        tag: b'S',
        payload: b"TimeZone\0\xff\0".to_vec().into(),
    };
    assert!(dirty(&[("select f()", &[cc("SELECT 1"), bytes, idle])]));
}

#[test]
fn changes_count_when_their_transaction_commits() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 1",
        &[cc("SET"), rfq(b'I')],
    );
    assert_eq!(p.client.get("statement_timeout"), Some("1"));
    assert_eq!(srv.state(), &p.client);

    // Held in a block until COMMIT.
    run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 2",
        &[cc("SET"), rfq(b'T')],
    );
    assert_eq!(p.client.get("statement_timeout"), Some("1"));
    run(&mut p, &mut srv, "COMMIT", &[cc("COMMIT"), rfq(b'I')]);
    assert_eq!(p.client.get("statement_timeout"), Some("2"));

    // Dropped on ROLLBACK, and on a COMMIT of a failed block (tag ROLLBACK).
    for end in ["ROLLBACK", "COMMIT"] {
        run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
        run(
            &mut p,
            &mut srv,
            "set statement_timeout = 3",
            &[cc("SET"), rfq(b'T')],
        );
        run(&mut p, &mut srv, "select 1/0", &[err(), rfq(b'E')]);
        run(&mut p, &mut srv, end, &[cc("ROLLBACK"), rfq(b'I')]);
        assert_eq!(p.client.get("statement_timeout"), Some("2"), "{end}");
    }
    assert_eq!(srv.state(), &p.client);
    assert!(!srv.is_dirty());

    // A SET whose text the proxy does not know is unreadable.
    p.on_batch_reply(&cc("SET"), &mut srv, &Replies::default());
    assert!(srv.is_dirty());
    p.on_query_reply(&rfq(b'I'), &mut srv);
    srv.clear();
    // An implicit transaction that fails after the SET undoes it.
    p.hold(Arc::new(timeout("4")));
    p.on_query_reply(&err(), &mut srv);
    p.on_query_reply(&rfq(b'I'), &mut srv);
    assert_eq!(p.client.get("statement_timeout"), Some("2"));

    // SET LOCAL is ignored; a multi-statement query is unreadable.
    run(
        &mut p,
        &mut srv,
        "set local statement_timeout = 5",
        &[cc("SET"), rfq(b'I')],
    );
    assert!(!srv.is_dirty());
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 6; select 1",
        &[cc("SET"), cc("SELECT 1"), rfq(b'I')],
    );
    assert!(srv.is_dirty());
    assert_eq!(p.client.get("statement_timeout"), Some("2"));
}

#[test]
fn search_path_is_the_effective_value() {
    let startup = state(&[("search_path", "E'app'")]);
    let mut p = SessionParams::new(startup);
    let mut srv = ServerSession::default();
    assert_eq!(
        p.search_path(None),
        PathInForce::Is("E'app'"),
        "from the startup packet"
    );
    p.replayed(&mut srv);
    run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
    run(
        &mut p,
        &mut srv,
        "set search_path = a",
        &[cc("SET"), rfq(b'T')],
    );
    assert_eq!(
        p.search_path(Some(&srv)),
        PathInForce::Is("a"),
        "held inside the transaction"
    );
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 1",
        &[cc("SET"), rfq(b'T')],
    );
    assert_eq!(
        p.search_path(Some(&srv)),
        PathInForce::Is("a"),
        "other settings do not count"
    );
    run(
        &mut p,
        &mut srv,
        "reset search_path",
        &[cc("RESET"), rfq(b'T')],
    );
    assert_eq!(
        p.search_path(Some(&srv)),
        PathInForce::Default,
        "the server's, up to the end of the transaction"
    );
    run(
        &mut p,
        &mut srv,
        "set search_path = b",
        &[cc("SET"), rfq(b'T')],
    );
    run(&mut p, &mut srv, "ROLLBACK", &[cc("ROLLBACK"), rfq(b'I')]);
    assert_eq!(
        p.search_path(None),
        PathInForce::Is("E'app'"),
        "rolled back"
    );
    run(
        &mut p,
        &mut srv,
        "set search_path = c",
        &[cc("SET"), rfq(b'I')],
    );
    assert_eq!(p.search_path(None), PathInForce::Is("c"), "committed");
    run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
    run(&mut p, &mut srv, "RESET ALL", &[cc("RESET"), rfq(b'T')]);
    assert_eq!(
        p.search_path(Some(&srv)),
        PathInForce::Default,
        "RESET ALL held"
    );
    // Its commit does not bring the value of the login back on this connection.
    let chain = [cc("COMMIT"), rfq(b'T')];
    run(&mut p, &mut srv, "COMMIT AND CHAIN", &chain);
    assert_eq!(p.search_path(Some(&srv)), PathInForce::Default);
    assert_eq!(p.search_path(None), PathInForce::Is("E'app'"));
    assert_eq!(
        SessionParams::new(ParamState::default()).search_path(None),
        PathInForce::Default
    );
}

/// From where the proxy lost sight of it up to the end of the transaction.
#[test]
fn a_path_is_known_again_after_the_transaction() {
    let unknown = |p: &SessionParams, srv: &ServerSession| {
        matches!(p.search_path(Some(srv)), PathInForce::Unknown(_))
    };
    let open = |tag: &str| [cc(tag), rfq(b'T')];
    // Each statement with its tag, and whether the path is unknown after it.
    let ways: [&[(&str, &str, bool)]; 7] = [
        &[
            ("set search_path = a", "SET", false),
            ("savepoint s", "SAVEPOINT", false),
            ("set search_path = b", "SET", false),
            ("rollback to s", "ROLLBACK", true),
            ("set search_path = c", "SET", true),
            ("commit and chain", "COMMIT", true),
        ],
        &[
            ("savepoint s", "SAVEPOINT", false),
            ("reset all", "RESET", false),
            ("rollback to s", "ROLLBACK", true),
        ],
        &[("set search_path = a -- c", "SET", true)],
        &[("select 1; set search_path = a", "SET", true)],
        &[
            ("set search_path = a", "SET", false),
            ("call p()", "CALL", true),
        ],
        // The path was not touched.
        &[
            ("savepoint s", "SAVEPOINT", false),
            ("set statement_timeout = 1", "SET", false),
            ("rollback to s", "ROLLBACK", false),
        ],
        &[
            ("set search_path = a", "SET", false),
            ("commit and chain", "COMMIT", false),
            ("rollback and chain", "ROLLBACK", false),
        ],
    ];
    for statements in ways {
        for (end, tag) in [("commit", "COMMIT"), ("rollback", "ROLLBACK")] {
            let mut p = SessionParams::new(ParamState::default());
            let mut srv = ServerSession::default();
            run(&mut p, &mut srv, "begin", &open("BEGIN"));
            for (sql, tag, want) in statements {
                run(&mut p, &mut srv, sql, &open(tag));
                assert_eq!(unknown(&p, &srv), *want, "{sql}");
                // It is closed along with the reset.
                assert!(!want || srv.is_dirty(), "{sql}");
            }
            if unknown(&p, &srv) {
                let twice = [p.search_path(Some(&srv)), p.search_path(Some(&srv))];
                assert_ne!(twice[0], twice[1], "it may have changed in between");
            }
            run(&mut p, &mut srv, end, &[cc(tag), rfq(b'I')]);
            // The session does it when the server was asked.
            p.transaction_over();
            assert!(!unknown(&p, &srv) && !matches!(p.search_path(None), PathInForce::Unknown(_)));
        }
    }
}

#[test]
fn rollback_after_a_savepoint_marks_dirty() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
    run(
        &mut p,
        &mut srv,
        "SAVEPOINT s",
        &[cc("SAVEPOINT"), rfq(b'T')],
    );
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 1",
        &[cc("SET"), rfq(b'T')],
    );
    run(
        &mut p,
        &mut srv,
        "ROLLBACK TO s",
        &[cc("ROLLBACK"), rfq(b'T')],
    );
    assert!(srv.is_dirty());
    run(
        &mut p,
        &mut srv,
        "set lock_timeout = 2",
        &[cc("SET"), rfq(b'T')],
    );
    run(&mut p, &mut srv, "COMMIT", &[cc("COMMIT"), rfq(b'I')]);
    assert_eq!(p.client.get("statement_timeout"), None);
    assert_eq!(p.client.get("lock_timeout"), Some("2"));
    // The next block starts without the savepoint.
    srv.clear();
    run(&mut p, &mut srv, "BEGIN", &[cc("BEGIN"), rfq(b'T')]);
    run(
        &mut p,
        &mut srv,
        "set lock_timeout = 3",
        &[cc("SET"), rfq(b'T')],
    );
    run(&mut p, &mut srv, "ROLLBACK", &[cc("ROLLBACK"), rfq(b'I')]);
    assert!(!srv.is_dirty());
}

#[test]
fn reset_returns_to_startup_values_and_discard_all_clears() {
    let startup = startup_state(&pairs(&[("application_name", "app")])).unwrap();
    let mut p = SessionParams::new(startup.clone());
    let mut srv = ServerSession::default();
    assert_eq!(
        p.diff_sql(&srv).as_deref(),
        Some("SET application_name = E'app'")
    );
    p.replayed(&mut srv);
    assert_eq!(p.diff_sql(&srv), None);
    run(
        &mut p,
        &mut srv,
        "set application_name = 'x'",
        &[cc("SET"), rfq(b'I')],
    );
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 1",
        &[cc("SET"), rfq(b'I')],
    );
    run(
        &mut p,
        &mut srv,
        "RESET application_name",
        &[cc("RESET"), rfq(b'I')],
    );
    assert_eq!(p.client.get("application_name"), Some("E'app'"));
    assert_eq!(srv.state().get("application_name"), None, "server default");
    run(&mut p, &mut srv, "RESET ALL", &[cc("RESET"), rfq(b'I')]);
    assert_eq!(p.client, startup);
    assert!(srv.state().is_empty());
    run(
        &mut p,
        &mut srv,
        "set statement_timeout = 1",
        &[cc("SET"), rfq(b'I')],
    );
    srv.mark_dirty();
    run(
        &mut p,
        &mut srv,
        "DISCARD ALL",
        &[cc("DISCARD ALL"), rfq(b'I')],
    );
    assert_eq!(p.client, startup);
    assert!(srv.state().is_empty() && !srv.is_dirty());
}

#[test]
fn limits_make_a_set_unreadable() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    for i in 0..MAX_PARAMS {
        run(
            &mut p,
            &mut srv,
            &format!("set x.p{i} = 1"),
            &[cc("SET"), rfq(b'I')],
        );
    }
    assert!(!srv.is_dirty());
    run(
        &mut p,
        &mut srv,
        "set x.one_more = 1",
        &[cc("SET"), rfq(b'I')],
    );
    assert!(srv.is_dirty());
    assert_eq!(p.client.len(), MAX_PARAMS);
    // Replacing a value keeps the count; a value too large does not fit.
    srv.clear();
    let big = format!("set x.p0 = '{}'", "v".repeat(MAX_PARAM_BYTES));
    run(&mut p, &mut srv, &big, &[cc("SET"), rfq(b'I')]);
    assert!(srv.is_dirty());
    assert_eq!(p.client.get("x.p0"), Some("1"));
}

#[test]
fn executes_are_tagged_from_the_parse_behind_their_portal() {
    use crate::session::extended::decode;
    use crate::session::statements::{ParseBody, StatementKey};
    let key = StatementKey::from_bytes([1; 32]);
    let msg = |tag: u8, payload: Vec<u8>| Message {
        tag,
        payload: payload.into(),
    };
    let parse = |name: &str, sql: &str| {
        let mut v = format!("{name}\0{sql}\0").into_bytes();
        v.extend_from_slice(&[0, 0]);
        msg(b'P', v)
    };
    let bind = |portal: &str, stmt: &str| {
        let mut v = format!("{portal}\0{stmt}\0").into_bytes();
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        msg(b'B', v)
    };
    let exec = |portal: &str| {
        let mut v = format!("{portal}\0").into_bytes();
        v.extend_from_slice(&[0, 0, 0, 0]);
        msg(b'E', v)
    };
    let mut statements = ClientStatements::new();
    let body = ParseBody::decode(
        &parse("old", "set lock_timeout = 1").payload,
        &key,
        PathInForce::Default,
    )
    .unwrap()
    .1;
    statements.insert(b"old", body);
    let reqs: Vec<Request> = [
        parse("", "set statement_timeout = 1"),
        bind("", ""),
        exec(""),
        parse("s1", "select 1"),
        bind("p", "s1"),
        bind("", "old"),
        exec("p"),
        exec(""),
        exec("nope"),
    ]
    .into_iter()
    .map(|m| decode(m, &key, PathInForce::Default).unwrap())
    .collect();
    let mut p = SessionParams::new(ParamState::default());
    let lock = SetStmt::Set {
        name: "lock_timeout".into(),
        value: "1".into(),
    };
    assert_eq!(
        p.tag_batch(&reqs, &statements, &mut ServerSession::default())
            .sets,
        [Some(timeout("1")), None, Some(lock), None].map(|s| s.map(Arc::new))
    );
    // The unnamed statement carries over to the next batch.
    let next: Vec<Request> = [bind("", ""), exec("")]
        .into_iter()
        .map(|m| decode(m, &key, PathInForce::Default).unwrap())
        .collect();
    assert_eq!(
        p.tag_batch(&next, &statements, &mut ServerSession::default())
            .sets,
        [Some(Arc::new(timeout("1")))]
    );
}

/// Whatever statements they come from: the reply slots hold them until the batch is answered, while the statements may
/// be refused or forgotten meanwhile.
#[test]
fn a_batch_keeps_no_more_of_its_sets_than_a_transaction() {
    use crate::session::extended::decode;
    use crate::session::statements::{ParseBody, StatementKey};
    let key = StatementKey::from_bytes([1; 32]);
    let message = |tag, parts: &[&[u8]]| Message {
        tag,
        payload: parts.concat().into(),
    };
    let parse =
        |name: &str, sql: &str| message(b'P', &[name.as_bytes(), b"\0", sql.as_bytes(), &[0; 3]]);
    let run = |name: &str| {
        [
            message(b'B', &[b"\0", name.as_bytes(), &[0; 7]]),
            message(b'E', &[&[0; 5]]),
        ]
    };
    let long = "v".repeat(MAX_PARAM_BYTES / 4);
    // How many of a batch are known: four values do not fit with their names.
    for (value, many, known) in [(&*long, 8, 3), ("v", MAX_HELD + 8, MAX_HELD)] {
        let sql = |i: usize| format!("set x.p{i} = '{value}'");
        let mut stored = ClientStatements::new();
        for i in 0..many {
            let name = format!("s{i}");
            let body =
                ParseBody::decode(&parse(&name, &sql(i)).payload, &key, PathInForce::Default);
            stored.insert(name.as_bytes(), body.unwrap().1);
        }
        let each = |f: &dyn Fn(usize) -> Vec<Message>| (0..many).flat_map(f).collect();
        let batches: [(&str, Vec<Message>); 4] = [
            (
                "unnamed",
                each(&|i| [&[parse("", &sql(i))], &run("")[..]].concat()),
            ),
            (
                "new",
                each(&|i| {
                    let name = format!("n{i}");
                    [&[parse(&name, &sql(i))], &run(&name)[..]].concat()
                }),
            ),
            (
                "a name in use",
                each(&|i| [&[parse("s0", &sql(i))], &run("s0")[..]].concat()),
            ),
            ("stored", each(&|i| run(&format!("s{i}")).to_vec())),
        ];
        for (kind, batch) in batches {
            let reqs: Vec<Request> = batch
                .into_iter()
                .map(|m| decode(m, &key, PathInForce::Default).unwrap())
                .collect();
            let mut p = SessionParams::new(ParamState::default());
            let sets = p
                .tag_batch(&reqs, &stored, &mut ServerSession::default())
                .sets;
            assert_eq!(sets.len(), many);
            let unknown = Some(Arc::new(SetStmt::TooMany));
            let first = sets.iter().take_while(|s| **s != unknown).count();
            assert_eq!(first, known, "{kind}");
            assert!(sets[first..].iter().all(|s| *s == unknown), "{kind}");
        }
    }
}

/// Runs `sql` in one extended-protocol batch that ends with Sync, each from the unnamed statement or, if `named`, one of
/// its own. The server answers all of them, reports `status` before ReadyForQuery, and is idle.
fn run_batch(
    p: &mut SessionParams,
    server: &mut ServerSession,
    named: bool,
    sql: &[String],
    status: &[Message],
) {
    use crate::session::extended::{Start, decode, plan};
    use crate::session::statements::{ServerStatements, StatementKey};
    let key = StatementKey::from_bytes([1; 32]);
    let message = |tag, parts: &[&[u8]]| Message {
        tag,
        payload: parts.concat().into(),
    };
    let mut reqs = Vec::new();
    for (i, sql) in sql.iter().enumerate() {
        let name = if named {
            format!("s{i}")
        } else {
            String::new()
        };
        let name = name.as_bytes();
        reqs.extend([
            message(b'P', &[name, b"\0", sql.as_bytes(), &[0; 3]]),
            message(b'B', &[b"\0", name, &[0; 7]]),
            message(b'E', &[&[0; 5]]),
        ]);
    }
    reqs.push(message(b'S', &[]));
    let reqs: Vec<Request> = reqs
        .into_iter()
        .map(|m| decode(m, &key, PathInForce::Default).unwrap())
        .collect();
    let mut client = ClientStatements::new();
    let mut prepared = ServerStatements::new(sql.len());
    let start = Start {
        failed_tx: false,
        key: &key,
        path: p.batch_path(&key, None),
        closes: false,
    };
    let tags = p.tag_batch(&reqs, &client, server);
    let mut plan = plan(&reqs, &mut client, &mut prepared, start, &tags, false);
    plan.tag_executes(tags.sets);
    let mut replies = Replies::default();
    replies.push(plan.slots);
    let mut answer = |m: Message| {
        p.on_batch_reply(&m, server, &replies);
        let out = &mut BytesMut::new();
        let event = replies.on_server(&m, false, out, &mut client, &mut prepared);
        assert!(event.is_ok());
    };
    for sql in sql {
        answer(message(b'1', &[]));
        answer(message(b'2', &[]));
        let first = sql.split(' ').next().unwrap();
        answer(cc(&first.to_uppercase()));
    }
    status.iter().cloned().for_each(&mut answer);
    answer(rfq(b'I'));
    assert!(replies.is_empty());
    if !in_doubt(p) {
        p.transaction_over();
    }
}

/// As with simple queries: not with the first of them, whose last word may have been a `RESET` that is not known.
#[test]
fn too_many_changes_in_a_batch_are_unknown() {
    let status = |value: &str| Message {
        tag: b'S',
        payload: format!("TimeZone\0{value}\0").into_bytes().into(),
    };
    let big = "v".repeat(MAX_PARAM_BYTES / 4);
    let many = (0..=MAX_HELD).map(|i| format!("set x.a = {i}"));
    let long = (0..5).map(|i| format!("set x.a = '{big}{i}'"));
    for named in [false, true] {
        for changes in [many.clone().collect::<Vec<_>>(), long.clone().collect()] {
            let mut p = SessionParams::new(state(&[("timezone", "E'UTC'")]));
            p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
            let mut srv = ServerSession::default();
            run_batch(&mut p, &mut srv, named, &["set x.a = 0".into()], &[]);
            assert!(!srv.is_dirty());
            let mut batch = vec!["set timezone = 'Asia/Tokyo'".to_string()];
            batch.extend(changes);
            batch.push("reset x.a".into());
            p.relay_status(&status("Asia/Tokyo"), &mut BytesMut::new());
            run_batch(&mut p, &mut srv, named, &batch, &[]);
            assert!(srv.is_dirty() && in_doubt(&p));
            p.unanswered();
            assert_eq!(p.client.get("x.a"), Some("0"), "named: {named}");
            assert_eq!(p.client.get("timezone"), Some("E'UTC'"));
            let mut told = BytesMut::new();
            p.tell_restored(&mut told);
            assert_eq!(told, parameter_status("TimeZone", "UTC"));
            // The next transaction starts afresh.
            srv.clear();
            run_batch(&mut p, &mut srv, named, &["set x.a = 5".into()], &[]);
            assert!(!srv.is_dirty());
            assert_eq!(p.client.get("x.a"), Some("5"));
        }
    }
}

/// Of a transaction before the one that has too many, everything counts.
#[test]
fn too_many_changes_in_a_batch_leave_what_was_committed_before() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    let mut batch = ["begin", "set x.a = 1", "commit", "begin"]
        .map(String::from)
        .to_vec();
    batch.extend((0..=MAX_HELD).map(|_| "set x.a = 2".to_string()));
    batch.push("commit".into());
    run_batch(&mut p, &mut srv, false, &batch, &[]);
    assert!(srv.is_dirty());
    assert_eq!(p.client.get("x.a"), Some("1"));
}

/// `SET LOCAL` leaves nothing to hold, so it takes no room from what does.
#[test]
fn many_local_changes_in_a_batch_cost_nothing() {
    for named in [false, true] {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        let mut batch = vec!["begin".to_string()];
        for i in 0..1100 {
            batch.push(format!("set local x.tenant = {i}"));
            batch.push(format!("insert into t values ({i})"));
        }
        batch.extend(["set x.a = 'v'", "commit"].map(String::from));
        run_batch(&mut p, &mut srv, named, &batch, &[]);
        assert!(!srv.is_dirty(), "named: {named}");
        assert_eq!(p.client.get("x.a"), Some("'v'"));
    }
}

/// PostgreSQL cuts the names of portals, so a long one can be another name of a short one.
#[test]
fn a_portal_with_a_long_name_is_not_known() {
    use crate::session::extended::decode;
    use crate::session::statements::StatementKey;
    let key = StatementKey::from_bytes([1; 32]);
    let message = |tag, parts: &[&[u8]]| Message {
        tag,
        payload: parts.concat().into(),
    };
    let bind = |portal: &str, stmt: &str| {
        message(b'B', &[portal.as_bytes(), b"\0", stmt.as_bytes(), &[0; 7]])
    };
    let parse = |sql: &str| message(b'P', &[b"\0", sql.as_bytes(), &[0; 3]]);
    let exec = |portal: &str| message(b'E', &[portal.as_bytes(), &[0; 5]]);
    let close = |portal: &str| message(b'C', &[b"P", portal.as_bytes(), b"\0"]);
    let (cut, long) = ("p".repeat(63), "p".repeat(64));
    let mut p = SessionParams::new(ParamState::default());
    let mut tag = |messages: Vec<Message>| {
        let reqs: Vec<Request> = messages
            .into_iter()
            .map(|m| decode(m, &key, PathInForce::Default).unwrap())
            .collect();
        p.tag_batch(
            &reqs,
            &ClientStatements::new(),
            &mut ServerSession::default(),
        )
        .sets
    };
    let set = Some(Arc::new(timeout("1")));
    let batch = vec![
        parse("set statement_timeout = 1"),
        bind(&cut, ""),
        exec(&cut),
        exec(&long),
    ];
    assert_eq!(tag(batch), [set, None]);
    let batch = vec![
        close(&long),
        parse("set lock_timeout = 1"),
        bind(&long, ""),
        exec(&cut),
        exec(&long),
    ];
    assert_eq!(tag(batch), [None, None]);
}

/// The client goes on with what it had, not with some of what the transaction set, and hears of it.
#[test]
fn too_many_changes_in_a_transaction_are_unknown() {
    let status = |value: &str| Message {
        tag: b'S',
        payload: format!("TimeZone\0{value}\0").into_bytes().into(),
    };
    let big = "v".repeat(MAX_PARAM_BYTES / 2);
    let changes = [
        vec![format!("set x.a = '{big}'"), format!("set x.b = '{big}'")],
        (0..=MAX_HELD).map(|_| "set x.a = 1".to_string()).collect(),
    ];
    for changes in changes {
        let mut p = SessionParams::new(state(&[("timezone", "E'UTC'")]));
        p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
        let mut srv = ServerSession::default();
        run(&mut p, &mut srv, "set x.a = 0", &[cc("SET"), rfq(b'I')]);
        run(&mut p, &mut srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
        run(
            &mut p,
            &mut srv,
            "set timezone = 'Asia/Tokyo'",
            &[cc("SET")],
        );
        p.relay_status(&status("Asia/Tokyo"), &mut BytesMut::new());
        p.on_query_reply(&rfq(b'T'), &mut srv);
        for sql in &changes {
            run(&mut p, &mut srv, sql, &[cc("SET"), rfq(b'T')]);
        }
        assert!(p.held_bytes <= 2 * MAX_PARAM_BYTES && p.held.len() <= MAX_HELD);
        run(&mut p, &mut srv, "commit", &[cc("COMMIT"), rfq(b'I')]);
        assert!(srv.is_dirty() && in_doubt(&p));
        p.unanswered();
        assert_eq!(p.client.get("x.a"), Some("0"));
        assert_eq!(p.client.get("timezone"), Some("E'UTC'"));
        let mut told = BytesMut::new();
        p.tell_restored(&mut told);
        assert_eq!(told, parameter_status("TimeZone", "UTC"));
        // The next transaction starts afresh.
        srv.clear();
        run(&mut p, &mut srv, "set x.a = 5", &[cc("SET"), rfq(b'I')]);
        assert!(!srv.is_dirty());
        assert_eq!(p.client.get("x.a"), Some("5"));
    }
}

/// The value of a parameter can be as long as a message. It is not kept with what the client was told.
#[test]
fn a_very_long_reported_value_is_told_and_not_kept() {
    let long = "a".repeat(MAX_PARAM_BYTES + 1);
    let mut p = SessionParams::new(ParamState::default());
    p.told_at_login(&pairs(&[("search_path", "x")]));
    let msg = Message {
        tag: b'S',
        payload: format!("search_path\0{long}\0").into_bytes().into(),
    };
    let mut out = BytesMut::new();
    p.relay_status(&msg, &mut out);
    let reported = BTreeMap::from([("search_path".to_string(), long.clone())]);
    p.report_differences(&reported, &mut out);
    let once = parameter_status("search_path", &long);
    assert!(out == [&once[..], &once[..]].concat());
    assert!(p.told.is_empty());
    out.clear();
    let reported = BTreeMap::from([("search_path".to_string(), "x".to_string())]);
    p.report_differences(&reported, &mut out);
    assert_eq!(out, parameter_status("search_path", "x"));
}

#[test]
fn client_is_told_only_what_differs() {
    let status = |name: &str, value: &str| {
        let framed = parameter_status(name, value);
        Message {
            tag: b'S',
            payload: framed.slice(5..),
        }
    };
    let names = |out: &BytesMut| {
        let mut v = Vec::new();
        let mut rest = &out[..];
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            let (name, tail) = split_cstr(&rest[5..1 + len]).unwrap();
            let (value, _) = split_cstr(tail).unwrap();
            v.push(format!(
                "{}={}",
                String::from_utf8_lossy(name),
                String::from_utf8_lossy(value)
            ));
            rest = &rest[1 + len..];
        }
        v
    };
    let mut p = SessionParams::new(ParamState::default());
    p.told_at_login(&pairs(&[("DateStyle", "ISO, MDY"), ("TimeZone", "UTC")]));
    let mut out = BytesMut::new();
    // The same value is not sent again; a different one is, once.
    p.relay_status(&status("DateStyle", "ISO, MDY"), &mut out);
    p.relay_status(&status("DateStyle", "German, DMY"), &mut out);
    p.relay_status(&status("DateStyle", "German, DMY"), &mut out);
    assert_eq!(names(&out), vec!["DateStyle=German, DMY"]);
    out.clear();
    // A connection that differs from what the client was told, in values the replay did not touch.
    let reported: BTreeMap<String, String> = pairs(&[
        ("DateStyle", "German, DMY"),
        ("TimeZone", "Asia/Tokyo"),
        ("application_name", "x"),
    ])
    .into_iter()
    .collect();
    p.report_differences(&reported, &mut out);
    assert_eq!(
        names(&out),
        vec!["TimeZone=Asia/Tokyo", "application_name=x"]
    );
    out.clear();
    p.report_differences(&reported, &mut out);
    assert!(out.is_empty(), "nothing new");
}

/// `Bind`s `portal` to the statement `stmt`.
fn bind_of(portal: &str, stmt: &str) -> Message {
    let mut v = format!("{portal}\0{stmt}\0").into_bytes();
    v.extend_from_slice(&[0; 6]);
    Message {
        tag: b'B',
        payload: v.into(),
    }
}

fn parse_of(name: &str, sql: &str) -> Message {
    let mut v = format!("{name}\0{sql}\0").into_bytes();
    v.extend_from_slice(&[0; 2]);
    Message {
        tag: b'P',
        payload: v.into(),
    }
}

/// Tags a batch of a client that has no statements from before.
fn tag(p: &mut SessionParams, messages: Vec<Message>) {
    use crate::session::extended::decode;
    use crate::session::statements::StatementKey;
    let key = StatementKey::from_bytes([1; 32]);
    let reqs: Vec<Request> = messages
        .into_iter()
        .map(|m| decode(m, &key, PathInForce::Default).unwrap())
        .collect();
    p.tag_batch(
        &reqs,
        &ClientStatements::new(),
        &mut ServerSession::default(),
    );
}

fn asked(p: &SessionParams) -> Vec<String> {
    let names = p.names_in_question(&p.told).expect("within the bounds");
    names.into_iter().collect()
}

#[test]
fn names_are_collected_when_bound() {
    let mut p = SessionParams::new(ParamState::default());
    let mut batch = vec![
        parse_of("a", "set statement_timeout = 1"),
        parse_of("b", "reset lock_timeout"),
        parse_of("c", "set TimeZone = 'UTC'"),
        // Names nothing to ask about.
        parse_of("d", "set local x.local = 1"),
        parse_of("e", "reset all"),
        parse_of("f", "select 1"),
        // The same parameter as `c`.
        parse_of("", "set time zone 'UTC'"),
        bind_of("unnamed", ""),
    ];
    // Many more portals than are remembered.
    batch.extend((0..2000).map(|i| bind_of(&format!("p{i}"), ["a", "b", "c"][i % 3])));
    batch.extend(["d", "e", "f"].map(|s| bind_of(s, s)));
    tag(&mut p, batch);
    assert_eq!(asked(&p), ["lock_timeout", "statement_timeout", "timezone"]);
    assert_eq!(
        p.touched.bytes,
        "lock_timeoutstatement_timeouttimezone".len()
    );
}

#[test]
fn a_statement_bound_but_not_run_counts() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    tag(
        &mut p,
        vec![parse_of("", "set x.a = 1"), bind_of("portal", "")],
    );
    assert_eq!(asked(&p), ["x.a"]);
    // Also when the batch fails before it could run.
    p.on_reply(&err(), &mut srv, None, Act::Other);
    p.on_reply(&rfq(b'E'), &mut srv, None, Act::Other);
    assert_eq!(asked(&p), ["x.a"]);
}

#[test]
fn a_simple_set_counts() {
    let mut p = SessionParams::new(ParamState::default());
    for sql in [
        "set x.a = 1",
        "RESET X.B",
        "set TimeZone = 'UTC'",
        "set local x.local = 1",
        "reset all",
        "select 1",
    ] {
        p.start_query(sql.as_bytes());
    }
    assert_eq!(asked(&p), ["timezone", "x.a", "x.b"]);
}

#[test]
fn past_the_bound_there_is_no_answer() {
    // One name too many, and one byte too many.
    let many: Vec<String> = (0..=MAX_PARAMS).map(|i| format!("x.p{i}")).collect();
    let long: Vec<String> = (0..=MAX_PARAM_BYTES / 1000)
        .map(|i| format!("x.n{i:0>997}"))
        .collect();
    for names in [many, long] {
        let mut p = SessionParams::new(ParamState::default());
        let (last, within) = names.split_last().unwrap();
        for name in within {
            p.start_query(format!("reset {name}").as_bytes());
        }
        assert_eq!(asked(&p).len(), within.len());
        assert!(p.touched.bytes <= MAX_PARAM_BYTES);
        // One that is there already takes no room.
        p.start_query(format!("reset {}", within[0]).as_bytes());
        assert!(!p.touched.over);
        p.start_query(format!("reset {last}").as_bytes());
        assert_eq!(p.names_in_question(&p.told), None);
        // It stays so, and nothing more is kept.
        for name in &names {
            p.start_query(format!("reset {name}").as_bytes());
        }
        assert!(p.touched.over && p.touched.names.is_empty() && p.touched.bytes == 0);
        assert_eq!(p.names_in_question(&p.told), None);
    }
    // The records count too, where they are asked about.
    let mut p = SessionParams::new(state(&[("x.login", "1")]));
    p.start_query(b"reset all");
    for i in 0..MAX_PARAMS {
        p.start_query(format!("reset x.p{i}").as_bytes());
    }
    assert!(!p.touched.over);
    assert_eq!(p.names_in_question(&p.told), None);
}

/// Nothing can come of the answer about a name in the record that nobody touched and PostgreSQL does not report.
#[test]
fn a_name_not_touched_is_asked_about_if_it_is_reported() {
    let mut p = SessionParams::new(state(&[("timezone", "E'UTC'"), ("x.login", "1")]));
    p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
    p.start_query(b"set x.a = 1");
    assert_eq!(asked(&p), ["timezone", "x.a"]);
    p.start_query(b"reset all");
    assert_eq!(asked(&p), ["timezone", "x.a", "x.login"]);
    p.transaction_over();
    assert_eq!(asked(&p), ["timezone"]);
}

/// By the connection in hand, whatever the client was told of by another one.
#[test]
fn a_name_that_only_a_former_server_reported_is_not_reported() {
    let row = |i: &str, source: Option<&str>, value: &str| {
        let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
        let text = |s: &str| Some(Bytes::from(s.to_string()));
        let length = value.len().to_string();
        let source = source.and_then(text);
        vec![
            text(i),
            source,
            text(&length),
            text(&hex),
            None,
            None,
            None,
            None,
        ]
    };
    let mut p = SessionParams::new(state(&[("search_path", "a")]));
    p.told_at_login(&pairs(&[("search_path", "a"), ("TimeZone", "UTC")]));
    let newer = p.told.clone();
    let older = BTreeMap::from([("TimeZone".to_string(), "UTC".to_string())]);
    p.start_query(b"set x.a = 1");
    let names = |p: &SessionParams, reported| p.names_in_question(reported).unwrap();
    assert!(names(&p, &newer).contains("search_path"));
    assert!(!names(&p, &older).contains("search_path"));
    p.start_query(b"set search_path = b");
    p.doubt = true;
    let asked = names(&p, &older);
    let rows = vec![
        row("0", Some("session"), "tenant_a"),
        row("1", None, ""),
        row("2", Some("default"), "UTF8"),
    ];
    let of = |reported| p.record_of(&asked, rows.clone(), reported).unwrap();
    assert_eq!(of(&newer).get("search_path"), Some("E'tenant_a'"));
    assert_eq!(of(&older).get("search_path"), Some("a"));
}

/// What hides a `RESET` counts from the last one on, in the order in which they ran, but for what a `ROLLBACK` undid.
#[test]
fn a_reset_is_hidden_by_what_ran_after_it() {
    for (steps, masked) in [
        (
            &[
                ("reset timezone", "RESET"),
                ("set local timezone = 'x'", "SET"),
            ][..],
            true,
        ),
        (&[("reset all", "RESET"), ("select f()", "SELECT 1")], true),
        (&[("discard all", "DISCARD ALL"), ("do $$ $$", "DO")], true),
        (
            &[
                ("reset timezone", "RESET"),
                ("savepoint s", "SAVEPOINT"),
                ("release s", "RELEASE"),
            ],
            false,
        ),
        (
            &[("select f()", "SELECT 1"), ("reset timezone", "RESET")],
            false,
        ),
        (
            &[
                ("reset all", "RESET"),
                ("select f()", "SELECT 1"),
                ("set timezone = 'utc'", "SET"),
            ],
            false,
        ),
        (
            &[
                ("reset all", "RESET"),
                ("select f()", "SELECT 1"),
                ("reset timezone", "RESET"),
            ],
            false,
        ),
        (
            &[("reset timezone", "RESET"), ("show timezone", "SHOW")],
            false,
        ),
        (
            &[
                ("savepoint s", "SAVEPOINT"),
                ("reset all", "RESET"),
                ("select f()", "SELECT 1"),
                ("rollback to s", "ROLLBACK"),
                ("select f()", "SELECT 1"),
            ],
            false,
        ),
        (
            &[
                ("reset timezone", "RESET"),
                ("set local timezone = 'x'", "SET"),
                ("savepoint s", "SAVEPOINT"),
                ("set timezone = 'utc'", "SET"),
                ("rollback to s", "ROLLBACK"),
            ],
            true,
        ),
        (
            &[
                ("reset all", "RESET"),
                ("rollback", "ROLLBACK"),
                ("select f()", "SELECT 1"),
            ],
            false,
        ),
        // It may be a `SET LOCAL`: several statements in one query are not read.
        (
            &[
                ("reset timezone", "RESET"),
                ("set local timezone = 'x'; set local timezone = 'y'", "SET"),
            ],
            true,
        ),
        // The whole transaction, whatever savepoint there was.
        (
            &[
                ("reset timezone", "RESET"),
                ("select f()", "SELECT 1"),
                ("savepoint s", "SAVEPOINT"),
                ("rollback", "ROLLBACK"),
            ],
            false,
        ),
        (
            &[
                ("reset all", "RESET"),
                ("select f()", "SELECT 1"),
                ("savepoint s", "SAVEPOINT"),
                ("abort and chain", "ROLLBACK"),
                ("select f()", "SELECT 1"),
            ],
            false,
        ),
        // A COMMIT of a failed block.
        (
            &[
                ("reset all", "RESET"),
                ("select f()", "SELECT 1"),
                ("savepoint s", "SAVEPOINT"),
                ("commit", "ROLLBACK"),
            ],
            false,
        ),
        // But not what was committed before it.
        (
            &[
                ("reset all", "RESET"),
                ("select f()", "SELECT 1"),
                ("commit and chain", "COMMIT"),
                ("set timezone = 'utc'", "SET"),
                ("savepoint s", "SAVEPOINT"),
                ("rollback", "ROLLBACK"),
            ],
            true,
        ),
    ] {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        run(&mut p, &mut srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
        for (sql, tag) in steps {
            run(&mut p, &mut srv, sql, &[cc(tag), rfq(b'T')]);
        }
        assert_eq!(p.touched.reset_masked("timezone"), masked, "{steps:?}");
        // The same in one batch, where all of them are bound before the first runs.
        let mut p = SessionParams::new(ParamState::default());
        for (sql, _) in steps {
            if let Some(stmt) = classify_bytes(sql.as_bytes()) {
                p.touched.add(&stmt);
            }
        }
        for (sql, tag) in steps {
            let stmt = classify_bytes(sql.as_bytes()).map(Arc::new);
            p.on_reply(&cc(tag), &mut srv, stmt, Act::of(sql.as_bytes()));
        }
        assert_eq!(
            p.touched.reset_masked("timezone"),
            masked,
            "batch {steps:?}"
        );
    }
}

/// Which ROLLBACK it was cannot always be read: then it was one of the whole transaction if there is none afterwards, unless
/// something was committed meanwhile.
#[test]
fn a_rollback_that_was_not_read_is_told_by_the_status() {
    for (tags, status, masked) in [
        (&["ROLLBACK"][..], b'I', false),
        (&["ROLLBACK", "SELECT 1"], b'I', false),
        (&["ROLLBACK"], b'T', true),
        (&["ROLLBACK", "COMMIT"], b'I', true),
    ] {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        for (sql, tag) in [
            ("begin", "BEGIN"),
            ("reset x.a", "RESET"),
            ("select f()", "SELECT 1"),
            ("savepoint s", "SAVEPOINT"),
        ] {
            run(&mut p, &mut srv, sql, &[cc(tag), rfq(b'T')]);
        }
        for tag in tags {
            p.on_reply(&cc(tag), &mut srv, None, Act::Other);
        }
        p.on_reply(&rfq(status), &mut srv, None, Act::Other);
        assert_eq!(p.touched.reset_masked("x.a"), masked, "{tags:?}");
    }
}

/// An error in an implicit transaction undoes it without a word of a ROLLBACK.
#[test]
fn a_reset_in_a_batch_that_failed_is_undone() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    let reset = Arc::new(classify_bytes(b"reset x.a").unwrap());
    p.touched.add(&reset);
    p.on_reply(&cc("RESET"), &mut srv, Some(reset), Act::Other);
    assert!(p.touched.reset_last("x.a"));
    p.doubt = true;
    p.on_reply(&err(), &mut srv, None, Act::Other);
    p.on_reply(&rfq(b'I'), &mut srv, None, Act::Other);
    assert!(!p.touched.reset_last("x.a"));
}

/// The values have bounds of their own: past them a name is still asked about.
#[test]
fn the_values_of_a_transaction_are_bounded() {
    let many: Vec<String> = (0..=MAX_PARAMS).map(|i| format!("set x.a = {i}")).collect();
    let long: Vec<String> = (0..=MAX_PARAM_BYTES / 1000)
        .map(|i| format!("set x.a = 'v{i:0>997}'"))
        .collect();
    for sql in [many, long] {
        let mut p = SessionParams::new(ParamState::default());
        let (last, within) = sql.split_last().unwrap();
        for sql in within {
            // Twice the same is one.
            p.start_query(sql.as_bytes());
            p.start_query(sql.as_bytes());
        }
        assert!(!p.touched.values_over);
        assert_eq!(p.touched.names["x.a"].values.len(), within.len());
        assert!(p.touched.value_bytes <= MAX_PARAM_BYTES);
        p.start_query(last.as_bytes());
        p.start_query(within[0].as_bytes());
        assert!(p.touched.values_over && p.touched.names["x.a"].values.is_empty());
        assert_eq!(asked(&p), ["x.a"]);
    }
}

#[test]
fn names_end_with_the_transaction() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    let open = |p: &mut SessionParams, srv: &mut ServerSession| {
        run(p, srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
        run(p, srv, "set local x.l = 1", &[cc("SET"), rfq(b'T')]);
        run(p, srv, "set x.a = 1", &[cc("SET"), rfq(b'T')]);
        assert_eq!(asked(p), ["x.a"]);
    };
    open(&mut p, &mut srv);
    run(&mut p, &mut srv, "rollback", &[cc("ROLLBACK"), rfq(b'I')]);
    assert!(asked(&p).is_empty());
    open(&mut p, &mut srv);
    // A failed block goes on, and so does a chain.
    run(&mut p, &mut srv, "select 1/0", &[err(), rfq(b'E')]);
    run(
        &mut p,
        &mut srv,
        "rollback and chain",
        &[cc("ROLLBACK"), rfq(b'T')],
    );
    assert_eq!(asked(&p), ["x.a"]);
    run(&mut p, &mut srv, "rollback", &[cc("ROLLBACK"), rfq(b'I')]);
    assert!(asked(&p).is_empty());
    // With the connection.
    open(&mut p, &mut srv);
    p.forget_transaction();
    assert!(asked(&p).is_empty());
    // And past the bound.
    for i in 0..=MAX_PARAMS {
        p.start_query(format!("reset x.p{i}").as_bytes());
    }
    assert_eq!(p.names_in_question(&p.told), None);
    run(&mut p, &mut srv, "select 1", &[cc("SELECT 1"), rfq(b'I')]);
    assert!(asked(&p).is_empty());
}

#[test]
fn the_record_before_is_kept_until_the_end() {
    let login = state(&[("x.login", "1")]);
    let mut p = SessionParams::new(login.clone());
    // As if PostgreSQL reported them.
    p.told_at_login(&pairs(&[("x.A", "0"), ("x.b", "0"), ("x.login", "1")]));
    let mut srv = ServerSession::default();
    run(&mut p, &mut srv, "set x.a = 1", &[cc("SET"), rfq(b'I')]);
    assert!(p.before.is_none(), "the transaction is over");
    let before = p.client.clone();

    run(&mut p, &mut srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
    run(&mut p, &mut srv, "set x.a = 2", &[cc("SET"), rfq(b'T')]);
    assert!(p.before.is_none(), "nothing changed yet");
    let chain = [cc("COMMIT"), rfq(b'T')];
    run(&mut p, &mut srv, "commit and chain", &chain);
    assert_eq!(p.before.as_ref(), Some(&before));
    run(&mut p, &mut srv, "reset x.a", &[cc("RESET"), rfq(b'T')]);
    run(&mut p, &mut srv, "commit and chain", &chain);
    assert_eq!(p.before.as_ref(), Some(&before), "from the first change");
    assert_eq!(p.client, login);
    // In neither the record nor the names of what ran since, but in the record before.
    p.touched = Default::default();
    assert_eq!(asked(&p), ["x.a", "x.login"]);
    run(&mut p, &mut srv, "commit", &[cc("COMMIT"), rfq(b'I')]);
    assert!(p.before.is_none());

    // `DISCARD ALL` counts at once.
    run(&mut p, &mut srv, "set x.b = 1", &[cc("SET"), rfq(b'I')]);
    run(&mut p, &mut srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
    run(&mut p, &mut srv, "reset x.b", &[cc("RESET"), rfq(b'T')]);
    run(&mut p, &mut srv, "commit and chain", &chain);
    assert!(p.before.is_some());
    run(&mut p, &mut srv, "discard all", &[cc("DISCARD ALL")]);
    assert!(p.before.is_none(), "that does not come back");
    assert_eq!(asked(&p), ["x.b", "x.login"], "it was sent");
    p.forget_transaction();
    assert_eq!(asked(&p), ["x.login"]);
}

/// Every place where the proxy loses track is one where the server is asked, and no other is.
#[test]
fn what_is_in_doubt() {
    let (idle, open) = (rfq(b'I'), rfq(b'T'));
    let long = format!("set x.long = '{}'", "v".repeat(MAX_PARAM_BYTES - 4));
    // Each statement with the tags of its replies, up to a ReadyForQuery.
    type Step<'a> = (&'a str, &'a [&'a str]);
    let begin: Step = ("begin", &["BEGIN"]);
    let set: Step = ("set x.a = 1", &["SET"]);
    let savepoint: Step = ("savepoint s", &["SAVEPOINT"]);
    let back: Step = ("rollback to s", &["ROLLBACK"]);
    let call: Step = ("call p()", &["CALL"]);
    let unread: Step = ("/* c */ set x.b = 1", &["SET"]);
    let commit: Step = ("commit", &["COMMIT"]);
    let rollback: Step = ("rollback", &["ROLLBACK"]);
    let cases: [(&str, &[Step], bool); 13] = [
        ("commit", &[begin, set, commit], false),
        ("rollback", &[begin, set, rollback], false),
        (
            "released",
            &[begin, set, savepoint, ("release s", &["RELEASE"]), commit],
            false,
        ),
        (
            "chain",
            &[begin, set, ("commit and chain", &["COMMIT"]), commit],
            false,
        ),
        ("nothing set", &[begin, savepoint, back, commit], false),
        ("called before", &[begin, call, set, commit], false),
        ("back to", &[begin, set, savepoint, back, commit], true),
        ("and all of it", &[begin, set, savepoint, rollback], true),
        ("called after", &[begin, set, call, commit], true),
        ("too long", &[begin, (&long, &["SET"]), commit], true),
        // Nothing to ask about.
        ("unreadable", &[begin, unread, commit], false),
        (
            "several in a query",
            &[begin, ("set x.b = 1; set x.b = 2", &["SET", "SET"]), commit],
            false,
        ),
        ("one that is not", &[begin, set, unread, commit], true),
    ];
    for (what, steps, doubt) in cases {
        let mut p = SessionParams::new(ParamState::default());
        let mut srv = ServerSession::default();
        for (i, (sql, tags)) in steps.iter().enumerate() {
            let mut replies: Vec<Message> = tags.iter().map(|t| cc(t)).collect();
            let last = i + 1 == steps.len();
            replies.push(if last { idle.clone() } else { open.clone() });
            run(&mut p, &mut srv, sql, &replies);
        }
        assert_eq!(in_doubt(&p), doubt, "{what}");
        assert!(srv.is_dirty() || !doubt, "{what}: the connection is reset");
    }
    // Through a portal that is not known. Its name is.
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    tag(&mut p, vec![parse_of("", "set x.a = 1"), bind_of("a", "")]);
    p.on_batch_reply(&cc("SET"), &mut srv, &Replies::default());
    assert!(in_doubt(&p) && srv.is_dirty());
    // Without a name there is nothing to ask.
    let mut p = SessionParams::new(ParamState::default());
    p.on_batch_reply(&cc("SET"), &mut srv, &Replies::default());
    assert!(!in_doubt(&p));
}

/// A reported value that is not the one of the record matters if the client has set the parameter.
#[test]
fn a_reported_value_that_differs_is_in_doubt() {
    let mut p = SessionParams::new(state(&[("timezone", "E'UTC'")]));
    p.told_at_login(&pairs(&[("TimeZone", "UTC"), ("DateStyle", "ISO, MDY")]));
    compared(&mut p, &[]);
    assert!(!in_doubt(&p));
    compared(&mut p, &["DateStyle".into()]);
    assert!(!in_doubt(&p), "nobody set it");
    compared(&mut p, &["DateStyle".into(), "TimeZone".into()]);
    assert!(in_doubt(&p));
    p.transaction_over();
    assert!(!in_doubt(&p));
}

/// A client told `TimeZone` anew in a transaction in doubt that has come to its end.
fn doubtful(startup: &ParamState) -> (SessionParams, ServerSession) {
    let mut p = SessionParams::new(startup.clone());
    p.told_at_login(&pairs(&[("TimeZone", "UTC"), ("in_hot_standby", "on")]));
    let mut srv = ServerSession::default();
    let open = rfq(b'T');
    run(&mut p, &mut srv, "set x.a = 1", &[cc("SET"), rfq(b'I')]);
    run(&mut p, &mut srv, "begin", &[cc("BEGIN"), open.clone()]);
    run(&mut p, &mut srv, "set x.a = 2", &[cc("SET"), open.clone()]);
    for (name, value) in [
        ("TimeZone", "Asia/Tokyo"),
        ("TimeZone", "Europe/Rome"),
        ("in_hot_standby", "off"),
    ] {
        let payload = format!("{name}\0{value}\0").into_bytes().into();
        p.relay_status(&Message { tag: b'S', payload }, &mut BytesMut::new());
    }
    run(&mut p, &mut srv, "do x", &[cc("DO"), open.clone()]);
    // It lasts through a failed block and a chain.
    run(&mut p, &mut srv, "select 1/0", &[err(), rfq(b'E')]);
    let chain = [cc("ROLLBACK"), open.clone()];
    run(&mut p, &mut srv, "rollback and chain", &chain);
    assert!(in_doubt(&p));
    run(&mut p, &mut srv, "set x.b = 2", &[cc("SET"), open]);
    run(&mut p, &mut srv, "commit", &[cc("COMMIT"), rfq(b'I')]);
    assert!(in_doubt(&p));
    assert_eq!(p.client.get("x.b"), Some("2"));
    (p, srv)
}

#[test]
fn doubt_lasts_until_the_transaction_is_settled() {
    let told = |p: &mut SessionParams| {
        let mut out = BytesMut::new();
        p.tell_restored(&mut out);
        out
    };
    let utc = parameter_status("TimeZone", "UTC");
    let login = state(&[("timezone", "E'UTC'")]);
    for startup in [&ParamState::default(), &login] {
        let of_login = if startup.is_empty() { b"" } else { &utc[..] };
        // As it was before all of it, and the client is told so, but not whether the server is a standby.
        let (mut p, _) = doubtful(startup);
        p.unanswered();
        assert!(!in_doubt(&p));
        assert_eq!(p.client.get("x.a"), Some("1"));
        assert_eq!(p.client.get("x.b"), None);
        assert_eq!(told(&mut p), utc);
        assert!(told(&mut p).is_empty(), "once");

        // What the server says replaces all of it, and the client was told what is in force.
        let (mut p, _) = doubtful(startup);
        let said = state(&[("x.c", "3")]);
        p.answered(said.clone());
        assert!(!in_doubt(&p));
        assert_eq!(p.client, said);
        assert!(told(&mut p).is_empty());

        // The login's value comes back with the next transaction.
        let (mut p, _) = doubtful(startup);
        p.answered(startup.clone());
        assert_eq!(told(&mut p)[..], *of_login);

        // Nothing of before is left after a DISCARD ALL, and no doubt either.
        let (mut p, mut srv) = doubtful(startup);
        run(&mut p, &mut srv, "discard all", &[cc("DISCARD ALL")]);
        assert!(!in_doubt(&p) && !srv.is_dirty());
        p.on_query_reply(&cc("DO"), &mut srv);
        p.on_query_reply(&rfq(b'I'), &mut srv);
        assert!(in_doubt(&p));
        p.unanswered();
        assert_eq!(p.client, *startup);
        assert_eq!(told(&mut p)[..], *of_login);
    }
}

/// A simple Query that ends a batch, and a statement prepared in an earlier one.
#[test]
fn names_of_a_query_in_a_batch_and_of_a_stored_statement() {
    use crate::session::extended::decode;
    use crate::session::statements::{ParseBody, StatementKey};
    let key = StatementKey::from_bytes([1; 32]);
    let query = Message {
        tag: b'Q',
        payload: Bytes::from_static(b"set x.a = 1\0"),
    };
    let mut p = SessionParams::new(ParamState::default());
    tag(&mut p, vec![query]);
    assert_eq!(asked(&p), ["x.a"]);

    let mut stored = ClientStatements::new();
    let body = ParseBody::decode(
        &parse_of("s", "reset x.b").payload,
        &key,
        PathInForce::Default,
    );
    stored.insert(b"s", body.unwrap().1);
    let bind = decode(bind_of("", "s"), &key, PathInForce::Default).unwrap();
    p.tag_batch(&[bind], &stored, &mut ServerSession::default());
    assert_eq!(asked(&p), ["x.a", "x.b"]);
}

/// A `DISCARD ALL` counts at once, whatever comes with it: there is nothing to ask unless something can have set a value
/// since.
#[test]
fn after_a_discard_all_only_what_followed_is_in_doubt() {
    let login = state(&[("timezone", "E'UTC'"), ("x.a", "'1'")]);
    for (tags, doubt) in [
        (&["DISCARD ALL"][..], false),
        (&["SELECT 1", "DISCARD ALL"], false),
        (&["DISCARD ALL", "DISCARD ALL"], false),
        (&["DISCARD ALL", "COMMIT"], false),
        (&["DISCARD ALL", "ROLLBACK"], false),
        (&["DISCARD ALL", "SELECT 1"], true),
        (&["DISCARD ALL", "DO"], true),
        (&["DISCARD ALL", "DO", "ROLLBACK"], true),
    ] {
        let mut p = SessionParams::new(login.clone());
        p.told_at_login(&pairs(&[("TimeZone", "UTC")]));
        let mut srv = ServerSession::default();
        tag(&mut p, vec![parse_of("", "discard all"), bind_of("", "")]);
        for t in tags {
            p.on_batch_reply(&cc(t), &mut srv, &Replies::default());
        }
        p.on_batch_reply(&rfq(b'I'), &mut srv, &Replies::default());
        assert_eq!(in_doubt(&p), doubt, "{tags:?}");
        assert!(srv.is_dirty(), "{tags:?}: what was reported is not known");
        assert_eq!(p.client, login);
    }
}

/// The unnamed statement of an earlier transaction may be another client's: what it set is nothing to ask for.
#[test]
fn a_statement_of_another_client_is_not_asked_about() {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    let parse = || parse_of("", "set x.a = 1");
    tag(&mut p, vec![parse()]);
    assert!(p.may_ask());
    tag(&mut p, vec![bind_of("", "")]);
    assert!(p.may_ask(), "its own");
    p.on_batch_reply(&rfq(b'I'), &mut srv, &Replies::default());
    p.transaction_over();
    tag(&mut p, vec![bind_of("", "")]);
    p.on_batch_reply(&cc("SET"), &mut srv, &Replies::default());
    assert!(srv.is_dirty() && !in_doubt(&p) && !p.may_ask());
    p.on_batch_reply(&rfq(b'I'), &mut srv, &Replies::default());
    p.transaction_over();
    tag(&mut p, vec![parse(), bind_of("", "")]);
    assert!(p.may_ask());
}

/// Statements as simple queries of one client, each with its tag; then the path in force: `None` if it is not known. The
/// client has `start` for the session.
fn path_behind(statements: &[(&str, &str)]) -> (Option<Option<String>>, bool) {
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    let idle = rfq(b'I');
    let start = [cc("SET"), idle.clone()];
    run(&mut p, &mut srv, "set search_path = start", &start);
    let mut open = false;
    for (sql, tag) in statements {
        open = match *tag {
            "BEGIN" => true,
            "COMMIT" | "ROLLBACK" if !sql.contains(" to ") => sql.contains("chain"),
            _ => open,
        };
        let status = rfq(if open { b'T' } else { b'I' });
        run(&mut p, &mut srv, sql, &[cc(tag), status]);
    }
    let path = match p.search_path(Some(&srv)) {
        PathInForce::Default => Some(None),
        PathInForce::Is(path) => Some(Some(path.to_string())),
        PathInForce::Unknown(_) => None,
    };
    // A batch begins with the same.
    let key = StatementKey::from_bytes([1; 32]);
    let batch = p.batch_path(&key, Some(&srv));
    let known = !matches!(batch.now(), PathInForce::Unknown(_));
    assert_eq!(known, path.is_some(), "{statements:?}");
    // What only keeps statements from being shared asks nothing and resets nothing.
    (path, in_doubt(&p) || srv.is_dirty())
}

#[test]
fn a_local_path_lives_as_long_as_its_transaction() {
    const BEGIN: (&str, &str) = ("begin", "BEGIN");
    const LOCAL: (&str, &str) = ("set local search_path = l", "SET");
    const OWN: (&str, &str) = ("set search_path = own", "SET");
    const SAVE: (&str, &str) = ("savepoint s", "SAVEPOINT");
    const BACK: (&str, &str) = ("rollback to s", "ROLLBACK");
    const COMMIT: (&str, &str) = ("commit", "COMMIT");
    const ROLLBACK: (&str, &str) = ("rollback", "ROLLBACK");
    let is = |p: &str| Some(Some(p.to_string()));
    for (statements, want) in [
        (&[BEGIN, LOCAL][..], is("l")),
        (&[BEGIN, LOCAL, ("select 1", "SELECT 1")], is("l")),
        (&[BEGIN, LOCAL, SAVE, ("release s", "RELEASE")], is("l")),
        (
            &[BEGIN, LOCAL, ("set local search_path to default", "SET")],
            Some(None),
        ),
        (&[BEGIN, LOCAL, COMMIT], is("start")),
        (&[BEGIN, LOCAL, ROLLBACK], is("start")),
        (&[BEGIN, LOCAL, ("commit and chain", "COMMIT")], is("start")),
        (
            &[BEGIN, LOCAL, ("rollback and chain", "ROLLBACK")],
            is("start"),
        ),
        // Outside a transaction it does nothing.
        (&[LOCAL], is("start")),
        // The last word of the two is in force, and that for the session stays.
        (&[BEGIN, OWN, LOCAL], is("l")),
        (&[BEGIN, OWN, LOCAL, COMMIT], is("own")),
        (&[BEGIN, OWN, LOCAL, ROLLBACK], is("start")),
        (&[BEGIN, LOCAL, OWN], is("own")),
        (&[BEGIN, LOCAL, OWN, COMMIT], is("own")),
        (&[BEGIN, LOCAL, ("reset search_path", "RESET")], Some(None)),
        (&[BEGIN, LOCAL, ("reset all", "RESET")], Some(None)),
        // Nobody can tell which savepoint it was.
        (&[BEGIN, LOCAL, SAVE, BACK], None),
        (&[BEGIN, SAVE, LOCAL, BACK], None),
        (&[BEGIN, SAVE, LOCAL, BACK, LOCAL], None),
        (&[BEGIN, SAVE, LOCAL, BACK, COMMIT], is("start")),
        (&[BEGIN, SAVE, BACK], is("start")),
        // Of the transaction before.
        (
            &[BEGIN, LOCAL, ("commit and chain", "COMMIT"), SAVE, BACK],
            is("start"),
        ),
    ] {
        let (path, costs) = path_behind(statements);
        assert_eq!(path, want, "{statements:?}");
        assert!(!costs, "{statements:?}");
    }
}

#[test]
fn what_may_shift_names_costs_nothing_but_the_sharing() {
    const BEGIN: (&str, &str) = ("begin", "BEGIN");
    const COMMIT: (&str, &str) = ("commit", "COMMIT");
    for shift in [
        ("set local role x", "SET"),
        ("set local session authorization x", "SET"),
        ("set local schema 'a'", "SET"),
        ("set local search_path = $$a$$", "SET"),
        ("do $$ begin end $$", "DO"),
        ("call p()", "CALL"),
        ("select set_config('search_path', 'a', true)", "SELECT 1"),
        ("select set_config('app.tenant', '7', true)", "SELECT 1"),
        ("create temp table t (v int) on commit drop", "CREATE TABLE"),
    ] {
        assert_eq!(path_behind(&[BEGIN, shift]), (None, false), "{shift:?}");
        let over = path_behind(&[BEGIN, shift, COMMIT]);
        assert_eq!(over, (Some(Some("start".into())), false), "{shift:?}");
    }
    // One that may be for the session is as a `SET` that cannot be read, whichever parameter it is.
    for session in [
        ("/* c */ set search_path = a", "SET"),
        ("select set_config('search_path', 'a', false)", "SELECT 1"),
        ("select set_config('app.tenant', '7', false)", "SELECT 1"),
        ("do $$ begin set app.tenant = '7'; end $$", "DO"),
        ("update pg_settings set setting = '7'", "UPDATE 0"),
    ] {
        assert_eq!(path_behind(&[BEGIN, session]), (None, true), "{session:?}");
        let (_, costs) = path_behind(&[BEGIN, session, COMMIT]);
        assert!(costs, "{session:?}");
    }
}

/// It is there for everybody that the connection serves, until a `DISCARD ALL`: a reset leaves it.
#[test]
fn a_temporary_table_stays_with_the_connection() {
    const BEGIN: (&str, &str) = ("begin", "BEGIN");
    const TEMP: (&str, &str) = ("create temp table t (v int)", "CREATE TABLE");
    const COMMIT: (&str, &str) = ("commit", "COMMIT");
    let start = Some(Some("start".to_string()));
    for (statements, want) in [
        (&[TEMP][..], None),
        (&[BEGIN, TEMP], None),
        (&[BEGIN, TEMP, COMMIT], None),
        (&[BEGIN, TEMP, ("rollback", "ROLLBACK")], start),
        (&[TEMP, ("discard all", "DISCARD ALL")], Some(None)),
    ] {
        assert_eq!(path_behind(statements), (want, false), "{statements:?}");
    }
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    run(&mut p, &mut srv, TEMP.0, &[cc(TEMP.1), rfq(b'I')]);
    srv.clear();
    assert!(srv.has_temp());
    let other = SessionParams::new(ParamState::default());
    assert!(matches!(
        other.search_path(Some(&srv)),
        PathInForce::Unknown(_)
    ));
    // On another connection it is known.
    assert!(matches!(other.search_path(None), PathInForce::Default));
}

/// More of them than are told apart leave the path unknown, and nothing else.
#[test]
fn too_many_local_paths_in_a_batch_are_only_not_known() {
    use crate::session::extended::decode;
    let execute = || Message {
        tag: b'E',
        payload: vec![0; 5].into(),
    };
    let sql = vec!["set local search_path = l"; MAX_HELD + 1];
    let mut p = SessionParams::new(ParamState::default());
    let mut srv = ServerSession::default();
    run(&mut p, &mut srv, "begin", &[cc("BEGIN"), rfq(b'T')]);
    let stmts = ClientStatements::new();
    let key = StatementKey::from_bytes([1; 32]);
    let mut messages = vec![parse_of("s", sql[0])];
    messages.extend((0..sql.len()).flat_map(|_| [bind_of("", "s"), execute()]));
    let reqs: Vec<Request> = messages
        .into_iter()
        .map(|m| decode(m, &key, PathInForce::Default).unwrap())
        .collect();
    let sets = p
        .tag_batch(&reqs, &stmts, &mut ServerSession::default())
        .sets;
    let last = sets.iter().flatten().next_back().unwrap();
    assert_eq!(**last, SetStmt::LocalUnknown);
    assert!(sets.iter().flatten().all(|s| **s != SetStmt::TooMany));
}
