use super::*;

#[tokio::test]
async fn a_batch_is_reserved_until_it_is_sent() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("", 1000)).await;
    used_becomes(&shared, |n| n > 1000).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    assert_eq!(shared.memory_used(), 0);
}

#[tokio::test]
async fn a_client_that_leaves_returns_its_reservations() {
    let shared = memory_setup().await;
    let (mut c, session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("s", 1000)).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    let stored = shared.memory_used();
    assert!((1000..2000).contains(&stored), "{stored}");
    send(&mut c, b'P', &parse_payload("", 1000)).await;
    used_becomes(&shared, |n| n > stored + 1000).await;
    drop(c);
    let _ = session.await.unwrap();
    assert_eq!(shared.memory_used(), 0);
}

#[tokio::test]
async fn closed_and_deallocated_statements_return_their_bytes() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    for name in ["a", "b", "c"] {
        send(&mut c, b'P', &parse_payload(name, 1000)).await;
    }
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "111ZI");
    let three = shared.memory_used();
    send(&mut c, b'C', b"Sa\0").await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "3ZI");
    assert_eq!(shared.memory_used(), three / 3 * 2);
    send(&mut c, b'Q', b"DEALLOCATE b\0").await;
    assert_eq!(until_ready(&mut c).await, "CZI");
    assert_eq!(shared.memory_used(), three / 3);
    send(&mut c, b'Q', b"DEALLOCATE ALL\0").await;
    assert_eq!(until_ready(&mut c).await, "CZI");
    assert_eq!(shared.memory_used(), 0);
}

/// Outside a transaction: the batch is dropped, its remaining messages are skipped without being buffered, and
/// the client goes on. Another client keeps what it holds.
#[tokio::test]
async fn a_batch_over_the_limit_is_refused_and_the_client_goes_on() {
    let shared = memory_setup().await;
    let (mut other, _o) = logged_in(&shared).await;
    send(&mut other, b'P', &parse_payload("", 6000)).await;
    used_becomes(&shared, |n| n > 6000).await;
    let held = shared.memory_used();

    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("", 1000)).await;
    send(&mut c, b'P', &parse_payload("", 4000)).await;
    expect_refusal(&mut c).await;
    assert_eq!(shared.memory_used(), held);
    send(&mut c, b'P', &parse_payload("", 500)).await;
    send(&mut c, b'H', b"").await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "ZI");
    assert_eq!(shared.memory_used(), held);
    send(&mut c, b'P', &parse_payload("", 500)).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");

    send(&mut other, b'S', b"").await;
    assert_eq!(until_ready(&mut other).await, "1ZI");
    assert_eq!(shared.memory_used(), 0);
}

/// A simple Query that does not fit in a batch is answered like a failed query: no `Sync` is needed.
#[tokio::test]
async fn a_query_over_the_limit_ends_with_ready_for_query() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("", 1000)).await;
    send(&mut c, b'Q', &[b'x'; LIMIT]).await;
    expect_refusal(&mut c).await;
    assert_eq!(until_ready(&mut c).await, "ZI");
    assert_eq!(shared.memory_used(), 0);
}

/// Inside a transaction the server fails too, so the transaction is aborted as by any error.
#[tokio::test]
async fn a_refusal_in_a_transaction_aborts_it() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"BEGIN\0").await;
    assert_eq!(until_ready(&mut c).await, "CZT");
    send(&mut c, b'P', &parse_payload("", LIMIT)).await;
    expect_refusal(&mut c).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "ZE");
    send(&mut c, b'Q', b"ROLLBACK\0").await;
    assert_eq!(until_ready(&mut c).await, "CZI");
    assert_eq!(shared.memory_used(), 0);
}

/// The refusal of a Query inside a transaction leaves no batch open behind it: a FunctionCall next is refused
/// with a plain error, not as part of a batch.
#[tokio::test]
async fn a_query_refused_in_a_transaction_closes_the_batch() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"BEGIN\0").await;
    assert_eq!(until_ready(&mut c).await, "CZT");
    send(&mut c, b'P', &parse_payload("", 1000)).await;
    send(&mut c, b'Q', &[b'x'; LIMIT]).await;
    expect_refusal(&mut c).await;
    assert_eq!(until_ready(&mut c).await, "ZE");
    send(&mut c, b'F', b"").await;
    assert_eq!(
        error_of(&recv(&mut c).await),
        ("ERROR".into(), "0A000".into())
    );
    assert_eq!(until_ready(&mut c).await, "ZE");
}

/// The bytes of a statement pass from its batch to the store: it needs them once.
#[tokio::test]
async fn a_statement_is_counted_once() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    const LEN: usize = SHARE - 1300;
    send(&mut c, b'P', &parse_payload("big", LEN)).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    // Name, text with its NUL, and the number of parameters.
    assert_eq!(shared.memory_used(), 3 + LEN + 3 + STATEMENT_OVERHEAD);
    send(&mut c, b'P', &parse_payload("more", 200)).await;
    expect_refusal(&mut c).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "ZI");
    send(&mut c, b'C', b"Sbig\0").await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "3ZI");
    assert_eq!(shared.memory_used(), 0);
}

/// The bytes of a large message are reserved before they come, and once: until the query is written to the server,
/// or the statement is gone.
#[tokio::test]
async fn a_large_message_is_reserved_from_its_header() {
    const LEN: usize = 100_000;
    let shared = memory_setup().await;
    let more = |c: &mut Config| c.node.memory_limit = 2 * (LEN + 1500);
    shared.registry.force_config(more);
    let (mut c, _session) = logged_in(&shared).await;
    send_header(&mut c, b'Q', LEN).await;
    used_becomes(&shared, |n| n == LEN + 5).await;
    // Another client gets nothing of that size meanwhile.
    let (mut other, _other) = logged_in(&shared).await;
    send(&mut other, b'Q', &[b'x'; LEN]).await;
    expect_refusal(&mut other).await;
    assert_eq!(until_ready(&mut other).await, "ZI");
    c.write_all(&[b'x'; LEN]).await.unwrap();
    assert_eq!(until_ready(&mut c).await, "CZI");
    assert_eq!(shared.memory_used(), 0);

    let parse = parse_payload("big", LEN - 7);
    assert_eq!(parse.len(), LEN);
    send_header(&mut c, b'P', LEN).await;
    used_becomes(&shared, |n| n == LEN + 5).await;
    c.write_all(&parse).await.unwrap();
    used_becomes(&shared, |n| n > LEN + 5).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    // Its text and name without their NUL, and what it takes to keep it.
    assert_eq!(shared.memory_used(), LEN - 1 + STATEMENT_OVERHEAD);
    send(&mut c, b'C', b"Sbig\0").await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "3ZI");
    assert_eq!(shared.memory_used(), 0);

    // A client that leaves in the middle.
    send_header(&mut c, b'P', LEN).await;
    used_becomes(&shared, |n| n > 0).await;
    drop(c);
    used_becomes(&shared, |n| n == 0).await;
}

/// What there is no room for is read to its end and answered like any message that fails.
#[tokio::test]
async fn a_large_message_that_does_not_fit_fails_like_any_other() {
    const LEN: usize = 200_000;
    let shared = memory_setup().await;
    let refusals = || shared.stats.memory_refusals.get();
    let (mut c, _session) = logged_in(&shared).await;
    let big = [b'x'; LEN];
    send(&mut c, b'Q', &big).await;
    expect_refusal(&mut c).await;
    assert_eq!(until_ready(&mut c).await, "ZI");

    // In a batch: what follows up to Sync is skipped, and no matter how large, not counted.
    send(&mut c, b'P', &parse_payload("", 100)).await;
    send(&mut c, b'P', &parse_payload("", LEN)).await;
    expect_refusal(&mut c).await;
    assert_eq!(refusals(), 2);
    assert_eq!(shared.memory_used(), 0);
    for tag in *b"PBQd" {
        send(&mut c, tag, &big).await;
    }
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "ZI");
    assert_eq!(refusals(), 2);
    // Outside a COPY its data is ignored, as ever.
    send(&mut c, b'd', &big).await;
    send(&mut c, b'Q', b"select 1\0").await;
    assert_eq!(until_ready(&mut c).await, "CZI");
    assert_eq!(refusals(), 2);

    for (tag, sync) in [(b'Q', false), (b'P', true), (b'S', false)] {
        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(until_ready(&mut c).await, "CZT");
        send(&mut c, tag, &big).await;
        expect_refusal(&mut c).await;
        if sync {
            send(&mut c, b'S', b"").await;
        }
        assert_eq!(until_ready(&mut c).await, "ZE", "{}", tag as char);
        send(&mut c, b'Q', b"ROLLBACK\0").await;
        assert_eq!(until_ready(&mut c).await, "CZI");
    }
    assert_eq!(shared.memory_used(), 0);
}

/// A long batch can make the proxy send the text of a statement again at each message. That has to fit as well.
#[tokio::test]
async fn a_batch_that_may_prepare_statements_over_and_over_is_counted() {
    const BINDS: usize = LONG_BATCH + 1;
    let shared = memory_setup().await;
    // Enough for the messages, not for a statement prepared at each.
    let some = |c: &mut Config| c.node.memory_limit = 1000 * BINDS;
    shared.registry.force_config(some);
    shared.smallest_cache.store(1, Ordering::Relaxed);
    let (mut c, _session) = logged_in(&shared).await;
    // Two texts, or it would be one statement.
    for (name, len) in [("0", 1000), ("1", 1001)] {
        send(&mut c, b'P', &parse_payload(name, len)).await;
    }
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "11ZI");
    let stored = shared.memory_used();
    let statuses = [(false, b'S'), (false, b'H'), (true, b'S'), (true, b'H')];
    for (in_transaction, last) in statuses {
        if in_transaction {
            send(&mut c, b'Q', b"BEGIN\0").await;
            assert_eq!(until_ready(&mut c).await, "CZT");
        }
        for i in 0..BINDS {
            let bind = [&b"\0"[..], &[b'0' + (i % 2) as u8], &[0; 7]].concat();
            send(&mut c, b'B', &bind).await;
        }
        send(&mut c, last, b"").await;
        expect_refusal(&mut c).await;
        if last == b'H' {
            send(&mut c, b'S', b"").await;
        }
        let end = if in_transaction { "ZE" } else { "ZI" };
        assert_eq!(until_ready(&mut c).await, end);
        if in_transaction {
            send(&mut c, b'Q', b"ROLLBACK\0").await;
            assert_eq!(until_ready(&mut c).await, "CZI");
        }
        assert_eq!(shared.memory_used(), stored);
    }
}

/// Connections opened before a reload keep their size, so the smallest there has been counts.
#[tokio::test]
async fn the_smallest_statement_cache_is_remembered() {
    let shared = memory_setup().await;
    let smallest = || shared.smallest_cache.load(Ordering::Relaxed);
    assert_eq!(smallest(), NodeConfig::default().prepared_cache_size);
    for size in [5, 300] {
        let mut new = (*shared.config()).clone();
        new.node.memory_limit = 64 * 1024 * 1024;
        new.node.prepared_cache_size = size;
        shared.reload(new).await.unwrap();
        assert_eq!(smallest(), 5);
    }
}

/// A client that announces a long message and does not send it is cut, and what it had is given back, whether the
/// message was admitted or refused, and however long it may be silent.
#[tokio::test]
async fn a_client_that_does_not_send_what_it_announced_is_cut() {
    const LEN: usize = 100_000;
    for (in_transaction, fits) in [(false, true), (false, false), (true, true)] {
        let shared = memory_setup().await;
        shared.registry.force_config(|c| {
            c.node.client_idle_timeout = None;
            c.node.idle_in_transaction_timeout = None;
            if fits {
                c.node.memory_limit = 3 * LEN;
            }
        });
        let (mut c, session) = logged_in(&shared).await;
        if in_transaction {
            send(&mut c, b'Q', b"BEGIN\0").await;
            assert_eq!(until_ready(&mut c).await, "CZT");
        }
        send_header(&mut c, b'Q', LEN).await;
        c.write_all(b"select").await.unwrap();
        if fits {
            used_becomes(&shared, |n| n == LEN + 5).await;
            assert_eq!(pool_now(&shared).pool_memory_bytes, LEN + 5);
        }
        tokio::time::pause();
        let start = Instant::now();
        let told = error_of(&recv(&mut c).await);
        let code = if in_transaction { "25P03" } else { "57P05" };
        assert_eq!(told, ("FATAL".into(), code.into()));
        let waited = start.elapsed();
        assert!((29..=31).contains(&waited.as_secs()), "{waited:?}");
        tokio::time::resume();
        let ended = session.await.unwrap();
        assert!(matches!(
            ended,
            Err(SessionError::ClientTimeout(MESSAGE_ARRIVAL))
        ));
        assert_eq!(shared.memory_used(), 0);
        let pool = pool_now(&shared);
        assert_eq!(pool.pool_memory_bytes, 0);
        assert_eq!(pool.client_timeouts_total[3], ("message", 1));
    }
}

#[test]
fn empty_messages_count_against_the_batch_budget() {
    let empty = Message {
        tag: b'H',
        payload: bytes::Bytes::new(),
    };
    assert_eq!(batch_cost(&empty), 5 + MESSAGE_OVERHEAD);
    // About a million empty messages fill the budget; each would otherwise cost only 5 bytes.
    let fit = MAX_BATCH_BYTES / batch_cost(&empty);
    assert!(fit * batch_cost(&empty) <= MAX_BATCH_BYTES);
    assert!((fit + 1) * batch_cost(&empty) > MAX_BATCH_BYTES);
    assert!(fit < MAX_BATCH_BYTES / 60);
    let big = Message {
        tag: b'B',
        payload: bytes::Bytes::from(vec![0; 1000]),
    };
    assert_eq!(batch_cost(&big), 1005 + MESSAGE_OVERHEAD);
}

/// The client is told that its server connection is lost, which can take a while if it does not read. What was kept to
/// put the replies of its batch in order goes before that: here a statement whose `Close` was not answered.
#[tokio::test]
async fn a_lost_batch_is_not_kept_for_the_farewell() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        read_startup(&mut s).await.unwrap();
        let mut out = BytesMut::new();
        write_message(&mut out, b'R', &0i32.to_be_bytes());
        out.extend_from_slice(&backend_key_data(1, &[0; 4]));
        out.extend_from_slice(&ready_for_query(b'I'));
        s.write_all(&out).await.unwrap();
        let mut buf = BytesMut::new();
        // The first batch is answered, the second one is not.
        while read_message(&mut s, &mut buf).await.unwrap().tag != b'S' {}
        let mut out = BytesMut::new();
        write_message(&mut out, b'1', &[]);
        out.extend_from_slice(&ready_for_query(b'I'));
        s.write_all(&out).await.unwrap();
        while read_message(&mut s, &mut buf).await.unwrap().tag != b'S' {}
    });
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    let shared = Arc::new(shared.await.unwrap());
    // Too small for the farewell.
    let (mut c, server_side) = tokio::io::duplex(16);
    let peer = "127.0.0.1:1".parse().unwrap();
    let admitted = shared.admit(peer).unwrap();
    let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
    login(&mut c).await;
    let text = [&b"s\0select '"[..], &[b'x'; 20_000], b"'\0\0\0"].concat();
    send(&mut c, b'P', &text).await;
    send(&mut c, b'S', &[]).await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    let used = |s: &Shared<UpstreamConnector>| s.snapshot().node.memory_used;
    assert!(used(&shared) > 20_000);
    send(&mut c, b'E', &[0; 5]).await;
    send(&mut c, b'C', b"Ss\0").await;
    send(&mut c, b'S', &[]).await;
    becomes(&shared, "lost", |s| s.node.upstreams[0].servers == 0).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !session.is_finished(),
        "the client has not read the farewell"
    );
    assert_eq!(used(&shared), 0);
    assert_eq!(error_of(&recv(&mut c).await).1, "08006");
}
