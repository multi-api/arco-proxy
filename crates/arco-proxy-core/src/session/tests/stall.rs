use super::*;

/// The release-time flush of a connection that needs no reset must not hold it: a client that stops reading
/// its socket keeps only its own session, never a server connection (nor the slot of a pool of size 1).
#[tokio::test]
async fn non_reading_client_does_not_pin_a_backend() {
    let (shared, pool, log) = stall_setup().await;
    let (_stalled, _session) = stalled_client(&shared, b"SELECT big\0").await;
    tokio::time::timeout(Duration::from_secs(3), second_client_query(&shared))
        .await
        .expect("a client that does not read must not keep the server connection");
    assert_eq!(pool.stats().active, 0);
    assert!(
        !log.lock().unwrap().iter().any(|q| q.starts_with("RESET")),
        "a clean connection is not reset"
    );
}

/// A dirty connection keeps the flush-then-reset order, but that flush is bounded: within about 5 s the
/// client that does not read is closed, the connection is reset and another client gets it.
#[tokio::test]
async fn dirty_reset_flush_is_bounded() {
    let (shared, pool, log) = stall_setup().await;
    let start = tokio::time::Instant::now();
    let (mut stalled, session) = stalled_client(&shared, b"SET TIME ZONE -8; SELECT big\0").await;
    tokio::time::timeout(Duration::from_secs(8), second_client_query(&shared))
        .await
        .expect("the dirty connection must be reset and returned within the flush bound");
    assert!(
        start.elapsed() >= Duration::from_secs(4),
        "the client had its full write bound before the reset"
    );
    let queries = log.lock().unwrap().clone();
    let reset = queries
        .iter()
        .position(|q| q.starts_with("RESET"))
        .expect("reset ran");
    let second = queries
        .iter()
        .position(|q| q == "SELECT 1")
        .expect("second query ran");
    assert!(reset < second, "reset before reuse: {queries:?}");
    assert_eq!(pool.stats().active, 0);
    // The stalled session ended with an error and closed its side: draining what was buffered reaches EOF.
    let ended = tokio::time::timeout(Duration::from_secs(1), session)
        .await
        .expect("the stalled client session is closed")
        .unwrap();
    assert!(ended.is_err());
    let mut sink = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(1),
        tokio::io::AsyncReadExt::read_to_end(&mut stalled, &mut sink),
    )
    .await
    .expect("EOF after the buffered bytes")
    .unwrap();
}

/// A client that stops reading in the middle of a result, with the rest of the reply still to come from the
/// server: the connection is closed, not returned nor used again, and the client is sent nothing more.
#[tokio::test]
async fn write_timeout_discards_the_connection_and_closes_the_session() {
    let limit = Duration::from_millis(300);
    let (shared, pool, log) = stall_setup_with(|n| n.client_write_timeout = limit).await;
    let start = tokio::time::Instant::now();
    // More than FLUSH_AT, so the relay writes to the client before it has read the whole reply.
    let query = format!("{}SELECT big\0", "SELECT big;".repeat(5));
    let (stalled, session) = stalled_client(&shared, query.as_bytes()).await;
    assert_cut(stalled, session, CLIENT_WRITE_TIMEOUT).await;
    assert!(start.elapsed() >= limit);
    let (active, idle, _closing) = pool.connections();
    assert_eq!((active, idle), (0, 0), "never returned");
    assert_eq!(shared.clients(), 0);
    second_client_query(&shared).await;
    let queries = log.lock().unwrap().clone();
    assert_eq!(
        queries,
        [query.trim_end_matches('\0'), "SELECT 1"],
        "nothing ran on the connection after the timeout"
    );
}

/// Once its connection is released, a client that never reads the reply keeps its slot no longer than an idle one.
#[tokio::test]
async fn unread_reply_after_release_keeps_the_slot_for_the_idle_timeout_only() {
    let (shared, pool, _log) = stall_setup_with(|n| {
        n.client_write_timeout = Duration::from_millis(100);
        n.client_idle_timeout = Some(Duration::from_millis(600));
    })
    .await;
    let start = tokio::time::Instant::now();
    let (stalled, session) = stalled_client(&shared, b"SELECT big\0").await;
    assert_cut(stalled, session, CLIENT_IDLE_TIMEOUT).await;
    assert!(start.elapsed() >= Duration::from_millis(600));
    assert_eq!(pool.stats().idle, 1, "the connection went back at once");
    assert_eq!(shared.clients(), 0);
}

/// The flush before the reset of a dirty connection waits for the shorter of 5 s and the write timeout.
#[tokio::test]
async fn dirty_reset_flush_obeys_a_shorter_write_timeout() {
    let limit = Duration::from_millis(300);
    let (shared, pool, log) = stall_setup_with(|n| n.client_write_timeout = limit).await;
    let (stalled, session) = stalled_client(&shared, b"SET TIME ZONE -8; SELECT big\0").await;
    let ended = tokio::time::timeout(Duration::from_secs(3), session)
        .await
        .expect("bounded by the write timeout")
        .unwrap();
    assert!(matches!(
        ended,
        Err(SessionError::ClientTimeout(CLIENT_WRITE_TIMEOUT))
    ));
    assert_eq!(pool.stats().idle, 1, "reset and returned");
    assert!(log.lock().unwrap().last().unwrap().starts_with("RESET"));
    drop(stalled);
}

/// The error for a client silent inside a transaction holds the connection no longer than the write timeout when
/// the client does not read it.
#[tokio::test]
async fn idle_in_transaction_farewell_obeys_a_shorter_write_timeout() {
    let (shared, pool, _log) = stall_setup_with(|n| {
        n.idle_in_transaction_timeout = Some(Duration::from_millis(100));
        n.client_write_timeout = Duration::from_millis(300);
    })
    .await;
    let start = tokio::time::Instant::now();
    // The reply (35 CommandCompletes of 14 bytes and a ReadyForQuery) fits the client's 512 bytes; the error does
    // not fit after it.
    let query = format!("{}\0", vec!["BEGIN"; 35].join(";"));
    let (stalled, session) = stalled_client(&shared, query.as_bytes()).await;
    let ended = tokio::time::timeout(Duration::from_secs(3), session)
        .await
        .expect("bounded by the write timeout, not by 5 s")
        .unwrap();
    assert!(matches!(
        ended,
        Err(SessionError::ClientTimeout(IDLE_IN_TRANSACTION_TIMEOUT))
    ));
    assert!(
        start.elapsed() >= Duration::from_millis(400),
        "the error had its time to be read"
    );
    assert_eq!(pool.stats().idle, 1, "rolled back and returned");
    drop(stalled);
}

/// With a message partly sent the client would read anything more as the rest of it: it is told nothing.
#[tokio::test]
async fn a_lost_server_in_the_middle_closes_in_silence() {
    let (shared, pool, _log) = stall_setup().await;
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    let ended = session.server_failed(&ServerError::ReplyTooLarge).await;
    assert!(matches!(ended, Err(SessionError::Server(_))), "{ended:?}");
    expect_half_then_end(&mut c).await;
    assert_eq!(pool.counters().server_lost.get(), 1, "counted all the same");
}

/// The client takes half a message and no more: after the write timeout nothing follows it.
#[tokio::test]
async fn a_write_timeout_in_the_middle_closes_in_silence() {
    let limit = Duration::from_millis(100);
    let (shared, pool, _log) = stall_setup_with(|n| n.client_idle_timeout = Some(limit)).await;
    let (mut c, mut session) = direct(&shared, &pool, HALF.len());
    half_sent(&mut session).await;
    let ended = session.flush().await;
    assert!(
        matches!(ended, Err(SessionError::ClientTimeout(CLIENT_IDLE_TIMEOUT))),
        "{ended:?}"
    );
    drop(session);
    expect_half_then_end(&mut c).await;
}

#[tokio::test]
async fn a_silent_client_in_the_middle_closes_in_silence() {
    let (shared, pool, _log) = stall_setup().await;
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    let ended = session.client_late(stream::Late::Silent).await;
    assert!(
        matches!(ended, Err(SessionError::ClientTimeout(CLIENT_IDLE_TIMEOUT))),
        "{ended:?}"
    );
    expect_half_then_end(&mut c).await;
}

/// An answer the client would go on after is no more to be written than a last word: the session ends instead.
#[tokio::test]
async fn an_answer_in_the_middle_ends_the_session_in_silence() {
    let (shared, pool, _log) = stall_setup().await;
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    let ended = session.refuse("42939", "no").await;
    assert!(matches!(ended, Err(SessionError::CutShort)), "{ended:?}");
    // At once, not when the session is dropped.
    expect_half_then_end(&mut c).await;
}
