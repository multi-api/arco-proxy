use super::*;

/// A session is counted as served after its socket's place is given back, so that a shutdown does not take the
/// socket's end for the session's.
#[tokio::test]
async fn a_session_is_served_until_it_ends() {
    let (shared, _pool, _log) = stall_setup_with(|_| {}).await;
    let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    let admitted = shared.admit(peer).unwrap();
    let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
    let proof = login_until_proof(&mut c).await;
    send(&mut c, b'p', &proof).await;
    while recv(&mut c).await.tag != b'Z' {}
    assert_eq!((shared.open_sockets(), shared.serving()), (1, 1));
    drop(c);
    session.await.unwrap().unwrap();
    assert_eq!((shared.open_sockets(), shared.serving()), (0, 0));
}

/// One client in a transaction, one idle, one waiting for the only connection, and one that is logging in.
#[tokio::test]
async fn a_shutdown_waits_only_for_transactions() {
    let (shared, _) = named_setup("one").await;
    let (mut busy, busy_session) = logged_in(&shared).await;
    let (mut idle, idle_session) = logged_in(&shared).await;
    let (mut waiting, waiting_session) = logged_in(&shared).await;
    let (mut halfway, halfway_session) = connect(&shared);
    let proof = login_until_proof(&mut halfway).await;
    assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
    send(&mut waiting, b'Q', b"SELECT\0").await;
    becomes(&shared, "waiting", |s| s.pools[0].clients_waiting == 1).await;

    shared.begin_shutdown();
    expect_shutdown(&mut idle).await;
    expect_shutdown(&mut waiting).await;
    finish_login(&mut halfway, &proof).await.unwrap();
    expect_shutdown(&mut halfway).await;
    drop((idle, waiting, halfway));
    for session in [idle_session, waiting_session, halfway_session] {
        let ended = session.await.unwrap();
        assert!(matches!(ended, Err(SessionError::ShuttingDown)));
    }
    assert_eq!(shared.open_sockets(), 1);
    assert_eq!(answer(&mut busy, b"BEGIN again\0").await.1, b'T');
    assert_eq!(answer(&mut busy, b"COMMIT\0").await.1, b'I');
    expect_shutdown(&mut busy).await;
    drop(busy);
    assert!(busy_session.await.unwrap().is_err());
    assert_eq!((shared.open_sockets(), shared.clients_cut()), (0, 0));
    assert_eq!(pool_now(&shared).servers_idle, 1);
    shared.registry.close_idle();
    assert_eq!(pool_now(&shared).servers_idle, 0);
}

/// A client that left in a transaction is not cut, though its connection is still being rolled back.
#[tokio::test]
async fn a_client_that_left_is_not_counted_as_cut() {
    let (port, server) = stuck_server().await;
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    let shared = Arc::new(shared.await.unwrap());
    let (mut gone, session) = logged_in(&shared).await;
    assert_eq!(answer(&mut gone, b"BEGIN\0").await.1, b'T');
    drop(gone);
    shared.begin_shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(shared.clients(), 1, "the rollback is not answered");
    shared.end_shutdown();
    assert!(session.await.unwrap().is_ok(), "it closed the connection");
    assert_eq!((shared.clients(), shared.clients_cut()), (0, 0));
    let server = tokio::time::timeout(Duration::from_secs(5), server).await;
    assert!(server.unwrap().unwrap().starts_with("QQ"));
    becomes(&shared, "let go of", |s| s.node.upstreams[0].servers == 0).await;
}

/// A cancel in flight holds up the connection, not the reply that ended the transaction.
#[tokio::test]
async fn a_reply_does_not_wait_for_cancels_in_flight() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cancelling = Arc::new(AtomicUsize::new(0));
    let seen = cancelling.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            if let crate::protocol::Startup::Cancel { .. } = read_startup(&mut s).await.unwrap() {
                // Open for as long as the test runs.
                held.push(s);
                seen.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            tokio::spawn(async move {
                let mut out = BytesMut::new();
                write_message(&mut out, b'R', &0i32.to_be_bytes());
                out.extend_from_slice(&backend_key_data(1, &[0; 4]));
                out.extend_from_slice(&ready_for_query(b'I'));
                s.write_all(&out).await.unwrap();
                let mut buf = BytesMut::new();
                while let Ok(m) = read_message(&mut s, &mut buf).await {
                    let begins = m.payload.starts_with(b"BEGIN");
                    let mut r = command_complete("DONE").to_vec();
                    r.extend_from_slice(&ready_for_query(if begins { b'T' } else { b'I' }));
                    if s.write_all(&r).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    let shared = Arc::new(shared.await.unwrap());
    let (mut c, messages) = login_with(&shared, "pw").await.unwrap();
    let key = messages.iter().find(|m| m.tag == b'K').unwrap().clone();
    assert_eq!(answer(&mut c, b"BEGIN\0").await.1, b'T');
    let mut packet = (12 + key.payload.len() as u32 - 4).to_be_bytes().to_vec();
    packet.extend_from_slice(&80_877_102u32.to_be_bytes());
    packet.extend_from_slice(&key.payload);
    let (mut cancel, _session) = connect(&shared);
    cancel.write_all(&packet).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while cancelling.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the cancel reached the server");

    shared.begin_shutdown();
    send(&mut c, b'Q', b"COMMIT\0").await;
    // Before the 2 s that the cancel may take are over.
    tokio::time::sleep(Duration::from_millis(300)).await;
    shared.end_shutdown();
    let complete = recv(&mut c).await;
    assert_eq!(
        (complete.tag, &complete.payload[..]),
        (b'C', &b"DONE\0"[..])
    );
    assert_eq!(recv(&mut c).await.payload[..], b"I"[..]);
}

/// The server is told, and the client too unless it was in the middle of a message.
#[tokio::test]
async fn the_end_of_the_shutdown_cuts_who_is_left() {
    let (port, server) = stuck_server().await;
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    let shared = Arc::new(shared.await.unwrap());
    let (mut busy, session) = logged_in(&shared).await;
    send(&mut busy, b'Q', b"BEGIN\0").await;
    assert_eq!(until_ready(&mut busy).await, "CZT");
    send(&mut busy, b'Q', b"SLOW\0").await;
    becomes(&shared, "sent", |s| s.pools[0].queries_total == 2).await;
    shared.begin_shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(shared.clients(), 1);
    shared.end_shutdown();
    expect_shutdown(&mut busy).await;
    assert!(session.await.unwrap().is_err());
    assert_eq!((shared.clients(), shared.clients_cut()), (0, 1));
    let server = tokio::time::timeout(Duration::from_secs(5), server).await;
    assert_eq!(server.unwrap().unwrap(), "QQX");
    becomes(&shared, "let go of", |s| s.node.upstreams[0].servers == 0).await;
}

/// At the end of a shutdown, and at its start, a client with a message partly sent is closed without a word.
#[tokio::test]
async fn shutdown_in_the_middle_closes_in_silence() {
    let (shared, pool, _log) = stall_setup().await;
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    session.cut().await;
    expect_half_then_end(&mut c).await;

    // Nothing waits to be written: the flag alone keeps the proxy quiet.
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    session.out.clear();
    session.cut().await;
    expect_half_then_end(&mut c).await;

    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    let ended = session.shutting_down().await;
    assert!(
        matches!(ended, Err(SessionError::ShuttingDown)),
        "{ended:?}"
    );
    expect_half_then_end(&mut c).await;
}

#[tokio::test]
async fn a_removed_pool_in_the_middle_closes_in_silence() {
    let (shared, pool, _log) = stall_setup().await;
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    half_sent(&mut session).await;
    let ended = session.pool_removed().await;
    assert!(matches!(ended, Err(SessionError::PoolRemoved)), "{ended:?}");
    expect_half_then_end(&mut c).await;
}

#[tokio::test]
async fn between_messages_the_client_is_told() {
    let (shared, pool, _log) = stall_setup().await;
    let (mut c, mut session) = direct(&shared, &pool, 4096);
    assert!(session.server_lost().await.is_err());
    let told = recv(&mut c).await;
    assert_eq!(error_of(&told), ("FATAL".into(), "08006".into()));
    assert!(read_message(&mut c, &mut BytesMut::new()).await.is_err());

    let (mut c, mut session) = direct(&shared, &pool, 4096);
    session.cut().await;
    expect_shutdown(&mut c).await;
}
