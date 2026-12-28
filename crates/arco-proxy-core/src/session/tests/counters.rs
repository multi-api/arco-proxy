use super::*;

#[tokio::test]
async fn counters_follow_one_transaction() {
    let shared = counted_setup(|_| {}).await;
    let (mut c, _session) = logged_in(&shared).await;
    let before = pool_now(&shared);
    assert_eq!(before.transactions_total, 0, "logging in is not one");
    assert_eq!((before.clients_active, before.clients_idle), (0, 1));

    send(&mut c, b'Q', b"BEGIN\0").await;
    assert_eq!(until_ready(&mut c).await, "CZT");
    let during = pool_now(&shared);
    assert_eq!(during.transactions_total, 0);
    assert_eq!((during.clients_active, during.clients_idle), (1, 0));
    assert_eq!((during.servers_active, during.servers_idle), (1, 0));
    assert!(during.oldest_transaction_seconds > 0.0);
    let snapshot = shared.snapshot();
    assert_eq!(snapshot.clients[0].state, ClientState::InTransaction);
    assert_eq!(snapshot.servers[0].state, ServerState::Active);

    send(&mut c, b'Q', b"COMMIT\0").await;
    assert_eq!(until_ready(&mut c).await, "CZI");
    let after = pool_now(&shared);
    assert_eq!(after.transactions_total, 1);
    assert_eq!(after.queries_total, 2);
    assert_eq!(after.wait_seconds.count, before.wait_seconds.count + 1);
    // An idle connection was there to take.
    let at_once = |p: &PoolSnapshot| p.wait_seconds.buckets[0].1;
    assert_eq!(at_once(&after), at_once(&before) + 1);
    assert_eq!(after.server_connects_total, 1);
    assert_eq!((after.servers_active, after.servers_idle), (0, 1));
    assert_eq!((after.clients_active, after.clients_idle), (0, 1));
    assert_eq!(after.oldest_transaction_seconds, 0.0);
    // The frames of "BEGIN" and "COMMIT"; two CommandComplete "OK" and two ReadyForQuery.
    assert_eq!(
        after.bytes_received_total - before.bytes_received_total,
        11 + 12
    );
    assert_eq!(
        after.bytes_sent_total - before.bytes_sent_total,
        2 * (8 + 6)
    );
    let row = &shared.snapshot().servers[0];
    assert_eq!((row.backend_pid, row.state), (1, ServerState::Idle));
}

/// Each `Sync` outside a transaction block ends an implicit transaction, and each `Execute` is a query.
#[tokio::test]
async fn batches_are_counted_by_execute_and_sync() {
    let (shared, _server, mut c) = stale_setup(Quirk::Fresh, 2).await;
    let before = pool_now(&shared);
    for _ in 0..2 {
        send(&mut c, b'B', &bind_payload(1)).await;
        send(&mut c, b'E', &[0; 5]).await;
    }
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "2CN2CNZI");
    let after = pool_now(&shared);
    assert_eq!(after.queries_total - before.queries_total, 2);
    assert_eq!(after.transactions_total - before.transactions_total, 1);
    assert_eq!(shared.snapshot().servers[0].statements, 1);
    // Answered by the proxy: nothing was forwarded.
    send(&mut c, b'Q', b"DEALLOCATE ALL\0").await;
    assert_eq!(until_ready(&mut c).await, "CZI");
    assert_eq!(pool_now(&shared).queries_total, after.queries_total);
    assert_eq!(
        pool_now(&shared).transactions_total,
        after.transactions_total
    );
}

#[tokio::test]
async fn a_batch_sent_again_counts_once() {
    let (shared, _server, mut c) = stale_setup(Quirk::None, 2).await;
    let before = pool_now(&shared);
    run_statement(&mut c).await;
    assert_eq!(until_ready(&mut c).await, "2nCZI");
    let after = pool_now(&shared);
    assert_eq!(after.queries_total - before.queries_total, 1);
    assert_eq!(after.transactions_total - before.transactions_total, 1);
    assert_eq!(after.stale_statements_total, 1);
    assert_eq!(after.reprepared_total, 1);
    assert_eq!(after.server_lost_total, 0);

    // Sent once, without asking for the description: the client gets the error and the connection goes.
    let (shared, _server, mut c) = stale_setup(Quirk::None, 2).await;
    send(&mut c, b'B', &bind_payload(1)).await;
    send(&mut c, b'E', &[0; 5]).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "EZI");
    let after = pool_now(&shared);
    assert_eq!(after.stale_statements_total, 1);
    assert_eq!(after.reprepared_total, 0);
    assert_eq!(after.server_lost_total, 1);
}

#[tokio::test]
async fn waiting_and_timeouts_are_counted() {
    let wait = Duration::from_millis(600);
    let shared = counted_setup(|cfg| cfg.node.query_wait_timeout = wait).await;
    let (mut holder, _h) = logged_in(&shared).await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut holder, b'Q', b"BEGIN\0").await;
    assert_eq!(until_ready(&mut holder).await, "CZT");
    let before = pool_now(&shared);
    send(&mut c, b'Q', b"select 1\0").await;
    becomes(&shared, "waiting", |s| {
        let p = &s.pools[0];
        (p.clients_active, p.clients_waiting, p.clients_idle) == (1, 1, 0)
            && s.clients.iter().any(|c| c.state == ClientState::Waiting)
    })
    .await;
    assert_eq!(until_ready(&mut c).await, "EZI");
    let after = pool_now(&shared);
    assert_eq!(after.wait_timeouts_total, 1);
    assert_eq!((after.clients_waiting, after.clients_idle), (0, 1));
    let (before_wait, after_wait) = (before.wait_seconds, after.wait_seconds);
    assert_eq!(after_wait.count, before_wait.count + 1);
    // Above half a second, at most two.
    assert_eq!(after_wait.buckets[4].1, before_wait.buckets[4].1);
    assert!(after_wait.sum_seconds - before_wait.sum_seconds >= 0.6);
    assert_eq!(after.queries_total, before.queries_total, "not forwarded");
    assert_eq!(after.transactions_total, before.transactions_total);
}

/// The snapshots are taken on a thread of their own.
#[tokio::test]
async fn snapshot_never_blocks_the_hot_path() {
    const CLIENTS: usize = 50;
    let shared = counted_setup(|cfg| {
        cfg.upstreams.get_mut("main").unwrap().upstream_max = 5;
        cfg.pools[0].pool_size = 5;
    })
    .await;
    let mut clients = Vec::new();
    for _ in 0..CLIENTS {
        clients.push(logged_in(&shared).await);
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let running: Vec<_> = clients
        .into_iter()
        .map(|(mut c, session)| {
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut queries = 0;
                while queries == 0 || !stop.load(Ordering::SeqCst) {
                    send(&mut c, b'Q', b"select 1\0").await;
                    assert_eq!(until_ready(&mut c).await, "CZI");
                    queries += 1;
                }
                send(&mut c, b'X', b"").await;
                session.await.unwrap().unwrap();
                queries
            })
        })
        .collect();
    let watcher = shared.clone();
    tokio::task::spawn_blocking(move || {
        for _ in 0..1000 {
            let s = watcher.snapshot();
            let p = &s.pools[0];
            assert_eq!(
                p.clients_active + p.clients_waiting + p.clients_idle,
                CLIENTS
            );
            assert!(p.servers_active + p.servers_idle <= 5);
            assert!(s.servers.len() <= 5);
        }
    })
    .await
    .unwrap();
    stop.store(true, Ordering::SeqCst);
    let mut queries = 0;
    for client in running {
        queries += client.await.unwrap();
    }
    let end = shared.snapshot();
    assert_eq!(end.pools[0].queries_total, queries);
    assert_eq!(end.pools[0].transactions_total, queries);
    assert!(end.clients.is_empty());
}

/// Every failure counts, also those whose log line is held back; those without a pool count on the node.
#[tokio::test]
async fn login_outcomes_are_counted() {
    let shared = counted_setup(|_| {}).await;
    for database in ["d", "marker_db"] {
        for _ in 0..10 {
            assert_eq!(fail_login(&shared, database).await, "28P01");
        }
        for _ in 0..3 {
            assert_eq!(fail_login(&shared, database).await, "53300");
        }
    }
    let s = shared.snapshot();
    assert_eq!(s.pools.len(), 1, "one per configured pool");
    assert_eq!(s.pools[0].login_failures_total, 10);
    assert_eq!(s.pools[0].login_limited_total, 3);
    assert_eq!(s.node.login_failures_unknown_total, 10);
    assert_eq!(s.node.login_limited_unknown_total, 3);
    assert!(!format!("{s:?}").contains("marker_db"));
}

#[tokio::test]
async fn refusals_are_counted_by_reason() {
    let shared = counted_setup(|cfg| {
        cfg.node.max_clients = 1;
        cfg.node.max_unauthenticated = 1;
    })
    .await;
    let labels = shared
        .snapshot()
        .node
        .refused_total
        .map(|(reason, _)| reason);
    assert_eq!(
        labels,
        [
            "max_clients",
            "max_unauthenticated",
            "tls_required",
            "protocol"
        ]
    );
    let (mut c, session) = logged_in(&shared).await;
    for _ in 0..2 {
        assert_eq!(fail_login(&shared, "d").await, "53300");
    }
    assert_eq!(refusals(&shared), [2, 0, 0, 0]);
    let peer = "127.0.0.1:1".parse().unwrap();
    let held = shared.admit(peer).unwrap();
    for _ in 0..3 {
        assert!(shared.admit(peer).is_none());
    }
    drop(held);
    assert_eq!(refusals(&shared), [2, 3, 0, 0]);
    send(&mut c, b'?', b"").await;
    assert_eq!(error_of(&recv(&mut c).await).1, "08P01");
    assert!(session.await.unwrap().is_err());
    assert_eq!(refusals(&shared), [2, 3, 0, 1]);
}

#[tokio::test]
async fn client_timeouts_and_lost_transactions_are_counted() {
    let second = Duration::from_secs(1);
    let shared = counted_setup(|cfg| {
        cfg.node.idle_in_transaction_timeout = Some(second);
        cfg.node.startup_timeout = second;
    })
    .await;
    let (mut c, session) = logged_in(&shared).await;
    send(&mut c, b'Q', b"BEGIN\0").await;
    assert_eq!(until_ready(&mut c).await, "CZT");
    assert!(session.await.unwrap().is_err());
    let p = pool_now(&shared);
    assert_eq!(
        p.client_timeouts_total,
        [
            ("write", 0),
            ("idle_in_transaction", 1),
            ("idle_session", 0),
            ("message", 0)
        ]
    );
    assert_eq!(p.transactions_total, 1, "rolled back");
    assert_eq!((p.clients_active, p.clients_idle), (0, 0));

    let peer = "127.0.0.1:1".parse().unwrap();
    let (_silent, server_side) = tokio::io::duplex(64);
    let admitted = shared.admit(peer).unwrap();
    let ended = serve_client(server_side, peer, shared.clone(), admitted).await;
    assert!(ended.is_err());
    assert_eq!(shared.snapshot().node.startup_timeouts_total, 1);
}

#[tokio::test]
async fn failed_connects_are_counted() {
    let shared = counted_setup(|cfg| {
        // Nothing listens there.
        cfg.upstreams.get_mut("main").unwrap().port = 1;
    })
    .await;
    for _ in 0..2 {
        let (mut c, server_side) = tokio::io::duplex(64 * 1024);
        let peer = "127.0.0.1:1".parse().unwrap();
        let admitted = shared.admit(peer).unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        let proof = login_until_proof(&mut c).await;
        send(&mut c, b'p', &proof).await;
        assert!(session.await.unwrap().is_err());
    }
    let s = shared.snapshot();
    assert_eq!(s.pools[0].server_connect_errors_total, 2);
    assert_eq!(s.pools[0].server_connects_total, 0);
    assert_eq!(s.pools[0].wait_seconds.count, 2);
    assert_eq!((s.node.upstreams[0].servers, s.servers.len()), (0, 0));
}

/// An upstream that accepts connections and never answers shows in the wait and as a failed connect, although the
/// checkout ends before `connect_timeout` does.
#[tokio::test]
async fn a_silent_upstream_is_seen_in_the_wait_and_the_connect_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let shared = counted_setup(|cfg| {
        cfg.upstreams.get_mut("main").unwrap().port = port;
        cfg.node.query_wait_timeout = Duration::from_millis(600);
    })
    .await;
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    let peer = "127.0.0.1:1".parse().unwrap();
    let admitted = shared.admit(peer).unwrap();
    let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
    let proof = login_until_proof(&mut c).await;
    send(&mut c, b'p', &proof).await;
    assert!(session.await.unwrap().is_err());
    let p = pool_now(&shared);
    // Above half a second, at most two.
    assert_eq!((p.wait_seconds.count, p.wait_seconds.buckets[4].1), (1, 0));
    assert_eq!(p.wait_seconds.buckets[5].1, 1);
    assert!(p.wait_seconds.sum_seconds >= 0.6);
    assert_eq!(p.server_connect_errors_total, 1);
    assert_eq!((p.wait_timeouts_total, p.server_connects_total), (1, 0));
}

/// The server connection is back in its pool before the client is told, and the client is not shown as holding it
/// while it does not read the error.
#[tokio::test]
async fn a_client_whose_parameters_were_rejected_is_idle() {
    let shared = counted_setup(|_| {}).await;
    // Smaller than the error, so that the session stays in the middle of writing it.
    let (mut c, server_side) = tokio::io::duplex(16);
    let peer = "127.0.0.1:1".parse().unwrap();
    let admitted = shared.admit(peer).unwrap();
    let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
    let proof = login_until_proof_of(&mut c, "pw", "refused.name\0on\0").await;
    send(&mut c, b'p', &proof).await;
    // The end of SCRAM and AuthenticationOk.
    for _ in 0..2 {
        assert_eq!(recv(&mut c).await.tag, b'R');
    }
    becomes(&shared, "refused", |s| s.node.refused_total[3].1 == 1).await;
    let s = shared.snapshot();
    assert_eq!(s.clients[0].state, ClientState::Idle);
    let p = &s.pools[0];
    assert_eq!((p.clients_active, p.clients_idle), (0, 1));
    assert_eq!((p.servers_active, p.servers_idle), (0, 1));
    assert_eq!(
        (p.oldest_transaction_seconds, p.transactions_total),
        (0.0, 0)
    );
    assert_eq!(error_of(&recv(&mut c).await).1, "42704");
    assert!(session.await.unwrap().is_err());
}

/// What identifies a client is its pid; its cancel key is nowhere, nor is anything it says about itself.
#[tokio::test]
async fn a_snapshot_describes_node_and_clients_without_secrets() {
    let shared = memory_setup().await;
    let (mut c, _session) = logged_in(&shared).await;
    send(&mut c, b'P', &parse_payload("marker_name", 1000)).await;
    send(&mut c, b'S', b"").await;
    assert_eq!(until_ready(&mut c).await, "1ZI");
    send(&mut c, b'P', &parse_payload("", LIMIT)).await;
    expect_refusal(&mut c).await;
    let s = shared.snapshot();
    assert_eq!((s.node.clients, s.node.unauthenticated), (1, 0));
    assert_eq!(s.node.max_clients, 5000);
    assert_eq!(s.node.memory_limit, LIMIT);
    assert_eq!(s.node.memory_used, shared.memory_used());
    assert_eq!(s.node.memory_refusals_total, 1);
    assert_eq!((s.node.config_generation, &s.node.config_error), (1, &None));
    assert_eq!(s.node.version, env!("CARGO_PKG_VERSION"));
    assert!(s.node.started_at <= std::time::SystemTime::now());
    let upstream = &s.node.upstreams[0];
    assert_eq!(upstream.name, "main");
    assert_eq!((upstream.servers, upstream.upstream_max), (1, 2));
    let row = &s.clients[0];
    assert!(row.pid > 0);
    assert_eq!((row.database.as_str(), row.user.as_str()), ("d", "u"));
    assert_eq!(row.source, "127.0.0.1:1".parse().unwrap());
    assert_eq!((row.state, row.tls), (ClientState::Idle, false));
    assert!(row.connected_seconds >= row.state_seconds);
    let printed = format!("{s:?}");
    for secret in ["marker_name", "xxxx", "pw", "key"] {
        assert!(
            !printed.replace("key: PoolKey", "").contains(secret),
            "{secret}"
        );
    }
}

/// A connection the proxy has closed and the server has not is neither idle nor in use, and is counted until its time is
/// over.
#[tokio::test]
async fn a_connection_being_closed_has_a_state_of_its_own() {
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
        // Holds its end whatever comes.
        std::future::pending::<()>().await;
        drop(s);
    });
    let shared = Shared::new(Arc::new(config(port)), UpstreamConnector);
    let shared = Arc::new(shared.await.unwrap());
    let (_client, _session) = logged_in(&shared).await;
    shared.registry.close_idle();
    let s = shared.snapshot();
    let p = &s.pools[0];
    let counts = (p.servers_active, p.servers_idle, p.servers_closing);
    assert_eq!(counts, (0, 0, 1));
    let row = &s.servers[0];
    assert_eq!((row.state, row.idle_seconds), (ServerState::Closing, 0.0));
    assert_eq!(row.state.name(), "closing");
    assert_eq!(s.node.upstreams[0].servers, 1);
    assert_eq!(p.server_close_timeouts_total, 0);
    becomes(&shared, "given up", |s| s.node.upstreams[0].servers == 0).await;
    let s = shared.snapshot();
    assert_eq!((s.servers.len(), s.pools[0].servers_closing), (0, 0));
    let p = &s.pools[0];
    assert_eq!((p.server_close_timeouts_total, p.server_lost_total), (1, 0));
}
