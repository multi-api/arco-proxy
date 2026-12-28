use super::*;

/// Sockets admitted at the same moment never exceed the cap, and every place comes back.
#[tokio::test]
async fn admit_grants_exactly_the_cap_under_contention() {
    const CAP: usize = 7;
    const THREADS: usize = 16;
    let cfg = Arc::new(config(1));
    let shared = Shared::new(cfg, UpstreamConnector).await.unwrap();
    // Below the validated minimum, so that the threads crowd the last places.
    let few = |c: &mut Config| c.node.max_unauthenticated = CAP;
    shared.registry.force_config(few);
    for _ in 0..100 {
        let start = std::sync::Barrier::new(THREADS);
        let guards: Vec<Unauthenticated> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        (0..CAP)
                            .filter_map(|_| shared.admit("127.0.0.1:1".parse().unwrap()))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            threads
                .into_iter()
                .flat_map(|t| t.join().unwrap())
                .collect()
        });
        assert_eq!(guards.len(), CAP);
        assert_eq!(shared.unauthenticated(), CAP);
        drop(guards);
        assert_eq!(shared.unauthenticated(), 0);
    }
}

/// Two clients pass the early check for room and answer the challenge; only the first to prove its password gets
/// the one place. Until then neither counts as a client.
#[tokio::test]
async fn the_place_of_a_client_is_taken_with_the_proof() {
    let (shared, _pool, _log) = stall_setup_with(|n| {
        n.max_clients = 1;
        n.max_unauthenticated = 2;
    })
    .await;
    let connect = || {
        let (c, server_side) = tokio::io::duplex(64 * 1024);
        let admitted = shared.admit("127.0.0.1:1".parse().unwrap()).unwrap();
        let peer = "127.0.0.1:1".parse().unwrap();
        let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
        (c, session)
    };
    let ((mut a, a_session), (mut b, b_session)) = (connect(), connect());
    assert!(
        shared.admit("127.0.0.1:1".parse().unwrap()).is_none(),
        "the cap is reached"
    );
    let proof_a = login_until_proof(&mut a).await;
    let proof_b = login_until_proof(&mut b).await;
    assert_eq!((shared.unauthenticated(), shared.clients()), (2, 0));

    send(&mut a, b'p', &proof_a).await;
    while recv(&mut a).await.tag != b'Z' {}
    assert_eq!((shared.unauthenticated(), shared.clients()), (1, 1));
    assert!(
        shared.admit("127.0.0.1:1".parse().unwrap()).is_some(),
        "the login made room"
    );

    send(&mut b, b'p', &proof_b).await;
    assert_eq!(
        error_of(&recv(&mut b).await),
        ("FATAL".into(), "53300".into())
    );
    let refused = b_session.await.unwrap();
    assert!(matches!(
        refused,
        Err(SessionError::Refused("too many clients"))
    ));
    assert_eq!((shared.unauthenticated(), shared.clients()), (0, 1));

    drop(a);
    a_session.await.unwrap().unwrap();
    assert_eq!(shared.open_sockets(), 0);
}

/// A socket that sends nothing, one that leaves and one with a CancelRequest all give their place back.
#[tokio::test]
async fn a_startup_that_ends_without_a_login_gives_its_place_back() {
    let (shared, _pool, _log) =
        stall_setup_with(|n| n.startup_timeout = Duration::from_millis(200)).await;
    let cancel = [0, 0, 0, 16, 0x04, 0xD2, 0x16, 0x2E, 0, 0, 0, 1, 0, 0, 0, 1];
    for (sent, leaves) in [(&[][..], false), (&[0, 0][..], true), (&cancel[..], false)] {
        let (mut c, server_side) = tokio::io::duplex(1024);
        let admitted = shared.admit("127.0.0.1:1".parse().unwrap()).unwrap();
        assert_eq!((shared.unauthenticated(), shared.clients()), (1, 0));
        c.write_all(sent).await.unwrap();
        let client = (!leaves).then_some(c);
        let peer = "127.0.0.1:1".parse().unwrap();
        let ended = serve_client(server_side, peer, shared.clone(), admitted).await;
        match (sent.len(), &ended) {
            (0, Err(SessionError::StartupTimeout))
            | (2, Err(SessionError::Client(_)))
            | (16, Ok(())) => {}
            _ => panic!("{sent:?}: {ended:?}"),
        }
        assert_eq!(shared.open_sockets(), 0);
        drop(client);
    }
}

fn pool_of(shared: &Shared<UpstreamConnector>) -> Arc<Pool<UpstreamConnector>> {
    shared.registry.pool(&config(1).pools[0].key).unwrap()
}

/// Clients that have a place in the pool.
fn places(pool: &Pool<UpstreamConnector>) -> usize {
    pool.counters().clients.load(Ordering::SeqCst)
}

async fn limit_becomes(shared: &Shared<UpstreamConnector>, limit: Option<usize>) {
    reconfigure(shared, |c| c.pools[0].max_clients = limit).await;
}

/// Logins that race for the last places of a pool get exactly those, the count is never above the limit, and a refused
/// one leaves the node nothing to count.
#[tokio::test]
async fn racing_logins_get_exactly_the_places_of_the_pool() {
    const LIMIT: usize = 7;
    const THREADS: usize = 16;
    let mut cfg = config(1);
    cfg.pools[0].max_clients = Some(LIMIT);
    let shared = Shared::new(Arc::new(cfg), UpstreamConnector).await.unwrap();
    let pool = pool_of(&shared);
    for _ in 0..200 {
        let start = std::sync::Barrier::new(THREADS);
        let got: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let mut got = Vec::new();
                        for _ in 0..LIMIT {
                            got.extend(shared.take_places(&pool).ok());
                            assert!(places(&pool) <= LIMIT, "past the limit");
                        }
                        got
                    })
                })
                .collect();
            let threads = threads.into_iter();
            threads.flat_map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(got.len(), LIMIT);
        assert_eq!((places(&pool), shared.clients()), (LIMIT, LIMIT));
        drop(got);
        assert_eq!((places(&pool), shared.clients()), (0, 0));
    }
}

/// The limit is the one in force when the password has been proved. The refusal is all the client gets, and until it has
/// read it, it holds a place of those that have not logged in and no other.
#[tokio::test]
async fn a_full_pool_refuses_after_the_proof() {
    let (shared, _) = named_setup("one").await;
    let pool = pool_of(&shared);
    let (_one, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(places(&pool), 1);

    let (mut c, server_side) = tokio::io::duplex(16);
    let peer = "127.0.0.1:1".parse().unwrap();
    let admitted = shared.admit(peer).unwrap();
    let session = tokio::spawn(serve_client(server_side, peer, shared.clone(), admitted));
    let proof = login_until_proof(&mut c).await;
    assert_eq!((places(&pool), shared.clients()), (1, 1));
    limit_becomes(&shared, Some(1)).await;
    send(&mut c, b'p', &proof).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while pool.counters().clients_refused.get() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("refused");
    // It does not read, so the refusal is still being written.
    assert!(!session.is_finished());
    assert_eq!((places(&pool), shared.clients()), (1, 1));
    assert_eq!(shared.unauthenticated(), 1);

    let refusal = recv(&mut c).await;
    assert_eq!(error_of(&refusal), ("FATAL".into(), "53300".into()));
    let text = String::from_utf8_lossy(&refusal.payload).into_owned();
    let message = "too many clients for this pool (max_clients)";
    assert!(text.contains(&format!("\0M{message}\0")), "{text}");
    assert!(read_message(&mut c, &mut BytesMut::new()).await.is_err());
    let ended = session.await.unwrap();
    assert!(matches!(ended, Err(SessionError::Refused(m)) if m == message));
    assert_eq!(pool.counters().clients_refused.get(), 1);
    // The counters of the node are of its own limits.
    assert_eq!(refusals(&shared), [0; 4]);

    // A wrong password is a wrong password.
    let refused = login_with(&shared, "wrong").await;
    assert_eq!(refused.unwrap_err(), wrong_password());
    limit_becomes(&shared, None).await;
    assert!(login_with(&shared, "pw").await.is_ok());
}

/// However a session ends, its places come back, each once.
#[tokio::test]
async fn every_end_of_a_session_gives_its_places_back() {
    let (shared, pool, _log) =
        stall_setup_with(|n| n.client_write_timeout = Duration::from_millis(200)).await;
    let given_back = async |what: &str| {
        let back = async {
            while (places(&pool), shared.clients()) != (0, 0) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let back = tokio::time::timeout(Duration::from_secs(5), back).await;
        assert!(back.is_ok(), "{what}: {}", places(&pool));
    };
    let logged_in = async || {
        let (mut c, session) = connect(&shared);
        login(&mut c).await;
        assert_eq!((places(&pool), shared.clients()), (1, 1));
        (c, session)
    };

    let (mut c, _session) = logged_in().await;
    send(&mut c, b'X', b"").await;
    given_back("Terminate").await;

    let (c, _session) = logged_in().await;
    drop(c);
    given_back("a client that is gone").await;

    let (mut c, _session) = logged_in().await;
    send(&mut c, b'?', b"").await;
    given_back("an invalid message").await;

    let (_c, session) = stalled_client(&shared, b"BEGIN; SELECT big\0").await;
    given_back("a client that does not read").await;
    assert!(matches!(
        session.await.unwrap(),
        Err(SessionError::ClientTimeout(_))
    ));

    let (_c, session) = logged_in().await;
    session.abort();
    given_back("a task that is dropped").await;

    // Accepted, and refused for a startup parameter.
    let (mut c, _session) = connect(&shared);
    let proof = login_until_proof_of(&mut c, "pw", "replication\0true\0").await;
    assert!(finish_login(&mut c, &proof).await.is_err());
    given_back("a refused startup parameter").await;

    let (_c, _session) = logged_in().await;
    shared.begin_shutdown();
    given_back("a shutdown").await;
}

/// The count of a (database, user) goes on when its pool is removed and added again, for as long as a client is left.
#[tokio::test]
async fn the_places_of_a_pool_outlive_its_removal() {
    let (shared, _) = named_setup("one").await;
    limit_becomes(&shared, Some(1)).await;
    let (mut old, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut old, b"BEGIN\0").await.1, b'T');
    let whole = shared.config();
    // The second time it comes back to another database on the server, too.
    for (password, database) in [("pw", None), ("new", Some("elsewhere"))] {
        reconfigure(&shared, |c| c.pools.clear()).await;
        reconfigure(&shared, |c| {
            *c = Config::clone(&whole);
            c.pools[0].password = Secret::new(password.into());
            if let Some(database) = database {
                c.pools[0].upstream_database = database.into();
            }
        })
        .await;
        assert_eq!(places(&pool_of(&shared)), 1);
        let refused = login_with(&shared, password).await.unwrap_err();
        assert_eq!(refused, ("FATAL".into(), "53300".into()));
    }
    assert_eq!(answer(&mut old, b"COMMIT\0").await.1, b'I');
    expect_removed(&mut old).await;
    let pool = pool_of(&shared);
    assert_eq!(places(&pool), 0);
    let (_new, _) = login_with(&shared, "new").await.unwrap();
    assert_eq!(places(&pool), 1);
    assert_eq!(pool.counters().clients_refused.get(), 2);
}
