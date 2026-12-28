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
