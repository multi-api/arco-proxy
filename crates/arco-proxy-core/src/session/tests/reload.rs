use super::*;

#[tokio::test]
async fn a_new_password_is_required_at_once() {
    let (shared, _) = named_setup("one").await;
    let (mut before, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut before, b"BEGIN\0").await, ("one".into(), b'T'));
    // One has its challenge when the password changes.
    let (mut halfway, _session) = connect(&shared);
    let proof = login_until_proof(&mut halfway).await;
    reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;

    let refused = finish_login(&mut halfway, &proof).await;
    assert_eq!(refused.unwrap_err(), wrong_password());
    let refused = login_with(&shared, "pw").await;
    assert_eq!(refused.unwrap_err(), wrong_password());
    // Room for the login of `new`, which needs a connection of its own.
    assert_eq!(answer(&mut before, b"COMMIT\0").await.1, b'I');
    assert!(login_with(&shared, "new").await.is_ok());
    assert_eq!(answer(&mut before, b"SELECT\0").await, ("one".into(), b'I'));
    let pool = pool_now(&shared);
    assert_eq!(
        (pool.login_failures_total, pool.server_connects_total),
        (2, 2)
    );
}

/// A key at its limit of wrong passwords stays there when the password changes.
#[tokio::test]
async fn the_login_limit_outlives_a_password_change() {
    let (shared, _) = named_setup("one").await;
    for _ in 0..10 {
        let refused = login_with(&shared, "wrong").await;
        assert_eq!(refused.unwrap_err(), wrong_password());
    }
    reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
    // Refused before a challenge.
    let (mut c, _session) = connect(&shared);
    let mut body = 196_608u32.to_be_bytes().to_vec();
    body.extend_from_slice(b"user\0u\0database\0d\0\0");
    c.write_all(&((body.len() + 4) as u32).to_be_bytes())
        .await
        .unwrap();
    c.write_all(&body).await.unwrap();
    assert_eq!(error_of(&recv(&mut c).await).1, "53300");
}

#[tokio::test]
async fn clients_of_a_removed_pool_are_closed_outside_a_transaction() {
    let (shared, _) = named_setup("one").await;
    let (mut busy, _) = login_with(&shared, "pw").await.unwrap();
    let (mut idle, _) = login_with(&shared, "pw").await.unwrap();
    let (mut waiting, _) = login_with(&shared, "pw").await.unwrap();
    let (mut halfway, _session) = connect(&shared);
    let proof = login_until_proof(&mut halfway).await;
    assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
    send(&mut waiting, b'Q', b"SELECT\0").await;
    becomes(&shared, "waiting", |s| s.pools[0].clients_waiting == 1).await;

    reconfigure(&shared, |c| c.pools.clear()).await;
    expect_removed(&mut waiting).await;
    let refused = finish_login(&mut halfway, &proof).await;
    assert_eq!(refused.unwrap_err(), wrong_password());
    let refused = login_with(&shared, "pw").await;
    assert_eq!(refused.unwrap_err(), wrong_password());
    let s = shared.snapshot();
    assert_eq!(s.node.login_failures_unknown_total, 2);
    assert_eq!(s.pools[0].login_failures_total, 0);

    // Told though it asks for nothing.
    expect_removed(&mut idle).await;

    // Inside its transaction the client goes on, and gets the reply that ends it.
    assert_eq!(answer(&mut busy, b"BEGIN again\0").await.1, b'T');
    becomes(&shared, "left by the others", |s| s.clients.len() == 1).await;
    let s = shared.snapshot();
    assert_eq!((s.pools.len(), s.pools[0].clients_active), (1, 1));
    assert_eq!(s.node.upstreams[0].servers, 1);
    assert_eq!(answer(&mut busy, b"COMMIT\0").await, ("one".into(), b'I'));
    expect_removed(&mut busy).await;
    becomes(&shared, "forgotten", |s| s.pools.is_empty()).await;
    becomes(&shared, "let go of", |s| s.node.upstreams[0].servers == 0).await;
}

/// A pool that comes back while a client of its former self is in a transaction has one row, with the counters of
/// both.
#[tokio::test]
async fn a_pool_that_comes_back_has_one_row() {
    let (shared, _) = named_setup("one").await;
    let (mut old, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut old, b"BEGIN\0").await.1, b'T');
    let whole = shared.config();
    reconfigure(&shared, |c| c.pools.clear()).await;
    reconfigure(&shared, |c| {
        *c = Config::clone(&whole);
        c.upstreams.get_mut("main").unwrap().upstream_max = 3;
    })
    .await;
    let (mut new, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut new, b"BEGIN\0").await.1, b'T');
    let s = shared.snapshot();
    assert_eq!((s.pools.len(), s.servers.len()), (1, 2));
    let row = &s.pools[0];
    assert_eq!((row.clients_active, row.servers_active), (2, 2));
    assert_eq!(row.queries_total, 2);
    assert_eq!(answer(&mut old, b"COMMIT\0").await.1, b'I');
    expect_removed(&mut old).await;
    assert_eq!(answer(&mut new, b"COMMIT\0").await.1, b'I');
    assert_eq!(answer(&mut new, b"SELECT\0").await.1, b'I');
}

#[tokio::test]
async fn a_new_target_serves_the_next_transaction_and_cancels_reach_the_old_one() {
    let (shared, old_cancels) = named_setup("one").await;
    let (port, new_cancels) = named_server("two").await;
    let (mut c, messages) = login_with(&shared, "pw").await.unwrap();
    let key = messages.iter().find(|m| m.tag == b'K').unwrap().clone();
    assert_eq!(answer(&mut c, b"BEGIN\0").await, ("one".into(), b'T'));
    reconfigure(&shared, |c| {
        c.upstreams.get_mut("main").unwrap().port = port
    })
    .await;

    let mut packet = (12 + key.payload.len() as u32 - 4).to_be_bytes().to_vec();
    packet.extend_from_slice(&80_877_102u32.to_be_bytes());
    packet.extend_from_slice(&key.payload);
    let (mut cancel, _session) = connect(&shared);
    cancel.write_all(&packet).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while old_cancels.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the cancel follows the connection");

    assert_eq!(answer(&mut c, b"BEGIN\0").await, ("one".into(), b'T'));
    assert_eq!(answer(&mut c, b"COMMIT\0").await, ("one".into(), b'I'));
    // The next statement of the same client runs on the new server, and it is told what differs there.
    send(&mut c, b'Q', b"SELECT\0").await;
    let status = recv(&mut c).await;
    assert_eq!(&status.payload[..], b"server_version\0two\0");
    assert_eq!(&recv(&mut c).await.payload[..], b"two\0");
    assert_eq!(recv(&mut c).await.tag, b'Z');
    let (_later, messages) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(&messages[0].payload[..], b"server_version\0two\0");
    assert_eq!(new_cancels.load(Ordering::SeqCst), 0);
}

/// Nothing the old server said is told to a client that logs in after the change, even before anyone connected to
/// the new one.
#[tokio::test]
async fn the_first_login_after_a_new_target_learns_from_the_new_server() {
    let (shared, _) = named_setup("one").await;
    let (port, _) = named_server("two").await;
    login_with(&shared, "pw").await.unwrap();
    reconfigure(&shared, |c| {
        c.upstreams.get_mut("main").unwrap().port = port
    })
    .await;
    let (_c, messages) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(&messages[0].payload[..], b"server_version\0two\0");
    // A new password there is not a new target.
    reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
    let (_c, messages) = login_with(&shared, "new").await.unwrap();
    assert_eq!(&messages[0].payload[..], b"server_version\0two\0");
    assert_eq!(pool_now(&shared).server_connects_total, 2);
}

#[tokio::test]
async fn a_paused_pool_accepts_logins_after_its_password_changed() {
    let (shared, _) = named_setup("one").await;
    login_with(&shared, "pw").await.unwrap();
    let pool = shared.registry.pool(&shared.config().pools[0].key).unwrap();
    pool.pause().await;
    reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
    let login = tokio::time::timeout(Duration::from_secs(5), login_with(&shared, "new"));
    let (mut c, _) = login.await.expect("before the resume").unwrap();
    assert!(pool.is_paused());
    assert_eq!(pool_now(&shared).server_connects_total, 1);
    pool.resume();
    assert_eq!(answer(&mut c, b"SELECT\0").await, ("one".into(), b'I'));
}

/// Nothing is known of the new target and nothing can be learned: rather no login than the values of another server.
#[tokio::test]
async fn a_login_waits_while_a_pool_pointed_elsewhere_is_paused() {
    let (shared, _) = named_setup("one").await;
    login_with(&shared, "pw").await.unwrap();
    let pool = shared.registry.pool(&shared.config().pools[0].key).unwrap();
    pool.pause().await;
    reconfigure(&shared, |c| {
        c.pools[0].upstream_database = "d2".into();
        c.node.query_wait_timeout = Duration::from_millis(200);
    })
    .await;
    let start = Instant::now();
    let refused = login_with(&shared, "pw").await.unwrap_err();
    assert_eq!(refused, ("FATAL".into(), "53300".into()));
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert_eq!(pool_now(&shared).wait_timeouts_total, 1);
    pool.resume();
    assert!(login_with(&shared, "pw").await.is_ok());
}

/// A standby promoted in place says so on the connections it has: clients that look for a primary decide at login.
/// What else changes on a connection may be the doing of its client, and is not told to others.
#[tokio::test]
async fn a_promotion_is_told_to_later_logins() {
    let (shared, _) = named_setup("one").await;
    let (mut c, _) = login_with(&shared, "pw").await.unwrap();
    send(&mut c, b'Q', b"PROMOTE\0").await;
    while recv(&mut c).await.tag != b'Z' {}
    let (_later, messages) = login_with(&shared, "pw").await.unwrap();
    let told: Vec<_> = messages.iter().filter(|m| m.tag == b'S').collect();
    let told: Vec<_> = told.iter().map(|m| &m.payload[..]).collect();
    let expected: [&[u8]; 2] = [b"in_hot_standby\0off\0", b"server_version\0one\0"];
    assert_eq!(told, expected);
}

/// A client logged in before a setting changed obeys the new value at its next wait.
#[tokio::test]
async fn settings_are_read_when_they_are_needed() {
    let (shared, _) = named_setup("one").await;
    let (mut busy, _) = login_with(&shared, "pw").await.unwrap();
    let (mut other, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
    reconfigure(&shared, |c| {
        c.node.query_wait_timeout = Duration::from_millis(100);
        c.node.idle_in_transaction_timeout = Some(Duration::from_secs(1));
        c.node.max_clients = 2;
    })
    .await;
    let start = Instant::now();
    send(&mut other, b'Q', b"SELECT\0").await;
    assert_eq!(error_of(&recv(&mut other).await).1, "53300");
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!(recv(&mut other).await.tag, b'Z');
    assert_eq!(shared.snapshot().node.max_clients, 2);
    assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
    assert_eq!(error_of(&recv(&mut busy).await).1, "25P03");
}

#[tokio::test]
async fn a_paused_pool_accepts_logins_and_holds_their_queries() {
    let (shared, _) = named_setup("one").await;
    login_with(&shared, "pw").await.unwrap();
    let key = shared.config().pools[0].key.clone();
    let pool = shared.registry.pool(&key).unwrap();
    pool.pause().await;
    let (mut c, _) = login_with(&shared, "pw").await.unwrap();
    send(&mut c, b'Q', b"SELECT\0").await;
    becomes(&shared, "waiting", |s| s.pools[0].clients_waiting == 1).await;
    let row = pool_now(&shared);
    assert_eq!(
        (row.paused, row.servers_active + row.servers_idle),
        (true, 0)
    );
    pool.resume();
    assert_eq!(&recv(&mut c).await.payload[..], b"one\0");
    assert!(!pool_now(&shared).paused);
}

/// A replaced configuration holds the old passwords: nothing may keep it, not even a client that says nothing.
#[tokio::test]
async fn an_idle_client_does_not_keep_a_replaced_configuration() {
    let (shared, _) = named_setup("one").await;
    let (mut idle, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut idle, b"SELECT\0").await.1, b'I');
    let old = Arc::downgrade(&shared.config());
    reconfigure(&shared, |c| c.pools[0].password = Secret::new("new".into())).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while old.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the old configuration is dropped");
    assert_eq!(answer(&mut idle, b"SELECT\0").await.1, b'I');
}

/// Nor does a removed pool, though a client may stay in a transaction there: neither the configuration, with
/// everyone's passwords, nor its own password.
#[tokio::test]
async fn a_removed_pool_does_not_keep_the_configuration() {
    let (shared, _) = named_setup("one").await;
    let (mut busy, _) = login_with(&shared, "pw").await.unwrap();
    assert_eq!(answer(&mut busy, b"BEGIN\0").await.1, b'T');
    let key = shared.config().pools[0].key.clone();
    let pool = shared.registry.pool(&key).unwrap();
    let old = Arc::downgrade(&shared.config());
    reconfigure(&shared, |c| c.pools.clear()).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while old.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the old configuration is dropped");
    assert_eq!(pool.config().password.expose(), "");
    assert_eq!(answer(&mut busy, b"COMMIT\0").await.1, b'I');
    expect_removed(&mut busy).await;
}

#[tokio::test]
async fn a_reload_counts_and_an_invalid_one_only_says_why() {
    let (shared, _) = named_setup("one").await;
    let state = || {
        let node = shared.snapshot().node;
        (node.config_generation, node.config_error)
    };
    let old = shared.config();
    let mut new = Config::clone(&old);
    new.pools.push(new.pools[0].clone());
    new.node.max_clients = 7;
    assert!(matches!(
        shared.reload(new.clone()).await,
        Err(ConfigError::DuplicatePool(_))
    ));
    assert_eq!(state(), (1, Some("duplicate pool d/u".into())));
    assert!(Arc::ptr_eq(&old, &shared.config()), "nothing changed");

    // The proxy could not be started with it.
    new.pools.pop();
    new.node.client_tls = Some(ClientTls {
        cert_pem: b"marker".to_vec(),
        key_pem: Secret::new("marker".into()),
        required: false,
    });
    let refused = shared.reload(new.clone()).await.unwrap_err();
    assert_eq!(refused.field(), Some("node.tls.cert_file"));
    assert!(!state().1.unwrap().contains("marker"));
    assert_eq!(shared.config().node.max_clients, 5000);

    new.node.client_tls = None;
    new.node.listen.set_port(1);
    let diff = shared.reload(new.clone()).await.unwrap();
    assert_eq!(diff.node.settings, ["max_clients"]);
    assert_eq!(diff.restart_required, ["node.listen"]);
    assert_eq!(state(), (2, None));
    assert_eq!(shared.config().node.max_clients, 7);
    // What needs a restart is reported as long as it differs.
    let diff = shared.reload(new).await.unwrap();
    assert_eq!(diff.restart_required, ["node.listen"]);
    assert!(diff.node.settings.is_empty());
    assert_eq!(state().0, 3);
}

/// Neither the replaced configuration nor one that was refused stays in memory with its passwords.
#[tokio::test]
async fn a_reload_leaves_no_old_configuration() {
    let (shared, _) = named_setup("one").await;
    let (mut idle, _) = login_with(&shared, "pw").await.unwrap();
    let old = Arc::downgrade(&shared.config());
    let mut new = Config::clone(&shared.config());
    new.pools[0].password = Secret::new("new".into());
    new.node.listen.set_port(1);
    shared.reload(new).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while old.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the old configuration is dropped");
    assert_eq!(Arc::strong_count(&shared.config()), 2, "in force, and here");
    assert_eq!(answer(&mut idle, b"SELECT\0").await.1, b'I');
}

/// The first is still deriving verifiers when the second is asked for.
#[tokio::test]
async fn the_last_of_concurrent_reloads_wins() {
    let (shared, _) = named_setup("one").await;
    let mut first = Config::clone(&shared.config());
    for i in 0..20 {
        let mut pool = first.pools[0].clone();
        pool.key.user = format!("u{i}");
        first.pools.push(pool);
    }
    let mut last = Config::clone(&shared.config());
    last.node.max_clients = 7;
    let (a, b) = tokio::join!(shared.reload(first), shared.reload(last));
    assert_eq!(a.unwrap().added.len(), 20);
    assert_eq!(b.unwrap().removed.len(), 20);
    let config = shared.config();
    assert_eq!((config.pools.len(), config.node.max_clients), (1, 7));
    assert_eq!(shared.snapshot().node.config_generation, 3);
}
