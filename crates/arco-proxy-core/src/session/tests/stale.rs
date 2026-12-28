use super::*;

/// The batch stays reserved while it may be needed again, and is given back once.
#[tokio::test]
async fn a_batch_sent_again_is_reserved_until_its_outcome_is_known() {
    let (shared, server, mut c) = stale_setup(Quirk::None, 0).await;
    let stored = shared.memory_used();
    run_statement(&mut c).await;
    // The server has the whole first send and has not answered it.
    while *server.log.lock().unwrap() != "B" {
        tokio::task::yield_now().await;
    }
    assert!(shared.memory_used() > stored + 1000);
    server.binds.add_permits(2);
    assert_eq!(until_ready(&mut c).await, "2nCZI");
    assert_eq!(shared.memory_used(), stored);
    assert_eq!(*server.log.lock().unwrap(), "BDESCSPBDES");
    assert_eq!(connections(&shared), 1);
}

/// The first reply to an `Execute` ends the chance of a second send, but the batch is still held until it is
/// written: it stays reserved until then.
#[tokio::test]
async fn a_batch_still_being_written_stays_reserved() {
    const BINDS: usize = 32;
    const LEN: usize = 1024 * 1024;
    let (shared, server, mut c) = stale_setup(Quirk::Fresh, 1).await;
    let stored = shared.memory_used();
    send(&mut c, b'D', b"Ss\0").await;
    for _ in 0..BINDS {
        send(&mut c, b'B', &bind_payload(LEN)).await;
        send(&mut c, b'E', &[0; 5]).await;
    }
    send(&mut c, b'S', b"").await;
    // The server has run the first statement and reads no further than the second.
    for tag in *b"n2CN" {
        assert_eq!(recv(&mut c).await.tag, tag);
    }
    assert!(
        server.log.lock().unwrap().len() <= 4,
        "the server went on reading"
    );
    let used = shared.memory_used();
    assert!(used > stored + BINDS * LEN, "only {used} bytes reserved");
    server.binds.add_permits(BINDS - 1);
    assert_eq!(
        until_ready(&mut c).await,
        format!("{}ZI", "2CN".repeat(BINDS - 1))
    );
    assert_eq!(shared.memory_used(), stored);
}

/// What the server says on its own account after the error reaches the client once.
#[tokio::test]
async fn notices_after_the_stale_error_are_kept() {
    let (_shared, server, mut c) = stale_setup(Quirk::StatusAfter, 2).await;
    run_statement(&mut c).await;
    assert_eq!(until_ready(&mut c).await, "SN2nCZI");
    assert_eq!(*server.log.lock().unwrap(), "BDESCSPBDES");
}

/// Where the second send is ruled out the client gets the error, and the connection goes.
#[tokio::test]
async fn a_batch_that_cannot_be_sent_again_reports_the_error() {
    for (quirk, sent, seen) in [
        (Quirk::StatusBefore, "BDES", "SEZI"),
        (Quirk::CloseFails, "BDESCS", "EZI"),
        (Quirk::NotIdle, "BDES", "EZE"),
    ] {
        let (shared, server, mut c) = stale_setup(quirk, 2).await;
        let stored = shared.memory_used();
        run_statement(&mut c).await;
        assert_eq!(until_ready(&mut c).await, seen);
        assert_eq!(*server.log.lock().unwrap(), sent);
        assert_eq!(shared.memory_used(), stored);
        let p = pool_now(&shared);
        assert_eq!((p.stale_statements_total, p.reprepared_total), (1, 0));
        assert_eq!(p.queries_total, 1);
        if quirk == Quirk::NotIdle {
            assert_eq!((p.transactions_total, p.server_lost_total), (1, 0));
            assert_eq!(connections(&shared), 1, "held by the failed transaction");
            drop(c);
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while connections(&shared) > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the connection is discarded");
        // The `Parse` that prepared the statement was a transaction of its own.
        becomes(&shared, "counted", |s| {
            let p = &s.pools[0];
            (p.transactions_total, p.server_lost_total) == (2, 1)
        })
        .await;
    }
}
