use super::*;

#[tokio::test]
async fn copy_both_is_refused_without_hanging() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(copy_both_server(listener));
    let cfg = Arc::new(config(port));
    let shared = Arc::new(Shared::new(cfg, UpstreamConnector).await.unwrap());
    let pool = shared
        .registry
        .pool(&PoolKey {
            database: "d".into(),
            user: "u".into(),
        })
        .unwrap();
    let (mut c, server_side) = tokio::io::duplex(64 * 1024);
    let session = tokio::spawn(serve_client(
        server_side,
        "127.0.0.1:1".parse().unwrap(),
        shared.clone(),
        shared.admit("127.0.0.1:1".parse().unwrap()).unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        login(&mut c).await;

        // Outside a transaction: ERROR, the connection is dropped, the client stays.
        send(&mut c, b'Q', b"START_REPLICATION\0").await;
        assert_eq!(
            error_of(&recv(&mut c).await),
            ("ERROR".into(), "0A000".into())
        );
        let z = recv(&mut c).await;
        assert_eq!((z.tag, &z.payload[..]), (b'Z', &b"I"[..]));
        assert_eq!(
            pool.stats().active + pool.stats().idle,
            0,
            "connection discarded"
        );

        // Inside a transaction the transaction is lost with the connection: FATAL, client closed.
        send(&mut c, b'Q', b"BEGIN\0").await;
        assert_eq!(recv(&mut c).await.tag, b'C');
        assert_eq!(&recv(&mut c).await.payload[..], b"T");
        send(&mut c, b'Q', b"START_REPLICATION\0").await;
        assert_eq!(
            error_of(&recv(&mut c).await),
            ("FATAL".into(), "0A000".into())
        );
        assert!(
            read_message(&mut c, &mut BytesMut::new()).await.is_err(),
            "closed"
        );
    })
    .await
    .expect("the session must not hang on CopyBothResponse");
    let _ = session.await.unwrap();
    assert_eq!(pool.stats().active + pool.stats().idle, 0);
}
