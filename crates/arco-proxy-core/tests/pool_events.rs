//! The log lines of pools that change. A binary of its own: the log is one per process.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arco_proxy_core::Secret;
use arco_proxy_core::config::{Config, NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls};
use arco_proxy_core::log::{self, Level};
use arco_proxy_core::pool::{Connector, Registry, ServerSettings};
use arco_proxy_core::server::ServerError;

struct Never;

impl Connector for Never {
    type Conn = ();
    fn belongs_to(_: &(), _: &PoolKey) -> bool {
        true
    }
    async fn connect(
        &self,
        _: &Upstream,
        _: &PoolConfig,
        _: ServerSettings,
    ) -> Result<(), ServerError> {
        Err(ServerError::Timeout)
    }
}

#[derive(Clone, Default)]
struct Out(Arc<Mutex<Vec<u8>>>);

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn pool(database: &str, password: &str) -> PoolConfig {
    PoolConfig {
        key: PoolKey {
            database: database.into(),
            user: "u".into(),
        },
        upstream: "main".into(),
        upstream_database: database.into(),
        password: Secret::new(password.into()),
        pool_size: 1,
        max_clients: None,
    }
}

#[tokio::test]
async fn each_change_of_a_pool_is_logged_once_and_without_its_password() {
    let upstream = Upstream {
        host: "h".into(),
        port: 5432,
        upstream_max: 5,
        tls: UpstreamTls::Disable,
    };
    let old = Config {
        node: NodeConfig::default(),
        upstreams: BTreeMap::from([("main".to_string(), upstream)]),
        pools: vec![
            pool("kept", "marker1"),
            pool("gone", "marker1"),
            pool("same", "marker1"),
        ],
        admin: None,
        http: None,
    };
    let registry = Registry::new(&old, Never).unwrap();
    let mut new = old.clone();
    new.pools.remove(1);
    new.pools[0].password = Secret::new("marker2".into());
    new.pools[0].pool_size = 2;
    new.pools[0].max_clients = Some(9);
    new.pools.push(pool("fresh", "marker3"));

    let out = Out::default();
    log::init(Level::Info, Box::new(out.clone()));
    let diff = old.diff(&new);
    registry.apply(Arc::new(new), &diff).await.unwrap();
    let kept = registry.pool(&old.pools[0].key).unwrap();
    kept.resume();
    kept.pause().await;
    kept.pause().await;
    kept.resume();
    kept.resume();
    assert!(log::flush(Duration::from_secs(10)));

    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    assert!(!text.contains("marker"), "{text}");
    let lines: Vec<&str> = text
        .lines()
        .map(|l| {
            assert!(l.contains("\"level\":\"info\""), "{l}");
            &l[l.find("\"event\"").unwrap()..]
        })
        .collect();
    assert_eq!(
        lines,
        [
            r#""event":"pool_removed","database":"gone","user":"u"}"#,
            r#""event":"pool_added","database":"fresh","user":"u"}"#,
            r#""event":"pool_changed","database":"kept","user":"u","size":true,"password":true,"target":false,"clients":true}"#,
            r#""event":"pool_paused","database":"kept","user":"u"}"#,
            r#""event":"pool_resumed","database":"kept","user":"u"}"#,
        ]
    );
}
