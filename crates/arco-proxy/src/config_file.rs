//! TOML loader for `Config`. Task 6 (the binary's main) uses it.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use arco_proxy_core::config::{
    ClientTls, Config, ConfigError, NodeConfig, PoolConfig, PoolKey, Upstream, UpstreamTls,
};
use arco_proxy_core::secret::Secret;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    node: RawNode,
    #[serde(default)]
    upstreams: BTreeMap<String, RawUpstream>,
    #[serde(default)]
    pools: Vec<RawPool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawNode {
    listen: Option<std::net::SocketAddr>,
    max_clients: Option<usize>,
    tls: Option<RawClientTls>,
    query_wait_timeout: Option<String>,
    server_idle_timeout: Option<String>,
    server_lifetime: Option<String>,
    connect_timeout: Option<String>,
    prepared_cache_size: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClientTls {
    cert_file: String,
    key_file: String,
    #[serde(default)]
    required: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstream {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    upstream_max: usize,
    tls: Option<String>,
    ca_file: Option<String>,
}

fn default_port() -> u16 {
    5432
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPool {
    upstream: String,
    database: String,
    upstream_database: Option<String>,
    user: String,
    password: RawPassword,
    pool_size: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPassword {
    value: Option<String>,
    env: Option<String>,
    file: Option<String>,
    ssm: Option<String>,
}

pub(crate) fn load(path: &Path) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::Parse(format!("cannot read config file: {:?}", e.kind())))?;
    parse(&text, &|name| std::env::var(name).ok())
}

fn parse(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Config, ConfigError> {
    let raw: RawConfig =
        toml::from_str(text).map_err(|e| ConfigError::Parse(describe(text, &e)))?;

    let mut node = NodeConfig::default();
    let n = raw.node;
    if let Some(v) = n.listen {
        node.listen = v;
    }
    if let Some(v) = n.max_clients {
        node.max_clients = v;
    }
    if let Some(v) = n.prepared_cache_size {
        node.prepared_cache_size = v;
    }
    for (name, src, dst) in [
        (
            "node.query_wait_timeout",
            n.query_wait_timeout,
            &mut node.query_wait_timeout,
        ),
        (
            "node.server_idle_timeout",
            n.server_idle_timeout,
            &mut node.server_idle_timeout,
        ),
        (
            "node.server_lifetime",
            n.server_lifetime,
            &mut node.server_lifetime,
        ),
        (
            "node.connect_timeout",
            n.connect_timeout,
            &mut node.connect_timeout,
        ),
    ] {
        if let Some(s) = src {
            *dst = parse_duration(&s).ok_or_else(|| {
                ConfigError::Parse(format!(
                    "{name}: expected a duration like \"30s\", \"5m\", \"1h\" or \"500ms\""
                ))
            })?;
        }
    }
    if let Some(t) = n.tls {
        let cert_pem = read_file("node.tls.cert_file", &t.cert_file)?;
        let key = read_file("node.tls.key_file", &t.key_file)?;
        let key = String::from_utf8(key)
            .map_err(|_| ConfigError::Parse("node.tls.key_file: not valid UTF-8 PEM".into()))?;
        node.client_tls = Some(ClientTls {
            cert_pem,
            key_pem: Secret::new(key),
            required: t.required,
        });
    }

    let mut upstreams = BTreeMap::new();
    for (name, u) in raw.upstreams {
        let tls = match (u.tls.as_deref().unwrap_or("verify-full"), u.ca_file) {
            ("verify-full", ca) => {
                let extra = match ca {
                    Some(p) => Some(read_file(&format!("upstreams.{name}.ca_file"), &p)?),
                    None => None,
                };
                UpstreamTls::VerifyFull {
                    extra_ca_pem: extra,
                }
            }
            ("require" | "disable", Some(_)) => {
                return Err(ConfigError::Parse(format!(
                    "upstreams.{name}.ca_file: only valid with tls = \"verify-full\""
                )));
            }
            ("require", None) => UpstreamTls::Require,
            ("disable", None) => UpstreamTls::Disable,
            _ => {
                return Err(ConfigError::Parse(format!(
                    "upstreams.{name}.tls: expected \"verify-full\", \"require\" or \"disable\""
                )));
            }
        };
        upstreams.insert(
            name,
            Upstream {
                host: u.host,
                port: u.port,
                upstream_max: u.upstream_max,
                tls,
            },
        );
    }

    let mut pools = Vec::new();
    for (i, p) in raw.pools.into_iter().enumerate() {
        let password = resolve_password(i, p.password, env)?;
        pools.push(PoolConfig {
            upstream_database: p.upstream_database.unwrap_or_else(|| p.database.clone()),
            key: PoolKey {
                database: p.database,
                user: p.user,
            },
            upstream: p.upstream,
            password,
            pool_size: p.pool_size,
        });
    }

    let cfg = Config {
        node,
        upstreams,
        pools,
    };
    cfg.validate()?;
    Ok(cfg)
}

fn resolve_password(
    idx: usize,
    p: RawPassword,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Secret, ConfigError> {
    let at = format!("pools[{idx}].password");
    if p.ssm.is_some() {
        return Err(ConfigError::Parse(format!(
            "{at}: `ssm` passwords are not supported yet (planned for a later milestone); use value, env or file"
        )));
    }
    match (p.value, p.env, p.file) {
        (Some(v), None, None) => Ok(Secret::new(v)),
        (None, Some(name), None) => env(&name).map(Secret::new).ok_or_else(|| {
            ConfigError::Password(format!("{at}: environment variable {name} is not set"))
        }),
        (None, None, Some(path)) => {
            let s = std::fs::read_to_string(&path).map_err(|e| {
                ConfigError::Password(format!("{at}: cannot read {path}: {:?}", e.kind()))
            })?;
            Ok(Secret::new(s.trim_end_matches(['\n', '\r']).to_string()))
        }
        _ => Err(ConfigError::Parse(format!(
            "{at}: set exactly one of value, env or file"
        ))),
    }
}

fn read_file(what: &str, path: &str) -> Result<Vec<u8>, ConfigError> {
    std::fs::read(path)
        .map_err(|e| ConfigError::Parse(format!("{what}: cannot read {path}: {:?}", e.kind())))
}

/// `<integer><ms|s|m|h>`.
fn parse_duration(s: &str) -> Option<Duration> {
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(split);
    let n: u64 = num.parse().ok()?;
    match unit {
        "ms" => Some(Duration::from_millis(n)),
        "s" => Some(Duration::from_secs(n)),
        "m" => n.checked_mul(60).map(Duration::from_secs),
        "h" => n.checked_mul(3600).map(Duration::from_secs),
        _ => None,
    }
}

/// Builds a message from the deserializer error. Safe by construction: the result holds only the line number,
/// fixed text, and serde's expectation text (which never comes from the file). Anything unrecognised becomes
/// a generic message, because serde echoes input values (they may be passwords).
fn describe(text: &str, e: &toml::de::Error) -> String {
    let line = e
        .span()
        .map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1);
    describe_message(line, e.message())
}

fn describe_message(line: Option<usize>, msg: &str) -> String {
    let at = line.map_or(String::new(), |l| format!(" at line {l}"));
    // `invalid type: string "x", expected T`: keep only T. The last ", expected " is serde's own,
    // so a value that contains the same text cannot survive.
    if msg.starts_with("invalid type: ") || msg.starts_with("invalid value: ") {
        if let Some(i) = msg.rfind(", expected ") {
            let expected = &msg[i + ", expected ".len()..];
            if !expected.contains(['"', '`']) {
                return format!("invalid value{at}, expected {expected}");
            }
        }
    } else if let Some(name) = msg
        .strip_prefix("missing field `")
        .and_then(|r| r.strip_suffix('`'))
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
    {
        return format!("missing field `{name}`{at}");
    } else if msg.starts_with("unknown field ") {
        // The key comes from the file: do not show it.
        return format!("unknown field{at}");
    }
    format!("invalid configuration{at}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    const SPEC: &str = r#"
[node]
listen = "0.0.0.0:5432"
max_clients = 5000

[upstreams.main]
host = "mydb.example.internal"
port = 5432
upstream_max = 80

[[pools]]
upstream = "main"
database = "shop_production"
user = "shop_production"
password = { value = "s3cret" }
pool_size = 20
"#;

    #[test]
    fn loads_the_spec_example() {
        let c = parse(SPEC, &no_env).unwrap();
        assert_eq!(c.node.listen.to_string(), "0.0.0.0:5432");
        assert_eq!(c.node.max_clients, 5000);
        assert_eq!(c.node.query_wait_timeout, Duration::from_secs(30));
        assert_eq!(c.node.server_idle_timeout, Duration::from_secs(60));
        assert_eq!(c.node.server_lifetime, Duration::from_secs(3600));
        assert_eq!(c.node.connect_timeout, Duration::from_secs(120));
        assert_eq!(c.node.prepared_cache_size, 200);
        assert!(c.node.client_tls.is_none());
        let up = &c.upstreams["main"];
        assert_eq!(
            (up.host.as_str(), up.port, up.upstream_max),
            ("mydb.example.internal", 5432, 80)
        );
        assert_eq!(c.pools.len(), 1);
        let p = &c.pools[0];
        assert_eq!(p.pool_size, 20);
        assert_eq!(p.upstream_database, "shop_production");
        assert_eq!(p.password.expose(), "s3cret");
    }

    #[test]
    fn tls_defaults_to_verify_full() {
        let c = parse(SPEC, &no_env).unwrap();
        assert_eq!(
            c.upstreams["main"].tls,
            UpstreamTls::VerifyFull { extra_ca_pem: None }
        );
        let t = SPEC.replace("upstream_max = 80", "upstream_max = 80\ntls = \"require\"");
        assert_eq!(
            parse(&t, &no_env).unwrap().upstreams["main"].tls,
            UpstreamTls::Require
        );
        let t = SPEC.replace("upstream_max = 80", "upstream_max = 80\ntls = \"disable\"");
        assert_eq!(
            parse(&t, &no_env).unwrap().upstreams["main"].tls,
            UpstreamTls::Disable
        );
    }

    #[test]
    fn password_from_env_and_file() {
        let t = SPEC.replace("{ value = \"s3cret\" }", "{ env = \"DB_PW\" }");
        let c = parse(&t, &|n| (n == "DB_PW").then(|| "from-env".to_string())).unwrap();
        assert_eq!(c.pools[0].password.expose(), "from-env");
        assert!(matches!(parse(&t, &no_env), Err(ConfigError::Password(_))));

        let path = std::env::temp_dir().join(format!("arco-proxy-pw-{}", std::process::id()));
        std::fs::write(&path, "from-file\n").unwrap();
        let t = SPEC.replace(
            "{ value = \"s3cret\" }",
            &format!("{{ file = {:?} }}", path.to_str().unwrap()),
        );
        let c = parse(&t, &no_env).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(c.pools[0].password.expose(), "from-file");
    }

    #[test]
    fn ssm_is_a_parse_error_for_now() {
        let t = SPEC.replace("{ value = \"s3cret\" }", "{ ssm = \"/x\" }");
        let Err(ConfigError::Parse(m)) = parse(&t, &no_env) else {
            panic!()
        };
        assert!(m.contains("not supported yet"), "{m}");
    }

    #[test]
    fn durations_parse() {
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_duration("1h"), Some(Duration::from_secs(3600)));
        for bad in ["", "s", "10", "1d", "-1s", "1.5s", " 1s"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn upstream_database_defaults_and_overrides() {
        let t = SPEC.replace(
            "pool_size = 20",
            "pool_size = 20\nupstream_database = \"real\"",
        );
        assert_eq!(
            parse(&t, &no_env).unwrap().pools[0].upstream_database,
            "real"
        );
    }

    #[test]
    fn describe_message_drops_echoed_values() {
        let d = describe_message;
        assert_eq!(
            d(
                Some(3),
                "invalid type: string \"hunter2\", expected struct RawPassword"
            ),
            "invalid value at line 3, expected struct RawPassword"
        );
        assert_eq!(
            d(
                Some(3),
                "invalid type: string \"a, expected hunter2\", expected usize"
            ),
            "invalid value at line 3, expected usize"
        );
        assert_eq!(
            d(Some(1), "invalid value: integer `-1`, expected usize"),
            "invalid value at line 1, expected usize"
        );
        assert_eq!(
            d(Some(2), "missing field `pool_size`"),
            "missing field `pool_size` at line 2"
        );
        assert_eq!(
            d(Some(2), "unknown field `hunter2`, expected one of `a`, `b`"),
            "unknown field at line 2"
        );
        assert_eq!(
            d(Some(2), "missing field `hunter2\"x`"),
            "invalid configuration at line 2"
        );
        assert_eq!(
            d(None, "something \"hunter2\" else"),
            "invalid configuration"
        );
        assert_eq!(
            d(
                Some(4),
                "invalid type: string \"x\", expected a \"hunter2\""
            ),
            "invalid configuration at line 4"
        );
    }

    #[test]
    fn describe_on_real_toml_errors_hides_values() {
        for src in [
            "password = \"hunter2\"",
            "password = \"a, expected hunter2\"",
            "password = { value = [\"hunter2\"] }",
            "hunter2 = 1",
        ] {
            let toml_src = format!("[[pools]]\n{src}\n");
            let e = toml::from_str::<RawConfig>(&toml_src).err().unwrap();
            let m = describe(&toml_src, &e);
            assert!(!m.contains("hunter2"), "{m}");
        }
    }

    #[test]
    fn error_never_contains_the_password() {
        for bad in [
            SPEC.replace("pool_size = 20", "pool_size = \"twenty\""),
            SPEC.replace("pool_size = 20", "pool_size = 20\nbogus = 1"),
            SPEC.replace("pool_size = 20", "pool_size = 0"),
            SPEC.replace(
                "{ value = \"s3cret\" }",
                "{ value = \"hunter2\", env = \"X\" }",
            ),
            SPEC.replace("{ value = \"s3cret\" }", "{ value = 12345 }"),
            SPEC.replace("pool_size = 20", "pool_size = 20\nuser2 = \"hunter2\" x"),
            SPEC.replace("{ value = \"s3cret\" }", "\"hunter2\""),
            SPEC.replace("{ value = \"s3cret\" }", "{ value = [\"hunter2\"] }"),
            SPEC.replace(
                "{ value = \"s3cret\" }",
                "{ value = \"hunter2\", file = 5 }",
            ),
            SPEC.replace("{ value = \"s3cret\" }", "\"a, expected hunter2\""),
            SPEC.replace(
                "{ value = \"s3cret\" }",
                "{ value = [\"a, expected hunter2\"] }",
            ),
        ] {
            let bad = bad.replace("s3cret", "hunter2");
            let e = parse(&bad, &no_env).unwrap_err();
            assert!(!format!("{e}").contains("hunter2"), "{e}");
            assert!(!format!("{e:?}").contains("hunter2"), "{e:?}");
        }
    }
}
