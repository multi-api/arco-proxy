//! TOML loader for `Config`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use arco_proxy_core::config::{
    AdminConfig, AdminListen, ClientTls, Config, ConfigError, HttpConfig, NodeConfig, PoolConfig,
    PoolKey, Upstream, UpstreamTls,
};
use arco_proxy_core::secret::Secret;
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    node: RawNode,
    #[serde(default)]
    upstreams: BTreeMap<String, RawUpstream>,
    #[serde(default)]
    pools: Vec<RawPool>,
    admin: Option<RawAdmin>,
    http: Option<RawHttp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdmin {
    listen: String,
    password: Option<RawPassword>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp {
    listen: std::net::SocketAddr,
    password: Option<RawPassword>,
    status_page: Option<bool>,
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
    client_write_timeout: Option<String>,
    idle_in_transaction_timeout: Option<String>,
    client_idle_timeout: Option<String>,
    startup_timeout: Option<String>,
    max_unauthenticated: Option<usize>,
    shutdown_grace: Option<String>,
    memory_limit: Option<String>,
    max_server_message: Option<String>,
    cancel_permits_per_pool: Option<usize>,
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
    max_clients: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPassword {
    value: Option<Wiped>,
    env: Option<Wiped>,
    file: Option<Wiped>,
    ssm: Option<Wiped>,
}

/// Text that is a password, or may be one by mistake: wiped on drop, whatever becomes of the rest of the file.
struct Wiped(Zeroizing<String>);

impl<'de> Deserialize<'de> for Wiped {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
    }
}

/// Reads and validates the file at `path` and the files it names, as they are now.
pub(crate) fn load(path: &Path) -> Result<Config, ConfigError> {
    // It has passwords.
    let text = read_secret(path).map_err(|e| ConfigError::Unreadable {
        named_by: None,
        kind: e.kind(),
        errno: e.raw_os_error(),
    })?;
    parse(&text, &|name| std::env::var(name).ok())
}

fn parse(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Config, ConfigError> {
    let raw: RawConfig = toml::from_str(text).map_err(|e| describe(text, &e))?;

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
    if let Some(v) = n.max_unauthenticated {
        node.max_unauthenticated = v;
    }
    if let Some(v) = n.cancel_permits_per_pool {
        node.cancel_permits_per_pool = v;
    }
    for (name, src, dst) in [
        ("node.memory_limit", n.memory_limit, &mut node.memory_limit),
        (
            "node.max_server_message",
            n.max_server_message,
            &mut node.max_server_message,
        ),
    ] {
        if let Some(s) = src {
            *dst = parse_size(&s).ok_or_else(|| {
                ConfigError::setting(
                    name,
                    "expected a size like \"512KiB\", \"256MiB\" or \"1GiB\"",
                )
            })?;
        }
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
        (
            "node.client_write_timeout",
            n.client_write_timeout,
            &mut node.client_write_timeout,
        ),
        (
            "node.startup_timeout",
            n.startup_timeout,
            &mut node.startup_timeout,
        ),
        (
            "node.shutdown_grace",
            n.shutdown_grace,
            &mut node.shutdown_grace,
        ),
    ] {
        if let Some(s) = src {
            *dst = parse_duration(&s).ok_or_else(|| bad_duration(name))?;
        }
    }
    for (name, src, dst) in [
        (
            "node.idle_in_transaction_timeout",
            n.idle_in_transaction_timeout,
            &mut node.idle_in_transaction_timeout,
        ),
        (
            "node.client_idle_timeout",
            n.client_idle_timeout,
            &mut node.client_idle_timeout,
        ),
    ] {
        if let Some(s) = src {
            // Zero, with or without a unit, turns the timeout off.
            *dst = if s == "0" {
                None
            } else {
                let d = parse_duration(&s).ok_or_else(|| bad_duration(name))?;
                (!d.is_zero()).then_some(d)
            };
        }
    }
    if let Some(t) = n.tls {
        let cert_pem = read_file("node.tls.cert_file", &t.cert_file)?;
        let key = read_secret(t.key_file.as_ref())
            .map_err(|e| ConfigError::unreadable("node.tls.key_file", &e))?;
        node.client_tls = Some(ClientTls {
            cert_pem,
            key_pem: into_secret(key),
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
                return Err(ConfigError::setting(
                    format!("upstreams.{name}.ca_file"),
                    "only valid with tls = \"verify-full\"",
                ));
            }
            ("require", None) => UpstreamTls::Require,
            ("disable", None) => UpstreamTls::Disable,
            _ => {
                return Err(ConfigError::setting(
                    format!("upstreams.{name}.tls"),
                    "expected \"verify-full\", \"require\" or \"disable\"",
                ));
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
        let password = resolve_password(&format!("pools[{i}].password"), p.password, env)?;
        pools.push(PoolConfig {
            upstream_database: p.upstream_database.unwrap_or_else(|| p.database.clone()),
            key: PoolKey {
                database: p.database,
                user: p.user,
            },
            upstream: p.upstream,
            password,
            pool_size: p.pool_size,
            max_clients: p.max_clients,
        });
    }

    let admin = match raw.admin {
        Some(a) => Some(AdminConfig {
            listen: parse_admin_listen(&a.listen).ok_or_else(|| {
                ConfigError::setting(
                    "admin.listen",
                    "expected \"unix:/path\" or an address like \"127.0.0.1:6432\"",
                )
            })?,
            password: a
                .password
                .map(|p| resolve_password("admin.password", p, env))
                .transpose()?,
        }),
        None => None,
    };
    let http = match raw.http {
        Some(h) => Some(HttpConfig {
            listen: h.listen,
            password: h
                .password
                .map(|p| resolve_password("http.password", p, env))
                .transpose()?,
            status_page: h.status_page.unwrap_or(true),
        }),
        None => None,
    };

    let cfg = Config {
        node,
        upstreams,
        pools,
        admin,
        http,
    };
    cfg.check()?;
    Ok(cfg)
}

fn bad_duration(name: &str) -> ConfigError {
    ConfigError::setting(
        name,
        "expected a duration like \"30s\", \"5m\", \"1h\" or \"500ms\"",
    )
}

/// `unix:<absolute path>` or a socket address.
fn parse_admin_listen(s: &str) -> Option<AdminListen> {
    match s.strip_prefix("unix:") {
        // Where a relative one is depends on where the proxy was started.
        Some(path) => Path::new(path)
            .is_absolute()
            .then(|| AdminListen::Unix(path.into())),
        None => s.parse().ok().map(AdminListen::Tcp),
    }
}

fn resolve_password(
    at: &str,
    p: RawPassword,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Secret, ConfigError> {
    if p.ssm.is_some() {
        return Err(ConfigError::setting(
            at,
            "`ssm` passwords are not supported yet (planned for a later milestone); use value, env or file",
        ));
    }
    let unusable = |problem: &str| ConfigError::Password {
        field: at.into(),
        problem: problem.into(),
    };
    let password = match (p.value, p.env, p.file) {
        (Some(v), None, None) => into_secret(v.0),
        (None, Some(name), None) => env(&name.0)
            .map(Secret::new)
            .ok_or_else(|| unusable("the environment variable is not set"))?,
        (None, None, Some(path)) => {
            let s = read_secret(path.0.as_str().as_ref())
                .map_err(|e| ConfigError::unreadable(at, &e))?;
            Secret::new(s.trim_end_matches(['\n', '\r']).to_string())
        }
        _ => {
            return Err(ConfigError::setting(
                at,
                "set exactly one of value, env or file",
            ));
        }
    };
    // As found in a file that is being written.
    if password.expose().is_empty() {
        return Err(unusable("it is empty"));
    }
    Ok(password)
}

fn into_secret(mut s: Zeroizing<String>) -> Secret {
    Secret::new(std::mem::take(&mut *s))
}

fn read_file(what: &str, path: &str) -> Result<Vec<u8>, ConfigError> {
    std::fs::read(path).map_err(|e| ConfigError::unreadable(what, &e))
}

/// Reads a text file into memory that is wiped on drop, also when reading fails halfway.
fn read_secret(path: &Path) -> std::io::Result<Zeroizing<String>> {
    let mut file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    // One byte more than there is, so that the end is found without moving the text to a larger buffer.
    let room = usize::try_from(size).unwrap_or(0).saturating_add(1);
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(room)?;
    file.read_to_string(&mut text)?;
    Ok(text)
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

/// `<integer><KiB|MiB|GiB>`, in bytes.
fn parse_size(s: &str) -> Option<usize> {
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(split);
    let n: usize = num.parse().ok()?;
    match unit {
        "KiB" => n.checked_mul(1 << 10),
        "MiB" => n.checked_mul(1 << 20),
        "GiB" => n.checked_mul(1 << 30),
        _ => None,
    }
}

/// Builds an error from the deserializer's. Safe by construction: the result holds only the line number,
/// fixed text, and serde's expectation text (which never comes from the file). Anything unrecognised becomes
/// a generic message, because serde echoes input values (they may be passwords).
fn describe(text: &str, e: &toml::de::Error) -> ConfigError {
    let line = e
        .span()
        .map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1);
    ConfigError::Syntax {
        line,
        problem: describe_message(line, e.message()),
    }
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
    use std::collections::BTreeSet;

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
        assert!(matches!(
            parse(&t, &no_env),
            Err(ConfigError::Password { .. })
        ));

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

    /// Whatever is written where a password, or the name of what holds it, belongs.
    #[test]
    fn password_errors_name_only_the_setting() {
        for (password, reason) in [
            ("{ env = \"hunter2\" }", "password"),
            ("{ file = \"hunter2\" }", "unreadable"),
            ("{ file = \"/hunter2\\u0000\" }", "unreadable"),
        ] {
            let t = SPEC.replace("{ value = \"s3cret\" }", password);
            let e = parse(&t, &no_env).unwrap_err();
            assert_eq!(
                (e.reason(), e.field()),
                (reason, Some("pools[0].password")),
                "{password}"
            );
            assert!(!format!("{e} {e:?}").contains("hunter2"), "{e:?}");
        }
        let tls = "max_clients = 5000\n[node.tls]\ncert_file = \"/hunter2\"\nkey_file = \"/x\"";
        let e = parse(&SPEC.replace("max_clients = 5000", tls), &no_env).unwrap_err();
        assert_eq!(e.field(), Some("node.tls.cert_file"));
        assert!(!format!("{e} {e:?}").contains("hunter2"), "{e:?}");
    }

    #[test]
    fn an_empty_password_is_refused() {
        let empty = |_: &str| Some(String::new());
        for password in ["{ value = \"\" }", "{ env = \"X\" }"] {
            let t = SPEC.replace("{ value = \"s3cret\" }", password);
            let e = parse(&t, &empty).unwrap_err();
            assert_eq!(
                (e.reason(), e.field()),
                ("password", Some("pools[0].password")),
                "{password}"
            );
        }
    }

    #[test]
    fn a_configuration_without_pools_is_refused() {
        let node = &SPEC[..SPEC.find("[upstreams").unwrap()];
        let upstreams = &SPEC[..SPEC.find("[[pools").unwrap()];
        for text in ["", " \n", "# only this\n", node, upstreams] {
            let e = parse(text, &no_env).unwrap_err();
            assert_eq!(e.reason(), "no_pools", "{text}");
        }
    }

    #[test]
    fn a_ca_file_needs_a_usable_certificate() {
        let path = std::env::temp_dir().join(format!("arco-proxy-ca-{}", std::process::id()));
        let t = SPEC.replace(
            "upstream_max = 80",
            &format!("upstream_max = 80\nca_file = {:?}", path.to_str().unwrap()),
        );
        let fake = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for (text, problem) in [
            ("", "contains no certificate"),
            (&fake[..40], "is not valid PEM"),
            (fake, "contains an unusable certificate"),
        ] {
            std::fs::write(&path, text).unwrap();
            let e = parse(&t, &no_env).unwrap_err();
            assert_eq!(e.field(), Some("upstreams.main.ca_file"));
            assert!(e.to_string().ends_with(problem), "{e}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn ssm_is_a_parse_error_for_now() {
        let t = SPEC.replace("{ value = \"s3cret\" }", "{ ssm = \"/x\" }");
        let m = parse(&t, &no_env).unwrap_err().to_string();
        assert!(m.contains("not supported yet"), "{m}");
    }

    fn with_node(line: &str) -> Result<Config, ConfigError> {
        parse(
            &SPEC.replace("max_clients = 5000", &format!("max_clients = 5000\n{line}")),
            &no_env,
        )
    }

    #[test]
    fn new_node_keys_load() {
        let c = with_node(
            "client_write_timeout = \"2s\"\nidle_in_transaction_timeout = \"1500ms\"\n\
             client_idle_timeout = \"2m\"\nstartup_timeout = \"3s\"\nmax_unauthenticated = 7\n\
             shutdown_grace = \"0s\"\nmemory_limit = \"1GiB\"\nmax_server_message = \"64KiB\"\n\
             cancel_permits_per_pool = 2",
        )
        .unwrap();
        let n = c.node;
        assert_eq!(n.client_write_timeout, Duration::from_secs(2));
        assert_eq!(
            n.idle_in_transaction_timeout,
            Some(Duration::from_millis(1500))
        );
        assert_eq!(n.client_idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(n.startup_timeout, Duration::from_secs(3));
        assert_eq!(n.max_unauthenticated, 7);
        assert_eq!(n.shutdown_grace, Duration::ZERO);
        assert_eq!(n.memory_limit, 1024 * 1024 * 1024);
        assert_eq!(n.max_server_message, 64 * 1024);
        assert_eq!(n.cancel_permits_per_pool, 2);
        assert!(c.admin.is_none() && c.http.is_none());
    }

    #[test]
    fn zero_turns_off_only_the_two_idle_timeouts() {
        for zero in ["0", "0s", "0ms", "0m", "0h"] {
            let c = with_node(&format!(
                "idle_in_transaction_timeout = \"{zero}\"\nclient_idle_timeout = \"{zero}\""
            ))
            .unwrap();
            assert_eq!(c.node.idle_in_transaction_timeout, None, "{zero}");
            assert_eq!(c.node.client_idle_timeout, None, "{zero}");
        }
        for key in [
            "client_write_timeout",
            "startup_timeout",
            "query_wait_timeout",
            "connect_timeout",
            "server_idle_timeout",
            "server_lifetime",
        ] {
            let e = with_node(&format!("{key} = \"0s\"")).unwrap_err();
            assert!(
                matches!(e, ConfigError::TooSmall { name, .. } if name == key),
                "{key}: {e:?}"
            );
            assert!(
                matches!(
                    with_node(&format!("{key} = \"0\"")),
                    Err(ConfigError::Setting { .. })
                ),
                "{key}"
            );
        }
        assert!(matches!(
            with_node("client_idle_timeout = \"0d\""),
            Err(ConfigError::Setting { .. })
        ));
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_size("64KiB"), Some(64 * 1024));
        assert_eq!(parse_size("64MiB"), Some(64 * 1024 * 1024));
        assert_eq!(parse_size("2GiB"), Some(2 * 1024 * 1024 * 1024));
        for bad in [
            "",
            "MiB",
            "64",
            "64MB",
            "64mib",
            "1.5GiB",
            "-1MiB",
            "64 MiB",
            "99999999999999999999GiB",
            "18446744073709551615GiB",
        ] {
            assert_eq!(parse_size(bad), None, "{bad}");
        }
        let e = with_node("memory_limit = \"hunter2\"").unwrap_err();
        assert_eq!(e.field(), Some("node.memory_limit"));
        let m = e.to_string();
        assert!(!m.contains("hunter2"), "{m}");
    }

    #[test]
    fn admin_and_http_load() {
        let t = format!(
            "{SPEC}\n[admin]\nlisten = \"unix:/run/arco-proxy/admin.sock\"\n\
             password = {{ env = \"ADMIN_PW\" }}\n\n[http]\nlisten = \"0.0.0.0:9187\"\n\
             password = {{ value = \"web-pw\" }}\nstatus_page = false\n"
        );
        let env = |n: &str| (n == "ADMIN_PW").then(|| "adm-pw".to_string());
        let c = parse(&t, &env).unwrap();
        let admin = c.admin.unwrap();
        assert_eq!(
            admin.listen,
            AdminListen::Unix("/run/arco-proxy/admin.sock".into())
        );
        assert_eq!(admin.password.unwrap().expose(), "adm-pw");
        let http = c.http.unwrap();
        assert_eq!(http.listen.to_string(), "0.0.0.0:9187");
        assert_eq!(http.password.unwrap().expose(), "web-pw");
        assert!(!http.status_page);

        let t = format!(
            "{SPEC}\n[admin]\nlisten = \"[::1]:6432\"\npassword = {{ value = \"x\" }}\n[http]\nlisten = \"127.0.0.1:9187\"\n"
        );
        let c = parse(&t, &no_env).unwrap();
        let admin = c.admin.unwrap();
        assert_eq!(
            admin.listen,
            AdminListen::Tcp("[::1]:6432".parse().unwrap())
        );
        let http = c.http.unwrap();
        assert!(http.password.is_none());
        assert!(http.status_page);
    }

    #[test]
    fn the_console_must_be_local_and_closed() {
        let load = |admin: &str| parse(&format!("{SPEC}\n[admin]\n{admin}\n"), &no_env);
        let refused = |admin: &str| {
            let e = load(admin).unwrap_err();
            (e.reason(), e.field().map(str::to_string))
        };
        let at = |field: &str| Some(field.to_string());
        for relative in ["unix:admin.sock", "unix:./admin.sock", "unix:"] {
            let listen = format!("listen = \"{relative}\"");
            assert_eq!(refused(&listen), ("invalid_setting", at("admin.listen")));
        }
        for empty in ["unix:/run/admin.sock", "127.0.0.1:6432"] {
            let admin = format!("listen = \"{empty}\"\npassword = {{ value = \"\" }}");
            assert_eq!(refused(&admin), ("password", at("admin.password")));
        }
        for tcp in ["127.0.0.1:6432", "[::1]:6432"] {
            let listen = format!("listen = \"{tcp}\"");
            let needs = ("admin_needs_password", at("admin.password"));
            assert_eq!(refused(&listen), needs);
        }
        let public = "listen = \"0.0.0.0:6432\"\npassword = { value = \"x\" }";
        assert_eq!(refused(public).0, "admin_not_local");
        // The permissions of the file are the door.
        let c = load("listen = \"unix:/run/admin.sock\"").unwrap();
        assert!(c.admin.unwrap().password.is_none());
    }

    #[test]
    fn bad_listener_settings_are_refused_without_values() {
        for section in [
            "[admin]\nlisten = \"hunter2\"",
            "[admin]\nlisten = \"unix:\"",
            "[admin]\nlisten = \"127.0.0.1:1\"\npassword = { ssm = \"hunter2\" }",
            "[admin]\nlisten = \"127.0.0.1:1\"\npassword = { value = \"hunter2\", env = \"X\" }",
            "[admin]\nlisten = \"127.0.0.1:1\"\npassword = \"hunter2\"",
            "[http]\nlisten = \"hunter2\"",
            "[http]\nlisten = \"127.0.0.1:1\"\npassword = { env = \"UNSET\" }",
        ] {
            let e = parse(&format!("{SPEC}\n{section}\n"), &no_env).unwrap_err();
            assert!(!format!("{e} {e:?}").contains("hunter2"), "{e:?}");
        }
    }

    #[test]
    fn unknown_keys_are_still_refused() {
        for extra in [
            "[node2]",
            "[admin]\nlisten = \"127.0.0.1:1\"\nbogus = 1",
            "[http]\nlisten = \"127.0.0.1:1\"\nbogus = 1",
        ] {
            let e = parse(&format!("{SPEC}\n{extra}\n"), &no_env).unwrap_err();
            assert!(e.to_string().contains("unknown field"), "{extra}: {e}");
        }
        let e = with_node("client_idle_timout = \"1m\"").unwrap_err();
        assert!(e.to_string().contains("unknown field"), "{e}");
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
            let m = describe(&toml_src, &e).to_string();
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

    /// The configuration reference in `docs/operations.md` has a row for every setting the loader reads, and no other; the
    /// settings of the node are also those of `NodeConfig`.
    #[test]
    fn the_operations_page_lists_every_setting() {
        let source = include_str!("config_file.rs");
        // Of each section of the file, the structure that reads it.
        let sections = [
            ("node", "RawNode"),
            ("node.tls", "RawClientTls"),
            ("upstreams.<name>", "RawUpstream"),
            ("pools", "RawPool"),
            ("admin", "RawAdmin"),
            ("http", "RawHttp"),
        ];
        let mut settings = BTreeSet::new();
        for (section, structure) in sections {
            let start = format!("struct {structure} {{\n");
            let (_, body) = source.split_once(&start).expect("the structure");
            let (body, _) = body.split_once("\n}").expect("its end");
            let fields = body.lines().filter_map(|l| l.trim().split_once(':'));
            for (field, _) in fields.filter(|(f, _)| !f.starts_with(['#', '/'])) {
                settings.insert(format!("{section}.{field}"));
            }
        }
        // `[node.tls]` is a section of its own, not a setting.
        assert!(settings.remove("node.tls"));

        // Every field of `NodeConfig`, `client_tls` aside, has the name of its setting.
        let node = format!("{:?}", NodeConfig::default());
        let (_, fields) = node.split_once('{').expect("the fields");
        let fields = fields.split(", ").filter_map(|f| f.split_once(':'));
        for field in fields
            .map(|(name, _)| name.trim())
            .filter(|f| *f != "client_tls")
        {
            assert!(
                settings.contains(&format!("node.{field}")),
                "node.{field} is not read from the file"
            );
        }

        let page = include_str!("../../../docs/operations.md");
        let (_, table) = page
            .split_once("## Configuration reference")
            .expect("the section");
        let table = table.split("\n## ").next().unwrap_or_default();
        let listed: BTreeSet<String> = table
            .lines()
            .filter_map(|l| l.strip_prefix("| `")?.split_once("` |"))
            .map(|(name, _)| name.to_string())
            .collect();
        assert_eq!(listed, settings, "left: the page; right: what is read");
    }
}
