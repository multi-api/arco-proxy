//! The clients of the benchmark harness (`bench/run.sh`): a burst of logins, many idle connections, and one timed
//! login. A client is the code the proxy itself uses toward PostgreSQL ([`ServerConn`]): TLS without a look at the
//! certificate (or none), then SCRAM. The same code works against arco-proxy, PgBouncer and PostgreSQL.
//!
//! `arco-bench burst|idle|login --host H --port P --user U --database D [--tls require|disable] [--count N]`
//! `[--concurrency N] [--probe-user U]`
//!
//! Passwords come from the environment only: `BENCH_PG_PASSWORD` for `--user` in `burst` and `idle` and for
//! `--probe-user`, `BENCH_SCRAM_PASSWORD` for `--user` in `login`. The results are `name=value` lines on stdout.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arco_proxy_core::Secret;
use arco_proxy_core::config::{PoolConfig, PoolKey, Upstream, UpstreamTls};
use arco_proxy_core::server::{ServerConn, ServerError};
use tokio::sync::{Barrier, Semaphore, watch};
use tokio::task::JoinSet;

/// Longest time for one login.
const LOGIN_LIMIT: Duration = Duration::from_secs(300);

#[derive(Clone)]
struct Target {
    upstream: Upstream,
    pool: PoolConfig,
}

impl Target {
    async fn connect(&self) -> Result<ServerConn, ServerError> {
        ServerConn::connect(&self.upstream, &self.pool, &[], LOGIN_LIMIT).await
    }
}

fn target(
    args: &HashMap<String, String>,
    user: &str,
    password_var: &str,
) -> Result<Target, String> {
    let arg = |name: &str| args.get(name).ok_or(format!("--{name} is required"));
    let port: u16 = arg("port")?.parse().map_err(|_| "--port is not a port")?;
    let tls = match args.get("tls").map(String::as_str) {
        None | Some("require") => UpstreamTls::Require,
        Some("disable") => UpstreamTls::Disable,
        Some(_) => return Err("--tls is require or disable".into()),
    };
    let password = std::env::var(password_var).map_err(|_| format!("{password_var} is not set"))?;
    let database = arg("database")?.clone();
    Ok(Target {
        upstream: Upstream {
            host: arg("host")?.clone(),
            port,
            upstream_max: 1,
            tls,
        },
        pool: PoolConfig {
            key: PoolKey {
                database: database.clone(),
                user: user.to_string(),
            },
            upstream: String::new(),
            upstream_database: database,
            password: Secret::new(password),
            pool_size: 1,
            max_clients: None,
        },
    })
}

fn number(args: &HashMap<String, String>, name: &str, default: usize) -> Result<usize, String> {
    args.get(name).map_or(Ok(default), |v| {
        v.parse().map_err(|_| format!("--{name} is not a number"))
    })
}

/// Errors by what they say, which never has a password or the text of a query in it.
#[derive(Default)]
struct Errors(BTreeMap<String, usize>);

impl Errors {
    fn add(&mut self, stage: &str, e: &ServerError) {
        *self.0.entry(format!("{stage}: {e}")).or_default() += 1;
    }

    fn total(&self) -> usize {
        self.0.values().sum()
    }

    fn print(&self) {
        for (what, count) in &self.0 {
            println!("error={count} x {what}");
        }
    }
}

/// `count` clients that all start at once, each logging in and running one query. They stay connected until all are
/// done.
async fn burst(target: Target, count: usize) {
    let barrier = Arc::new(Barrier::new(count + 1));
    let mut clients = JoinSet::new();
    for _ in 0..count {
        let (target, barrier) = (target.clone(), barrier.clone());
        clients.spawn(async move {
            barrier.wait().await;
            let mut conn = target.connect().await.map_err(|e| ("login", e))?;
            let logged_in = Instant::now();
            conn.simple("select 1").await.map_err(|e| ("query", e))?;
            Ok::<_, (&str, ServerError)>((conn, logged_in, Instant::now()))
        });
    }
    // Read before the release: a client may run before this task does.
    let start = Instant::now();
    barrier.wait().await;
    let (mut open, mut errors) = (Vec::new(), Errors::default());
    let (mut logged_in, mut answered) = (Duration::ZERO, Duration::ZERO);
    let mut logins = 0;
    while let Some(done) = clients.join_next().await {
        match done.expect("a client task") {
            Ok((conn, at, after)) => {
                logins += 1;
                logged_in = logged_in.max(at - start);
                answered = answered.max(after - start);
                open.push(conn);
            }
            Err((stage, e)) => {
                logins += usize::from(stage == "query");
                errors.add(stage, &e);
            }
        }
    }
    println!("clients={count}");
    println!("logged_in={logins}");
    println!("answered={}", open.len());
    println!("errors={}", errors.total());
    println!("all_logged_in_s={:.3}", logged_in.as_secs_f64());
    println!("all_answered_s={:.3}", answered.as_secs_f64());
    errors.print();
    open.into_iter().for_each(|conn| drop(conn.close(true)));
}

/// Opens `count` connections, `concurrency` at a time, says so, and keeps them until stdin is closed.
async fn idle(target: Target, count: usize, concurrency: usize) {
    let gate = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut clients = JoinSet::new();
    for _ in 0..count {
        let (target, gate) = (target.clone(), gate.clone());
        clients.spawn(async move {
            let _turn = gate.acquire_owned().await.expect("the gate stays open");
            target.connect().await
        });
    }
    let (mut open, mut errors) = (Vec::new(), Errors::default());
    while let Some(done) = clients.join_next().await {
        match done.expect("a client task") {
            Ok(conn) => open.push(conn),
            Err(e) => errors.add("login", &e),
        }
    }
    errors.print();
    println!("ready open={} errors={}", open.len(), errors.total());
    let _ = std::io::stdout().flush();
    // Off the runtime: the connections must go on being served by it.
    let closed =
        tokio::task::spawn_blocking(|| std::io::copy(&mut std::io::stdin(), &mut std::io::sink()));
    let _ = closed.await;
    open.into_iter().for_each(|conn| drop(conn.close(true)));
}

/// Times one login and its first query. With `probe`, another user runs `select 1` over and over meanwhile, and the
/// longest of those is what the login cost everyone else.
async fn login(target: Target, probe: Option<Target>) -> Result<(), ServerError> {
    let (stop, stopped) = watch::channel(false);
    let mut probing = None;
    if let Some(probe) = probe {
        let mut conn = probe.connect().await?;
        conn.simple("select 1").await?;
        probing = Some(tokio::spawn(async move {
            let (mut queries, mut worst) = (0u64, Duration::ZERO);
            while !*stopped.borrow() {
                let start = Instant::now();
                conn.simple("select 1").await?;
                worst = worst.max(start.elapsed());
                queries += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(conn.close(true));
            Ok::<_, ServerError>((queries, worst))
        }));
    }
    let start = Instant::now();
    let mut conn = target.connect().await?;
    conn.simple("select 1").await?;
    println!("login_ms={:.1}", start.elapsed().as_secs_f64() * 1e3);
    drop(conn.close(true));
    let _ = stop.send(true);
    if let Some(probing) = probing {
        let (queries, worst) = probing.await.expect("the probe task")?;
        println!("probe_queries={queries}");
        println!("probe_worst_ms={:.1}", worst.as_secs_f64() * 1e3);
    }
    Ok(())
}

async fn run(mode: &str, args: &HashMap<String, String>) -> Result<(), String> {
    let user = args.get("user").ok_or("--user is required")?;
    match mode {
        "burst" => {
            let target = target(args, user, "BENCH_PG_PASSWORD")?;
            burst(target, number(args, "count", 1000)?).await;
        }
        "idle" => {
            let target = target(args, user, "BENCH_PG_PASSWORD")?;
            let count = number(args, "count", 5000)?;
            idle(target, count, number(args, "concurrency", 100)?).await;
        }
        "login" => {
            let timed = target(args, user, "BENCH_SCRAM_PASSWORD")?;
            let probe = args.get("probe-user");
            let probe = probe
                .map(|probe| target(args, probe, "BENCH_PG_PASSWORD"))
                .transpose()?;
            login(timed, probe).await.map_err(|e| e.to_string())?;
        }
        _ => return Err("the first argument is burst, idle or login".into()),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut argv = std::env::args().skip(1);
    let mode = argv.next().unwrap_or_default();
    let mut args = HashMap::new();
    while let Some(flag) = argv.next() {
        match (flag.strip_prefix("--"), argv.next()) {
            (Some(name), Some(value)) => args.insert(name.to_string(), value),
            _ => {
                eprintln!("arco-bench: every argument after the first is --name value");
                return ExitCode::from(2);
            }
        };
    }
    match run(&mode, &args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("arco-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
