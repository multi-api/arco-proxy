//! The tenant-isolation gate: many clients of several tenants on one upstream, through pools far smaller than the
//! client count, with random disconnects, cancels and `SET`s. No client may ever see a row, a user, a database or a
//! session parameter that is not its own. Ignored by default; run it with
//! `cargo test -p arco-proxy --test isolation -- --ignored --nocapture` against the throwaway PostgreSQL
//! (`scripts/test-pg.sh up`).
//!
//! The run prints its seed. `ARCO_ISOLATION_SEED=<seed>` repeats every client's decisions (which key, when to cancel,
//! disconnect or `SET`); the interleaving of the clients is up to the scheduler and is never exactly repeated.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::task::{JoinHandle, JoinSet};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, Row, SimpleQueryMessage, Statement};

use test_support::{admin_client, create_tenant, spawn_proxy, test_pg};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const TENANTS: usize = 4;
const CLIENTS_PER_TENANT: usize = 100;
const ITERATIONS: usize = 200;
const POOL_SIZE: usize = 3;
const UPSTREAM_MAX: usize = 8;
/// Probability of each extra per iteration: an abrupt disconnect, a cancel, a `SET application_name`.
const P_EXTRA: f64 = 0.05;
/// Small, so that statements are evicted from server connections all the time.
const PREPARED_CACHE_SIZE: usize = 4;
/// Any single step taking longer than this is a hang.
const STEP_TIMEOUT: Duration = Duration::from_secs(60);

/// What one client sees in a row: `who`, `current_user`, `current_database()` and `application_name`.
const COLUMNS: &str =
    "who, current_user::text, current_database()::text, current_setting('application_name')";

/// A client's outcome. `Fatal` ends the gate at once: a mismatch, a cancel that hit the wrong statement, or a hang.
enum Failure {
    Fatal(String),
    /// An error the gate tolerates up to 5 % of iterations (it is reported with its text).
    Soft(String),
}

type Step<T> = Result<T, Failure>;

#[derive(Default, Debug)]
struct Tally {
    attempted: usize,
    succeeded: usize,
    disconnects: usize,
    cancels: usize,
    cancelled: usize,
    sets: usize,
    soft: BTreeMap<String, usize>,
}

impl Tally {
    fn add(&mut self, o: &Tally) {
        self.attempted += o.attempted;
        self.succeeded += o.succeeded;
        self.disconnects += o.disconnects;
        self.cancels += o.cancels;
        self.cancelled += o.cancelled;
        self.sets += o.sets;
        for (k, v) in &o.soft {
            *self.soft.entry(k.clone()).or_default() += v;
        }
    }
}

fn tenant_name(t: usize) -> String {
    format!("iso_t{t}")
}

/// Runs `fut` within [`STEP_TIMEOUT`]; a timeout is a hang, and fatal.
async fn step<T>(
    what: &str,
    ctx: &str,
    fut: impl Future<Output = Result<T, tokio_postgres::Error>>,
) -> Step<T> {
    match tokio::time::timeout(STEP_TIMEOUT, fut).await {
        Err(_) => Err(Failure::Fatal(format!("{ctx}: {what} hung for 60 s"))),
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => match e.as_db_error() {
            // A cancel may only ever hit the client's own pg_sleep.
            Some(d) if d.code().code() == "57014" => Err(Failure::Fatal(format!(
                "{ctx}: {what} was cancelled, but no cancel was sent for it"
            ))),
            Some(d) => Err(Failure::Soft(format!(
                "{what}: {} {}",
                d.code().code(),
                d.message()
            ))),
            None => Err(Failure::Soft(format!("{what}: {e}"))),
        },
    }
}

struct Worker {
    port: u16,
    tenant: String,
    password: String,
    id: usize,
    rng: StdRng,
    /// The application_name this client last set; every row must show it.
    app: String,
    generation: usize,
    client: Option<(Client, JoinHandle<()>)>,
    select_by_key: Option<Statement>,
    insert: Option<Statement>,
    iteration: usize,
    tally: Tally,
}

impl Worker {
    fn ctx(&self) -> String {
        format!(
            "client {} of {} (iteration {})",
            self.id, self.tenant, self.iteration
        )
    }

    fn client(&self) -> &Client {
        &self.client.as_ref().expect("connected").0
    }

    /// Connects with the client's application_name as a startup parameter and prepares its named statements.
    async fn connect(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let mut cfg = tokio_postgres::Config::new();
        cfg.host("127.0.0.1")
            .port(self.port)
            .user(&self.tenant)
            .dbname(&self.tenant)
            .password(&self.password)
            .application_name(&self.app)
            .ssl_mode(SslMode::Disable)
            .connect_timeout(Duration::from_secs(30));
        let (client, conn) = step("connect", &ctx, cfg.connect(NoTls)).await?;
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        self.client = Some((client, task));
        let select = format!("select {COLUMNS} from t where id = $1");
        let insert = format!("insert into t (who, n) values ($1, -1) returning {COLUMNS}");
        self.select_by_key = Some(step("prepare", &ctx, self.client().prepare(&select)).await?);
        self.insert = Some(step("prepare", &ctx, self.client().prepare(&insert)).await?);
        Ok(())
    }

    /// Drops the connection without a word to the proxy (the socket just closes).
    fn kill(&mut self) {
        if let Some((client, task)) = self.client.take() {
            task.abort();
            drop(client);
        }
        self.select_by_key = None;
        self.insert = None;
    }

    fn check(&self, what: &str, who: &str, user: &str, db: &str, app: &str) -> Step<()> {
        if who != self.tenant || user != self.tenant || db != self.tenant || app != self.app {
            return Err(Failure::Fatal(format!(
                "{}: {what} returned who={who:?} current_user={user:?} current_database={db:?} \
                 application_name={app:?}; expected {:?} and application_name {:?}",
                self.ctx(),
                self.tenant,
                self.app
            )));
        }
        Ok(())
    }

    fn check_row(&self, what: &str, row: &Row) -> Step<()> {
        let (who, user, db, app): (String, String, String, String) =
            (row.get(0), row.get(1), row.get(2), row.get(3));
        self.check(what, &who, &user, &db, &app)
    }

    async fn iteration(&mut self) -> Step<()> {
        let ctx = self.ctx();
        if self.client.is_none() {
            self.connect().await?;
        }

        // A prepared select by key, on a statement prepared once per connection.
        let key: i32 = self.rng.random_range(1..=1000);
        let stmt = self.select_by_key.clone().expect("prepared");
        let row = step(
            "prepared select",
            &ctx,
            self.client().query_one(&stmt, &[&key]),
        )
        .await?;
        self.check_row("prepared select", &row)?;

        // A transaction with an insert, rolled back.
        let insert = self.insert.clone().expect("prepared");
        let tenant = self.tenant.clone();
        step("begin", &ctx, self.client().batch_execute("BEGIN")).await?;
        let row = step("insert", &ctx, self.client().query_one(&insert, &[&tenant])).await?;
        self.check_row("insert in a transaction", &row)?;
        let row = step(
            "count in a transaction",
            &ctx,
            self.client().query_one(
                "select count(*) filter (where who <> $1), current_database()::text from t",
                &[&tenant],
            ),
        )
        .await?;
        let (strangers, db): (i64, String) = (row.get(0), row.get(1));
        if strangers != 0 || db != self.tenant {
            return Err(Failure::Fatal(format!(
                "{ctx}: {strangers} rows of another tenant in {db:?}"
            )));
        }
        step("rollback", &ctx, self.client().batch_execute("ROLLBACK")).await?;

        // A plain query (simple protocol).
        let key: i32 = self.rng.random_range(1..=1000);
        let messages = step(
            "plain query",
            &ctx,
            self.client()
                .simple_query(&format!("select {COLUMNS} from t where id = {key}")),
        )
        .await?;
        let row = messages
            .iter()
            .find_map(|m| match m {
                SimpleQueryMessage::Row(r) => Some(r),
                _ => None,
            })
            .ok_or_else(|| Failure::Fatal(format!("{ctx}: plain query returned no row")))?;
        let col = |i| row.get(i).unwrap_or("<null>").to_string();
        self.check("plain query", &col(0), &col(1), &col(2), &col(3))?;

        // A statement prepared and closed on the spot (named, from one of several texts), as drivers that do not
        // keep statements do.
        let variant: i32 = self.rng.random_range(0..6);
        let row = step(
            "one-off statement",
            &ctx,
            self.client().query_one(
                &format!("select {COLUMNS}, $1::int + {variant} from t where id = $2"),
                &[&variant, &key],
            ),
        )
        .await?;
        self.check_row("one-off statement", &row)?;
        let sum: i32 = row.get(4);
        if sum != 2 * variant {
            return Err(Failure::Fatal(format!(
                "{ctx}: one-off statement {variant} answered {sum}"
            )));
        }

        if self.rng.random_bool(P_EXTRA) {
            self.set_application_name().await?;
        }
        if self.rng.random_bool(P_EXTRA) {
            self.cancel_sleep().await?;
        }
        if self.rng.random_bool(P_EXTRA) {
            self.disconnect_in_transaction().await?;
        }
        Ok(())
    }

    /// A `SET application_name` to a new value of this client, as a plain query or through prepare and execute.
    async fn set_application_name(&mut self) -> Step<()> {
        let ctx = self.ctx();
        self.generation += 1;
        let app = format!("{}_c{}_g{}", self.tenant, self.id, self.generation);
        let sql = format!("SET application_name = '{app}'");
        if self.rng.random_bool(0.5) {
            step("set", &ctx, self.client().batch_execute(&sql)).await?;
        } else {
            step("set", &ctx, self.client().execute(&sql, &[])).await?;
        }
        self.app = app;
        self.tally.sets += 1;
        Ok(())
    }

    /// `pg_sleep(0.05)` with a cancel sent after a random delay. The sleep may finish or be cancelled.
    async fn cancel_sleep(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let token = self.client().cancel_token();
        let delay = Duration::from_millis(self.rng.random_range(0..60));
        let sleep = self.client().batch_execute("select pg_sleep(0.05)");
        let cancel = async {
            tokio::time::sleep(delay).await;
            let _ = token.cancel_query(NoTls).await;
        };
        let (r, ()) = tokio::time::timeout(STEP_TIMEOUT, async { tokio::join!(sleep, cancel) })
            .await
            .map_err(|_| Failure::Fatal(format!("{ctx}: cancelled sleep hung for 60 s")))?;
        self.tally.cancels += 1;
        match r {
            Ok(()) => Ok(()),
            Err(e) if e.as_db_error().is_some_and(|d| d.code().code() == "57014") => {
                self.tally.cancelled += 1;
                Ok(())
            }
            Err(e) => step::<()>("cancelled sleep", &ctx, async { Err(e) }).await,
        }
    }

    /// Opens a transaction, inserts, and closes the socket without ending it; then connects again.
    async fn disconnect_in_transaction(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let insert = self.insert.clone().expect("prepared");
        let tenant = self.tenant.clone();
        step("begin", &ctx, self.client().batch_execute("BEGIN")).await?;
        let row = step("insert", &ctx, self.client().query_one(&insert, &[&tenant])).await?;
        self.check_row("insert before a disconnect", &row)?;
        self.kill();
        self.tally.disconnects += 1;
        self.connect().await
    }

    async fn run(mut self, stop: Arc<AtomicBool>) -> Result<Tally, String> {
        for i in 0..ITERATIONS {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            self.iteration = i;
            self.tally.attempted += 1;
            match self.iteration().await {
                Ok(()) => self.tally.succeeded += 1,
                Err(Failure::Fatal(m)) => return Err(m),
                Err(Failure::Soft(m)) => {
                    *self.tally.soft.entry(m).or_default() += 1;
                    // Start over on a new connection: the old one may be gone or mid-transaction.
                    self.kill();
                }
            }
        }
        self.kill();
        Ok(self.tally)
    }
}

/// The highest number of tenant backends seen at once, in total and per tenant.
#[derive(Default, Debug)]
struct Peaks {
    total: i64,
    per_tenant: BTreeMap<String, i64>,
    samples: usize,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "the isolation gate takes minutes: run it with --ignored"]
async fn tenants_never_cross() {
    let Some(pg) = test_pg() else {
        println!("skipped: the test PostgreSQL is not set");
        return;
    };
    let seed: u64 = match std::env::var("ARCO_ISOLATION_SEED") {
        Ok(s) => s
            .parse()
            .expect("ARCO_ISOLATION_SEED must be an unsigned integer"),
        Err(_) => rand::rng().random(),
    };
    println!(
        "isolation gate: seed {seed} (ARCO_ISOLATION_SEED={seed} repeats the client decisions)"
    );

    let names: Vec<String> = (0..TENANTS).map(tenant_name).collect();
    let mut toml = format!(
        "[node]\nprepared_cache_size = {PREPARED_CACHE_SIZE}\n\n\
         [upstreams.main]\nhost = \"{}\"\nport = {}\nupstream_max = {UPSTREAM_MAX}\ntls = \"disable\"\n",
        pg.host, pg.port
    );
    let mut passwords = Vec::new();
    for name in &names {
        let pw = create_tenant(&pg, name).await;
        toml.push_str(&format!(
            "\n[[pools]]\nupstream = \"main\"\ndatabase = \"{name}\"\nuser = \"{name}\"\n\
             password = {{ value = \"{pw}\" }}\npool_size = {POOL_SIZE}\n"
        ));
        passwords.push(pw);
    }
    let proxy = spawn_proxy(Path::new(BIN), &toml).await;

    // Samples the tenants' backends for the whole run.
    let stop_sampling = Arc::new(AtomicBool::new(false));
    let sampler = {
        let admin = admin_client(&pg, "postgres").await;
        let names = names.clone();
        let stop = stop_sampling.clone();
        tokio::spawn(async move {
            let mut peaks = Peaks::default();
            while !stop.load(Ordering::Relaxed) {
                let rows = admin
                    .query(
                        "select usename::text, count(*) from pg_stat_activity \
                         where backend_type = 'client backend' and usename::text = any($1) group by 1",
                        &[&names],
                    )
                    .await
                    .expect("sample pg_stat_activity");
                let mut total = 0;
                for r in rows {
                    let (user, n): (String, i64) = (r.get(0), r.get(1));
                    total += n;
                    let peak = peaks.per_tenant.entry(user).or_default();
                    *peak = (*peak).max(n);
                }
                peaks.total = peaks.total.max(total);
                peaks.samples += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            peaks
        })
    };

    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let mut clients = JoinSet::new();
    for t in 0..TENANTS {
        for c in 0..CLIENTS_PER_TENANT {
            let id = t * CLIENTS_PER_TENANT + c;
            let tenant = names[t].clone();
            let worker = Worker {
                port: proxy.port,
                app: format!("{tenant}_c{id}_g0"),
                tenant,
                password: passwords[t].clone(),
                id,
                rng: StdRng::seed_from_u64(seed ^ (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                generation: 0,
                client: None,
                select_by_key: None,
                insert: None,
                iteration: 0,
                tally: Tally::default(),
            };
            clients.spawn(worker.run(stop.clone()));
        }
    }
    let mut tally = Tally::default();
    let mut fatal = None;
    while let Some(r) = clients.join_next().await {
        match r.expect("client task") {
            Ok(t) => tally.add(&t),
            Err(m) => {
                if fatal.is_none() {
                    // The first one is the finding; stop the others.
                    stop.store(true, Ordering::Relaxed);
                    fatal = Some(m);
                }
            }
        }
    }
    let elapsed = started.elapsed();
    stop_sampling.store(true, Ordering::Relaxed);
    let peaks = sampler.await.expect("sampler");
    if let Some(m) = fatal {
        panic!("isolation broken (seed {seed}): {m}");
    }

    // Every transaction was rolled back, including those of the clients that vanished inside one.
    for name in &names {
        let c = admin_client(&pg, name).await;
        let left: i64 = c
            .query_one("select count(*) from t where n < 0 or who <> $1", &[name])
            .await
            .unwrap()
            .get(0);
        assert_eq!(left, 0, "{name}: rows of a rolled-back transaction remain");
    }
    drop(proxy);

    println!(
        "isolation gate: seed {seed}, {:.1} s, {} of {} iterations succeeded, {} disconnects, {} cancels \
         ({} hit their sleep), {} SETs, peak {} tenant backends (per tenant {:?}) over {} samples",
        elapsed.as_secs_f64(),
        tally.succeeded,
        tally.attempted,
        tally.disconnects,
        tally.cancels,
        tally.cancelled,
        tally.sets,
        peaks.total,
        peaks.per_tenant,
        peaks.samples
    );
    for (m, n) in &tally.soft {
        println!("isolation gate: tolerated error x{n}: {m}");
    }
    assert_eq!(tally.attempted, TENANTS * CLIENTS_PER_TENANT * ITERATIONS);
    assert!(
        peaks.total <= UPSTREAM_MAX as i64,
        "{} tenant backends at once, upstream_max is {UPSTREAM_MAX}",
        peaks.total
    );
    for (user, n) in &peaks.per_tenant {
        assert!(
            *n <= POOL_SIZE as i64,
            "{user}: {n} backends, pool_size is {POOL_SIZE}"
        );
    }
    assert!(
        tally.succeeded * 100 > tally.attempted * 95,
        "only {} of {} iterations succeeded",
        tally.succeeded,
        tally.attempted
    );
}
