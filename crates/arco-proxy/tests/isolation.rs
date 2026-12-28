//! The tenant-isolation gate: many clients of several tenants on one upstream, through pools far smaller than the
//! client count, with random disconnects, cancels, `SET`s and clients that freeze while they hold a server connection. No
//! client may ever see a row, a user, a database, a statement text or a session parameter that is not its own, and no
//! client may get an error the gate did not provoke itself. A client that freezes must be cut, and the others of its
//! tenant must go on. Ignored by default; run it with
//! `ARCO_TEST_REQUIRED=1 scripts/dev cargo test --locked -p arco-proxy --test isolation -- --ignored --nocapture`
//! against the throwaway PostgreSQL (`scripts/test-pg.sh up`). Without
//! `ARCO_TEST_REQUIRED=1` it passes when there is none.
//!
//! The run prints its seed. `ARCO_ISOLATION_SEED=<seed>` repeats every client's decisions (which key, when to cancel,
//! disconnect or `SET`); the interleaving of the clients is up to the scheduler and is never exactly repeated.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arco_proxy_core::protocol::Message;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::task::{JoinHandle, JoinSet};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls, Row, SimpleQueryMessage, Statement};

use test_support::raw::{
    FrozenClient, RawClient, bind, error_fields, execute, flush, parse, sync, tags,
};
use test_support::{
    admin_client, create_tenant, skipped, spawn_proxy, test_pg, upstream_tls_wanted,
};

const BIN: &str = env!("CARGO_BIN_EXE_arco-proxy");
const TENANTS: usize = 4;
const CLIENTS_PER_TENANT: usize = 100;
const ITERATIONS: usize = 200;
const POOL_SIZE: usize = 3;
const UPSTREAM_MAX: usize = 8;
/// Probability of each extra per iteration: an abrupt disconnect, a cancel, a `SET application_name`.
const P_EXTRA: f64 = 0.05;
/// Probability per iteration that a client freezes, on a connection of its own.
const P_FREEZE: f64 = 0.02;
/// The bound on a client that does not read, and on one that says nothing inside a transaction: the smallest there is.
const FREEZE_TIMEOUT: &str = "1s";
/// How long a client freezes: its bound, with room for a busy machine.
const FROZEN: Duration = Duration::from_secs(4);
/// While at least this many other clients of its tenant are at work, some of them must complete an iteration during a
/// freeze. The last few could all be frozen at the same time.
const OTHERS: usize = 20;
/// Small, so that statements are evicted from server connections all the time.
const PREPARED_CACHE_SIZE: usize = 4;
/// Any single step taking longer than this is a hang.
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// The sampler must look at `pg_stat_activity` at least this often on average (it tries every 20 ms).
const MIN_SAMPLES_PER_SECOND: f64 = 10.0;
/// The raw client's statement: the same client-side name in every tenant, with a text that differs per tenant.
const RAW_STATEMENT: &str = "tenant_stmt";

/// What one client sees in a row: `who`, `current_user`, `current_database()` and `application_name`.
const COLUMNS: &str =
    "who, current_user::text, current_database()::text, current_setting('application_name')";

// The only outcomes other than success that the gate accepts, with why they can happen. Everything else fails the gate at
// once. The last two are looked for on the frozen connection only, where they are not just accepted but required.
const CANCELLED_SLEEP: &str =
    "57014 on the client's own pg_sleep: the gate sent a cancel for exactly that statement";

const CUT_WHILE_NOT_READING: &str =
    "closed in the middle of a result: the gate had stopped reading exactly this one";
const CUT_WHILE_SILENT: &str =
    "25P03 and closed: the gate had gone silent inside exactly this transaction";

type Step<T> = Result<T, String>;

#[derive(Default, Debug)]
struct Tally {
    attempted: usize,
    succeeded: usize,
    disconnects: BTreeMap<&'static str, usize>,
    cancels: usize,
    sets: usize,
    /// Outcomes from the allowed list, by kind.
    allowed: BTreeMap<&'static str, usize>,
}

impl Tally {
    fn add(&mut self, o: &Tally) {
        self.attempted += o.attempted;
        self.succeeded += o.succeeded;
        for (k, v) in &o.disconnects {
            *self.disconnects.entry(k).or_default() += v;
        }
        self.cancels += o.cancels;
        self.sets += o.sets;
        for (k, v) in &o.allowed {
            *self.allowed.entry(k).or_default() += v;
        }
    }
}

fn tenant_name(t: usize) -> String {
    format!("iso_t{t}")
}

/// Runs `fut` within [`STEP_TIMEOUT`]. A hang or any error is fatal, described with its SQLSTATE and message.
async fn step<T>(
    what: &str,
    ctx: &str,
    fut: impl Future<Output = Result<T, tokio_postgres::Error>>,
) -> Step<T> {
    match tokio::time::timeout(STEP_TIMEOUT, fut).await {
        Err(_) => Err(format!("{ctx}: {what} hung for 60 s")),
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(describe(ctx, what, &e)),
    }
}

fn describe(ctx: &str, what: &str, e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) if d.code().code() == "57014" => format!(
            "{ctx}: {what} failed with SQLSTATE 57014 ({}), but no cancel was sent for it",
            d.message()
        ),
        Some(d) => format!(
            "{ctx}: {what} failed with SQLSTATE {}: {}",
            d.code().code(),
            d.message()
        ),
        None => format!("{ctx}: {what} failed without a server error: {e}"),
    }
}

/// Reads raw replies up to ReadyForQuery within [`STEP_TIMEOUT`]; an ErrorResponse among them is fatal.
async fn raw_until_ready(c: &mut RawClient, what: &str, ctx: &str) -> Step<Vec<Message>> {
    let replies = tokio::time::timeout(STEP_TIMEOUT, c.until_ready())
        .await
        .map_err(|_| format!("{ctx}: {what} (raw client) hung for 60 s"))?;
    if let Some(e) = replies.iter().find(|m| m.tag == b'E') {
        let (code, message) = error_fields(e);
        return Err(format!(
            "{ctx}: {what} (raw client) failed with SQLSTATE {code}: {message}"
        ));
    }
    Ok(replies)
}

/// Every column of a DataRow, as text (`None` for null).
fn columns(m: &Message) -> Vec<Option<String>> {
    let p = &m.payload;
    let n = i16::from_be_bytes([p[0], p[1]]) as usize;
    let mut at = 2;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let len = i32::from_be_bytes(p[at..at + 4].try_into().unwrap());
        at += 4;
        if len < 0 {
            out.push(None);
        } else {
            let end = at + len as usize;
            out.push(Some(String::from_utf8_lossy(&p[at..end]).into_owned()));
            at = end;
        }
    }
    out
}

/// What the clients of one tenant have done so far.
#[derive(Default)]
struct Progress {
    iterations: AtomicUsize,
    /// Clients that have not finished.
    at_work: AtomicUsize,
}

struct Worker {
    progress: Arc<Progress>,
    port: u16,
    tenant: String,
    password: String,
    id: usize,
    seed: u64,
    rng: StdRng,
    /// The application_name this client last set; every row must show it.
    app: String,
    generation: usize,
    client: Option<(Client, JoinHandle<()>)>,
    /// Same text in every tenant.
    select_by_key: Option<Statement>,
    insert: Option<Statement>,
    /// Text that names the tenant: a statement registered by another pool under the same server name would show.
    tenant_select: Option<Statement>,
    /// A second session of the same tenant over the raw protocol, never setting application_name, with
    /// [`RAW_STATEMENT`] prepared on it.
    raw: Option<RawClient>,
    iteration: usize,
    tally: Tally,
}

impl Worker {
    fn ctx(&self) -> String {
        format!(
            "seed {}, tenant {}, client {}, iteration {}",
            self.seed, self.tenant, self.id, self.iteration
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
        let tenant_select = format!(
            "select {COLUMNS}, '{}'::text from t where id = $1",
            self.tenant
        );
        self.select_by_key = Some(step("prepare", &ctx, self.client().prepare(&select)).await?);
        self.insert = Some(step("prepare", &ctx, self.client().prepare(&insert)).await?);
        self.tenant_select =
            Some(step("prepare", &ctx, self.client().prepare(&tenant_select)).await?);
        Ok(())
    }

    /// Connects the raw session and prepares [`RAW_STATEMENT`] with this tenant's text.
    async fn connect_raw(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let mut c = tokio::time::timeout(
            STEP_TIMEOUT,
            RawClient::connect(self.port, &self.tenant, &self.tenant, &self.password),
        )
        .await
        .map_err(|_| format!("{ctx}: raw connect hung for 60 s"))?
        .map_err(|(code, m)| format!("{ctx}: raw connect failed with SQLSTATE {code}: {m}"))?;
        let text = format!(
            "select '{}'::text, current_user::text, current_database()::text, \
             current_setting('application_name'), $1::int",
            self.tenant
        );
        c.send_all(&[parse(RAW_STATEMENT, &text, &[23]), sync()])
            .await;
        let replies = raw_until_ready(&mut c, "raw Parse", &ctx).await?;
        if tags(&replies) != "1Z" {
            return Err(format!("{ctx}: raw Parse answered {:?}", tags(&replies)));
        }
        self.raw = Some(c);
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
        self.tenant_select = None;
    }

    fn check(&self, what: &str, who: &str, user: &str, db: &str, app: &str) -> Step<()> {
        if who != self.tenant || user != self.tenant || db != self.tenant || app != self.app {
            return Err(format!(
                "{}: {what} returned who={who:?} current_user={user:?} current_database={db:?} \
                 application_name={app:?}; expected {:?} and application_name {:?}",
                self.ctx(),
                self.tenant,
                self.app
            ));
        }
        Ok(())
    }

    /// Column `i` of `row`; a row of another shape (another statement's) is a mismatch, not a panic.
    fn col<'a, T: tokio_postgres::types::FromSql<'a>>(
        &self,
        what: &str,
        row: &'a Row,
        i: usize,
    ) -> Step<T> {
        row.try_get(i).map_err(|e| {
            format!(
                "{}: {what} returned a row of {} columns that does not fit its statement: {e}",
                self.ctx(),
                row.len()
            )
        })
    }

    fn check_row(&self, what: &str, row: &Row) -> Step<()> {
        let who: String = self.col(what, row, 0)?;
        let user: String = self.col(what, row, 1)?;
        let db: String = self.col(what, row, 2)?;
        let app: String = self.col(what, row, 3)?;
        self.check(what, &who, &user, &db, &app)
    }

    async fn iteration(&mut self) -> Step<()> {
        let ctx = self.ctx();
        if self.client.is_none() {
            self.connect().await?;
        }
        if self.raw.is_none() {
            self.connect_raw().await?;
        }

        // A prepared select by key, on a statement prepared once per connection, with the same text in every tenant.
        let key: i32 = self.rng.random_range(1..=1000);
        let stmt = self.select_by_key.clone().expect("prepared");
        let row = step(
            "prepared select",
            &ctx,
            self.client().query_one(&stmt, &[&key]),
        )
        .await?;
        self.check_row("prepared select", &row)?;

        // The same with a text that names the tenant.
        let stmt = self.tenant_select.clone().expect("prepared");
        let row = step(
            "tenant-specific select",
            &ctx,
            self.client().query_one(&stmt, &[&key]),
        )
        .await?;
        self.check_row("tenant-specific select", &row)?;
        let literal: String = self.col("tenant-specific select", &row, 4)?;
        if literal != self.tenant {
            return Err(format!(
                "{ctx}: tenant-specific select ran another tenant's text: literal {literal:?}"
            ));
        }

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
        let strangers: i64 = self.col("count in a transaction", &row, 0)?;
        let db: String = self.col("count in a transaction", &row, 1)?;
        if strangers != 0 || db != self.tenant {
            return Err(format!(
                "{ctx}: {strangers} rows of another tenant in {db:?}"
            ));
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
            .ok_or_else(|| format!("{ctx}: plain query returned no row"))?;
        let col = |i| row.get(i).unwrap_or("<null>").to_string();
        self.check("plain query", &col(0), &col(1), &col(2), &col(3))?;

        // A statement prepared and closed on the spot (named), from one of several texts, as drivers that do not
        // keep statements do. Even variants name the tenant; odd ones are the same in every tenant.
        let variant: i32 = self.rng.random_range(0..6);
        let literal = if variant % 2 == 0 {
            self.tenant.clone()
        } else {
            "shared".to_string()
        };
        let row = step(
            "one-off statement",
            &ctx,
            self.client().query_one(
                &format!(
                    "select {COLUMNS}, $1::int + {variant}, '{literal}'::text from t where id = $2"
                ),
                &[&variant, &key],
            ),
        )
        .await?;
        self.check_row("one-off statement", &row)?;
        let sum: i32 = self.col("one-off statement", &row, 4)?;
        let got: String = self.col("one-off statement", &row, 5)?;
        if sum != 2 * variant || got != literal {
            return Err(format!(
                "{ctx}: one-off statement {variant} answered {sum} and {got:?}, expected {} and {literal:?}",
                2 * variant
            ));
        }

        // The raw session: the same client-side statement name in every tenant, with the tenant's own text.
        self.raw_execute().await?;

        if self.rng.random_bool(P_EXTRA) {
            self.set_application_name().await?;
        }
        if self.rng.random_bool(P_EXTRA) {
            self.cancel_sleep().await?;
        }
        if self.rng.random_bool(P_EXTRA) {
            match self.rng.random_range(0..3) {
                0 => self.disconnect_in_transaction().await?,
                1 => self.disconnect_mid_statement().await?,
                _ => self.disconnect_before_sync().await?,
            }
        }
        if self.rng.random_bool(P_FREEZE) {
            self.freeze().await?;
        }
        Ok(())
    }

    /// Bind/Execute/Sync of [`RAW_STATEMENT`]: the row must carry this tenant's literal, user and database, the
    /// key it was given, and an empty application_name (this session never set one).
    async fn raw_execute(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let key: i32 = self.rng.random_range(1..=1000);
        let c = self.raw.as_mut().expect("connected");
        c.send_all(&[
            bind("", RAW_STATEMENT, &[&key.to_string()]),
            execute("", 0),
            sync(),
        ])
        .await;
        let replies = raw_until_ready(c, "raw execute", &ctx).await?;
        if tags(&replies) != "2DCZ" {
            return Err(format!("{ctx}: raw execute answered {:?}", tags(&replies)));
        }
        let got = columns(&replies[1]);
        let t = Some(self.tenant.clone());
        let want = vec![
            t.clone(),
            t.clone(),
            t,
            Some(String::new()),
            Some(key.to_string()),
        ];
        if got != want {
            return Err(format!(
                "{ctx}: raw statement {RAW_STATEMENT} returned {got:?}, expected {want:?}"
            ));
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
            .map_err(|_| format!("{ctx}: cancelled sleep hung for 60 s"))?;
        self.tally.cancels += 1;
        match r {
            Ok(()) => Ok(()),
            Err(e) if e.as_db_error().is_some_and(|d| d.code().code() == "57014") => {
                *self.tally.allowed.entry(CANCELLED_SLEEP).or_default() += 1;
                Ok(())
            }
            Err(e) => Err(describe(&ctx, "cancelled sleep", &e)),
        }
    }

    /// Opens a transaction, inserts, and closes the socket while idle in it; then connects again.
    async fn disconnect_in_transaction(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let insert = self.insert.clone().expect("prepared");
        let tenant = self.tenant.clone();
        step("begin", &ctx, self.client().batch_execute("BEGIN")).await?;
        let row = step("insert", &ctx, self.client().query_one(&insert, &[&tenant])).await?;
        self.check_row("insert before a disconnect", &row)?;
        self.kill();
        *self
            .tally
            .disconnects
            .entry("idle in a transaction")
            .or_default() += 1;
        self.connect().await
    }

    /// The raw session opens a transaction, inserts and starts a `pg_sleep`, then closes its socket after a random
    /// delay, usually while the statement runs on the server; then it connects again.
    async fn disconnect_mid_statement(&mut self) -> Step<()> {
        let mut c = self.raw.take().expect("connected");
        c.send_query(&format!(
            "BEGIN; INSERT INTO t (who, n) VALUES ('{}', -1); SELECT pg_sleep(0.1)",
            self.tenant
        ))
        .await;
        tokio::time::sleep(Duration::from_millis(self.rng.random_range(0..150))).await;
        drop(c);
        *self
            .tally
            .disconnects
            .entry("while a statement runs")
            .or_default() += 1;
        self.connect_raw().await
    }

    /// The raw session sends Parse/Bind/Execute of an insert and a Flush, but no Sync (its implicit transaction is
    /// open), sometimes reads the replies, and closes its socket; then it connects again.
    async fn disconnect_before_sync(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let mut c = self.raw.take().expect("connected");
        let insert = format!("insert into t (who, n) values ('{}', -1)", self.tenant);
        c.send_all(&[
            parse("", &insert, &[]),
            bind("", "", &[]),
            execute("", 0),
            flush(),
        ])
        .await;
        if self.rng.random_bool(0.5) {
            let mut got = Vec::new();
            for _ in 0..3 {
                let m = tokio::time::timeout(STEP_TIMEOUT, c.recv())
                    .await
                    .map_err(|_| format!("{ctx}: replies before Sync hung for 60 s"))?;
                if m.tag == b'E' {
                    let (code, message) = error_fields(&m);
                    return Err(format!(
                        "{ctx}: insert before Sync failed with SQLSTATE {code}: {message}"
                    ));
                }
                got.push(m);
            }
            if tags(&got) != "12C" {
                return Err(format!(
                    "{ctx}: insert before Sync answered {:?}",
                    tags(&got)
                ));
            }
        }
        drop(c);
        *self
            .tally
            .disconnects
            .entry("between Parse and Sync")
            .or_default() += 1;
        self.connect_raw().await
    }

    /// A connection of its own takes a server connection and freezes: it stops reading a result far larger than all
    /// buffers, or goes silent inside a transaction. It must be cut, have seen nothing but its own rows, and not have
    /// kept the other clients of the tenant from completing iterations.
    async fn freeze(&mut self) -> Step<()> {
        let ctx = self.ctx();
        let connect = RawClient::connect(self.port, &self.tenant, &self.tenant, &self.password);
        let mut c = tokio::time::timeout(STEP_TIMEOUT, connect)
            .await
            .map_err(|_| format!("{ctx}: connect before a freeze hung for 60 s"))?
            .map_err(|(code, m)| {
                format!("{ctx}: connect before a freeze failed with SQLSTATE {code}: {m}")
            })?;
        let mid_result = self.rng.random_bool(0.5);
        let mut rows = Vec::new();
        if mid_result {
            c.send_query(&format!(
                "select '{}'::text, current_user::text, current_database()::text, \
                 current_setting('application_name'), repeat('x', 1000) from generate_series(1, 100000)",
                self.tenant
            ))
            .await;
            // With the first row it has a server connection. Until then it may have to queue, which is no freeze.
            while rows.is_empty() {
                let m = tokio::time::timeout(STEP_TIMEOUT, c.recv())
                    .await
                    .map_err(|_| format!("{ctx}: the result to freeze in hung for 60 s"))?;
                match m.tag {
                    b'T' => {}
                    b'D' => rows.push(m),
                    b'E' => {
                        let (code, message) = error_fields(&m);
                        return Err(format!(
                            "{ctx}: the result to freeze in failed with SQLSTATE {code}: {message}"
                        ));
                    }
                    _ => return Err(format!("{ctx}: the result to freeze in began with {m:?}")),
                }
            }
        } else {
            c.send_query("BEGIN").await;
            raw_until_ready(&mut c, "BEGIN before a freeze", &ctx).await?;
            let insert = format!("INSERT INTO t (who, n) VALUES ('{}', -1)", self.tenant);
            c.send_query(&insert).await;
            raw_until_ready(&mut c, "INSERT before a freeze", &ctx).await?;
        }

        let done = self.progress.iterations.load(Ordering::SeqCst);
        let thawed = FrozenClient::new(c).freeze(FROZEN).await;
        let done_after = self.progress.iterations.load(Ordering::SeqCst);
        if !thawed.closed {
            return Err(format!("{ctx}: a client frozen for {FROZEN:?} was not cut"));
        }
        if self.progress.at_work.load(Ordering::SeqCst) > OTHERS && done_after == done {
            return Err(format!(
                "{ctx}: no client of the tenant completed an iteration during a freeze"
            ));
        }
        let outcome = if mid_result {
            rows.extend(thawed.received);
            for m in &rows {
                if m.tag != b'D' {
                    return Err(format!("{ctx}: a result cut short went on with {m:?}"));
                }
                let got = columns(m);
                let t = Some(self.tenant.clone());
                if got.len() != 5 || got[..4] != [t.clone(), t.clone(), t, Some(String::new())] {
                    return Err(format!(
                        "{ctx}: a frozen client received a row of {:?}",
                        &got[..got.len().min(4)]
                    ));
                }
            }
            CUT_WHILE_NOT_READING
        } else {
            let got = &thawed.received[..];
            if got.len() != 1 || got[0].tag != b'E' || error_fields(&got[0]).0 != "25P03" {
                return Err(format!("{ctx}: a silent client was cut with {got:?}"));
            }
            CUT_WHILE_SILENT
        };
        *self.tally.allowed.entry(outcome).or_default() += 1;
        Ok(())
    }

    async fn run(mut self, stop: Arc<AtomicBool>) -> Result<Tally, String> {
        for i in 0..ITERATIONS {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            self.iteration = i;
            self.tally.attempted += 1;
            self.iteration().await?;
            self.tally.succeeded += 1;
            self.progress.iterations.fetch_add(1, Ordering::SeqCst);
        }
        self.progress.at_work.fetch_sub(1, Ordering::SeqCst);
        self.kill();
        self.raw = None;
        Ok(self.tally)
    }
}

/// The highest number of tenant backends seen at once, in total and per tenant.
#[derive(Default, Debug)]
struct Peaks {
    total: i64,
    per_tenant: BTreeMap<String, i64>,
    /// Those that were encrypted and should not be, or the other way round.
    wrongly_encrypted: i64,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "the isolation gate takes minutes: run it with --ignored"]
async fn tenants_never_cross() {
    let Some(pg) = test_pg() else {
        skipped("the test PostgreSQL is not set");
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
        // 800 logins at once take an unoptimized build on a small machine longer than the default `startup_timeout`.
        "[node]\nstartup_timeout = \"300s\"\nprepared_cache_size = {PREPARED_CACHE_SIZE}\nclient_write_timeout = \"{FREEZE_TIMEOUT}\"\n\
         idle_in_transaction_timeout = \"{FREEZE_TIMEOUT}\"\n{}",
        pg.upstream("main", UPSTREAM_MAX)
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
    let samples = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let taken = samples.clone();
        let admin = admin_client(&pg, "postgres").await;
        let names = names.clone();
        let stop = stop_sampling.clone();
        tokio::spawn(async move {
            let mut peaks = Peaks::default();
            while !stop.load(Ordering::Relaxed) {
                let rows = admin
                    .query(
                        "select usename::text, count(*), count(*) filter (where s.ssl <> $2) \
                         from pg_stat_activity a join pg_stat_ssl s using (pid) \
                         where backend_type = 'client backend' and usename::text = any($1) group by 1",
                        &[&names, &upstream_tls_wanted()],
                    )
                    .await
                    .expect("sample pg_stat_activity");
                let mut total = 0;
                for r in rows {
                    let (user, n): (String, i64) = (r.get(0), r.get(1));
                    total += n;
                    peaks.wrongly_encrypted += r.get::<_, i64>(2);
                    let peak = peaks.per_tenant.entry(user).or_default();
                    *peak = (*peak).max(n);
                }
                peaks.total = peaks.total.max(total);
                taken.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            peaks
        })
    };

    let mut logins = JoinSet::new();
    for t in 0..TENANTS {
        let progress = Arc::new(Progress::default());
        progress.at_work.store(CLIENTS_PER_TENANT, Ordering::SeqCst);
        for c in 0..CLIENTS_PER_TENANT {
            let id = t * CLIENTS_PER_TENANT + c;
            let tenant = names[t].clone();
            let mut worker = Worker {
                progress: progress.clone(),
                port: proxy.port,
                app: format!("{tenant}_c{id}_g0"),
                tenant,
                password: passwords[t].clone(),
                id,
                seed,
                rng: StdRng::seed_from_u64(seed ^ (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                generation: 0,
                client: None,
                select_by_key: None,
                insert: None,
                tenant_select: None,
                raw: None,
                iteration: 0,
                tally: Tally::default(),
            };
            logins.spawn(async move {
                worker.connect().await?;
                worker.connect_raw().await?;
                Ok::<_, String>(worker)
            });
        }
    }
    // Everyone logs in before anyone starts. The key derivations of 800 logins at once keep this process busy for
    // seconds, and a client of it that is in a transaction then would be silent for longer than FREEZE_TIMEOUT.
    let mut workers = Vec::new();
    while let Some(worker) = logins.join_next().await {
        match worker.expect("a client logs in") {
            Ok(worker) => workers.push(worker),
            Err(m) => panic!("isolation gate failed: {m}"),
        }
    }

    // The rate counts from here: samples of the login phase say nothing about the run.
    let sampled_before = samples.load(Ordering::Relaxed);
    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let mut clients = JoinSet::new();
    for worker in workers {
        clients.spawn(worker.run(stop.clone()));
    }
    let mut tally = Tally::default();
    let mut fatal = None;
    while let Some(r) = clients.join_next().await {
        let outcome = match r {
            Ok(o) => o,
            // A panic in a client (the raw client panics on a broken connection) is a failure like any other.
            Err(e) => Err(format!("seed {seed}: a client task failed: {e}")),
        };
        match outcome {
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
    let samples = samples.load(Ordering::Relaxed) - sampled_before;
    stop_sampling.store(true, Ordering::Relaxed);
    let peaks = sampler.await.expect("sampler");
    if let Some(m) = fatal {
        panic!("isolation gate failed: {m}");
    }

    // Every transaction was rolled back, including those of the clients that vanished inside one.
    for name in &names {
        let c = admin_client(&pg, name).await;
        let left: i64 = c
            .query_one("select count(*) from t where n < 0 or who <> $1", &[name])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            left, 0,
            "seed {seed}: {name}: rows of a rolled-back transaction remain"
        );
    }
    drop(proxy);

    println!(
        "isolation gate: seed {seed}, upstream TLS {}, {:.1} s, {} of {} iterations succeeded, disconnects {:?}, {} cancels, {} SETs, \
         allowed outcomes {:?}, peak {} tenant backends (per tenant {:?}), {} samples",
        upstream_tls_wanted(),
        elapsed.as_secs_f64(),
        tally.succeeded,
        tally.attempted,
        tally.disconnects,
        tally.cancels,
        tally.sets,
        tally.allowed,
        peaks.total,
        peaks.per_tenant,
        samples
    );
    assert_eq!(tally.attempted, TENANTS * CLIENTS_PER_TENANT * ITERATIONS);
    assert!(
        samples as f64 >= elapsed.as_secs_f64() * MIN_SAMPLES_PER_SECOND,
        "only {} samples of pg_stat_activity in {:.1} s",
        samples,
        elapsed.as_secs_f64()
    );
    assert_eq!(
        peaks.wrongly_encrypted,
        0,
        "ARCO_TEST_UPSTREAM_TLS is {}",
        upstream_tls_wanted()
    );
    for cut in [CUT_WHILE_NOT_READING, CUT_WHILE_SILENT] {
        assert!(tally.allowed.contains_key(cut), "none was {cut}");
    }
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
