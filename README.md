# arco-proxy

A PostgreSQL connection pooler written in Rust, built for many small tenants on shared PostgreSQL instances (Amazon
RDS and Aurora in particular) and for short-lived clients such as AWS Lambda functions running PHP.

## Status

**Pre-release.** Milestone 1 is done: the core proxy with configuration from a file. Milestone 2 is under way; reload,
graceful shutdown, the admin console, metrics and a status page are there. Not there yet: AWS SSM Parameter Store as a configuration
source, and Arco Cloud mode. Do not run it in production yet.

## What it is

- A transaction pooler. A client holds a server connection only from the first statement of a transaction until the
  server reports that the transaction is over; between transactions it holds nothing.
- One pool per (database, user) pair. A server connection is opened for one pool and never serves another, so a
  client can never run a statement on another tenant's connection. This is tested by the isolation gate below.
- `pool_size` limits each pool; `upstream_max` limits all pools of one PostgreSQL instance together, with a fair
  queue between pools, so one busy tenant cannot starve the others. A full pool queues clients up to
  `query_wait_timeout` (default 30 s) and then answers `53300`; it never closes or bans the pool.
- No server connection is kept while a pool is idle (they close after `server_idle_timeout`, default 60 s), and no
  keep-alive query is ever sent, so an Aurora cluster scaled to 0 ACU can pause.
- Clients use the same database name, user and password they would use against PostgreSQL directly.

## What it is not

- Not a session pooler or a statement pooler: transaction pooling only.
- No read/write splitting, no query routing, no sharding, no query cache.
- No load balancing or failover between instances. Each new server connection looks the host name up again through
  the operating system's resolver (the proxy keeps no DNS cache of its own), so it follows an Aurora failover once
  DNS does. Server connections already open stay where they are until they close.

## Supported clients

PHP with PDO (`pdo_pgsql`) is the supported client. The PDO suite (`php/run.sh`) runs these cases through the proxy
and directly against PostgreSQL and requires the same output from both, on PHP 8.3, 8.4 and 8.5: server-side and
emulated prepares, transactions with nested savepoints, statement objects freed inside and outside a transaction,
`DEALLOCATE name` and `DEALLOCATE ALL` sent by the application, persistent connections (`ATTR_PERSISTENT`),
reconnecting, the `SET` sequence of Laravel's PostgreSQL connector, a 100,000-row result, `COPY` in both directions,
recovery from an error inside a transaction, a `search_path` per client, a column added while a prepared statement is
held, and two tenants interleaved in one process.

`pdo_pgsql` frees a prepared statement (when a statement object is destroyed) in one of two ways, and the proxy
handles both: it answers either one itself and never forwards it, since server-side statements are shared. Which one
a build sends was observed by `php/run.sh` with the official `php:<version>-cli` images, from the server log of a
direct connection:

| PHP    | libpq | Frees a statement with             |
|--------|-------|------------------------------------|
| 8.3.38 | 17.12 | a plain `DEALLOCATE pdo_stmt_...` query |
| 8.4.29 | 17.12 | a protocol `Close` message          |
| 8.5.14 | 17.12 | a protocol `Close` message          |

So the PHP version decides as well as libpq: PHP 8.3 sends `DEALLOCATE` even when linked against libpq 17.

Other clients are not tested as such. The Rust integration tests drive the proxy with `tokio-postgres` and with a
raw protocol client.

The Rust test suites pass against PostgreSQL 14, 15, 16, 17 and 18 (on 14 one test that measures round trips through
`pg_stat_force_next_flush()`, which 14 lacks, skips); the isolation gate and the PDO suite run against PostgreSQL 16
and 18.

## Things you must know

- **Client authentication is SCRAM-SHA-256 only.** No MD5, no `trust`. Toward PostgreSQL the proxy answers
  SCRAM-SHA-256 or MD5 with the password from its configuration, and accepts a server that asks for no password
  (`trust`); it refuses a server that asks for a cleartext password.
- **TLS toward PostgreSQL verifies the certificate and the host name by default** (`tls = "verify-full"`), against the
  Amazon RDS CA bundle embedded in the binary plus an optional `ca_file`, **not** against the public CAs of the
  operating system. Other options: `tls = "require"` (encrypted, not verified) and `tls = "disable"`.
- **TLS toward clients** is off unless `[node.tls]` gives a certificate and key; with `required = true` a client
  whose connection is not TLS is refused with `28000` before authentication.
- **Prepared statements are shared.** A named statement a client prepares (protocol `Parse`) is kept per client and
  prepared on server connections under a name the proxy chooses (`ARCO_` and 16 hex digits), shared by all clients
  of the same (database, user) pool that prepare the same text with the same `search_path`. A client must not use
  statement names of the form `ARCO_...` in SQL. SQL-level `PREPARE` and `EXECUTE` sent as queries are not tracked:
  they run on whatever server connection the transaction gets.
- **After a schema change, a statement prepared before it is prepared again where that is safe.** When, for example, a
  migration adds a column to a table a prepared statement reads, PostgreSQL refuses the old statement with `0A000`
  (`cached plan must not change result type`). The proxy prepares it again and repeats the batch once, so the client
  sees no error, if the batch started outside a transaction and ends with `Sync`, asks for the statement's description
  by the name it runs it under before it executes anything (as PDO does each time), does not choose a result format for
  each column, and nothing of it has run or reached the client. Otherwise the error is reported, once per server
  connection: the proxy closes that connection when its transaction ends, but a retry can still land on another one
  that holds the old statement. Applications should retry the transaction.

  Repeating a batch has two visible effects. Its `Bind` evaluates the parameter input twice, so a domain check or type
  input function with side effects that a rollback does not undo (a sequence, a session advisory lock) runs twice. And
  a cancel request that arrives between the two sends is lost.
- **`DEALLOCATE name` and `DEALLOCATE ALL`** sent as a query are answered by the proxy and only remove the client's
  own statements; so is a protocol `Close`. Within a transaction, `DEALLOCATE ALL`, and a name the client did not
  prepare by the protocol, go to the server, so SQL-level `PREPARE`, `EXECUTE` and `DEALLOCATE` work there.
  `DISCARD ALL` is forwarded and clears the client's statements too.
- **Session settings.** The proxy tracks, per client, its startup parameters and each session-level `SET` it can read
  (`SET [SESSION] name = value`, `SET name TO value`, `SET TIME ZONE`, `SET NAMES`,
  `SET SESSION CHARACTERISTICS AS TRANSACTION ...`), whether sent as a query or prepared and executed, and applies
  them on every server connection the client gets. A `SET` inside a transaction counts only if the transaction
  commits; `SET LOCAL` is not tracked. `RESET name` and `RESET ALL` are tracked.
- **A `SET` the proxy cannot read** (a value bound as a parameter, several statements in one query, a comment, a
  dollar quote or non-ASCII text in it) runs, but the server connection is reset after that transaction, so the
  client loses the setting after it. The same happens after a `ROLLBACK` in a transaction that used savepoints and
  changed settings.
- **`set_config()`, and settings changed inside functions, are detected only for the parameters PostgreSQL reports to
  clients** (`TimeZone`, `DateStyle`, `client_encoding`, `application_name` and a few more; `search_path` from PostgreSQL
  18). The server connection is then reset after that transaction, so the client loses the setting after it and nobody
  else gets it. Any other value set that way can stay on the server connection and be seen by the next client of the
  same pool (never by another pool).
- **Failed logins are limited** to 10 wrong passwords per minute per (source address, database, user). A login with
  the right password never uses up that budget, but while a (source address, database, user) is at its limit, every
  login for it is refused with `53300`, including one with the right password. So a single stale deployment that
  still uses an old password, behind the same source address (for example the same NAT), can lock out correct logins
  for that database user until it stops.
- **Laravel sends `client_encoding` when it connects**, so each of its logins briefly takes a server connection from
  the pool. When the pool stays saturated for `query_wait_timeout`, the login fails with `53300`.
- **Messages larger than 64 MiB** are refused in either direction: a client that sends one is disconnected, and a
  server connection that sends one is closed (the client gets `08006`).
- **A pooled server connection that died while idle costs no client an error**: it is noticed before it is used, and
  another one is taken or opened. There is no retry when a connection dies later, while a client holds it: that
  client gets `08006` and is disconnected; it must reconnect.
- **`query_wait_timeout` bounds the whole wait for a server connection**, including opening a new one. A client
  waiting for an Aurora cluster to resume from 0 ACU needs a `query_wait_timeout` long enough for that
  (`connect_timeout`, default 120 s, bounds the opening itself). The wait the proxy measures is this same one, and an
  opening given up when it ends counts as a failed connect too.
- **Pausing a pool** (`PAUSE` in the [admin console](#admin-console)) makes its queries wait, for at most `query_wait_timeout`, and is complete when no server connection of that (database, user) is
  open, including those of a pool that was removed and added again. Clients can still log in, also after a change of the
  password, with two exceptions: a client that sends startup parameters (Laravel does), and any client while the pool
  knows nothing of the server it points at, because it has not connected since the proxy started, since the pool was
  added or since it was pointed there. These logins need a server connection: they wait, and get `53300` at
  `query_wait_timeout`.
- **Pointing a pool at another server** (host, port, TLS mode or database) is safe for clients that log in afterwards:
  they are told the parameters (`server_version`, `client_encoding`, `standard_conforming_strings` and the like) of the
  new server, never those of the previous one. A client that was already logged in is sent the values that differ ahead
  of the first reply from the new server, which is after it wrote its first statement for it; a parameter that only the
  old server reported is not retracted. So if the new server has another `standard_conforming_strings`, encoding or
  version, a statement can be read differently from how the client meant it: making sure the two agree, or that clients
  reconnect, is up to you.
- **`in_hot_standby` follows a promotion**: once a server connection of the pool has reported it, the next logins are
  told. Other defaults changed on a running server (`ALTER SYSTEM`, `ALTER DATABASE`) are told to logins once the pool
  has opened a new server connection. While a pool has no client that runs anything, nothing is learned: if a server is
  replaced behind the same host name, clients that decide at login (`target_session_attrs`) see the old values until
  some client of the pool has run a statement.
- **Cancel requests** reach the server connection the client holds at that moment, and nothing at any other time. At
  most 16 are on their way to servers at once, and at most `cancel_permits_per_pool` (default 4) for one pool;
  further ones are dropped.

## Unsupported session features

Transaction pooling shares server connections between clients of the same pool, so state that must survive a
transaction does not work:

- `LISTEN` / `NOTIFY` listeners
- session-level advisory locks (`pg_advisory_lock`; transaction-level ones work)
- `WITH HOLD` cursors
- temporary tables kept across transactions
- `SET SESSION AUTHORIZATION` and `SET ROLE` across transactions
- SQL-level `PREPARE` / `EXECUTE` across transactions
- the unnamed prepared statement across transactions: a `Bind` without a `Parse` since the last transaction may find that
  of another client of the pool (drivers send both together)

The proxy does not try to detect all of these. Whatever such state is left behind can only ever be seen by clients
of the same (database, user) pool.

## Configuration

A minimal configuration file:

```toml
[node]
listen = "0.0.0.0:6432"

[upstreams.main]
host = "mydb.abc123.us-east-1.rds.amazonaws.com"
port = 5432
upstream_max = 20

[[pools]]
upstream = "main"
database = "shop"
user = "shop"
password = { env = "SHOP_DB_PASSWORD" }
pool_size = 10
```

Run it with `arco-proxy --config arco-proxy.toml`. Clients connect to port 6432 with database `shop`, user `shop` and
the same password. The pool's password comes from `{ env = "NAME" }`, `{ file = "/path" }` or `{ value = "..." }`.

Optional settings: in `[node]`, `max_clients` (5000), `query_wait_timeout` ("30s"), `server_idle_timeout` ("60s"),
`server_lifetime` ("1h"), `connect_timeout` ("120s"), `prepared_cache_size` (200 statements per server connection),
`client_write_timeout` ("30s"), `shutdown_grace` ("30s") and `[node.tls]` with `cert_file`, `key_file` and `required`; per upstream, `tls` and
`ca_file`; per pool, `upstream_database` when the database has another name on the server. Durations are written like
`"500ms"`, `"30s"`, `"5m"` or `"1h"`. A configuration with an error is refused as a whole, and error messages never
show a password.

`client_write_timeout` is the time a client that holds a server connection gets to accept each chunk of up to 64 KiB
of its result; a client that takes longer is disconnected. At the default, a client that reads a large result more
slowly than a few tens of kilobytes per second can be cut. Raise the setting if you have such clients.

`prepared_cache_size` is fixed for a server connection when it is opened: when the configuration changes at run time, the
new value holds for connections opened from then on, and an open one keeps the old value until it closes
(`server_lifetime` at the latest).

## Changing the configuration while it runs

On `SIGHUP`, or `RELOAD` in the [admin console](#admin-console), the proxy reads its configuration file again, with the password, certificate and CA files it names, and
applies what changed. No transaction is cut, and pools that did not change are not touched.

- A file that cannot be read or has any error in it changes nothing. The log says why (`config_rejected`), and the proxy
  goes on with the configuration it has.
- **Replace the file by rename** (write a new file beside it, then `mv` it over the old one); do not rewrite it in place.
  A file written in place can be read half-written, and not every half is an error. These still parse, and are applied:
  a file cut between two `[[pools]]` sections (the pools after the cut are removed), inside the last number
  (`pool_size = 20` becomes 2), or before an optional key such as `upstream_database` (which then has its default). The
  same goes for the password, certificate and CA files.
- A configuration without any pool is refused, also at the start: an empty file, one cut after its first comment or after
  `[node]`. So a reload never removes every pool. An empty password, and a `ca_file` that is not PEM or has no usable
  certificate, are refused too.
- A new pool can be logged in to at once. The clients of a removed one get `57P01`: at once if they are outside a
  transaction, otherwise when it ends.
- A new password is required of clients at once; there is no period in which the old one still works. Clients that are
  logged in stay so. Their next transactions run on server connections opened with the new password, so change it in
  PostgreSQL first. The same way, transactions that begin after a change of server run on the new one, and those that are
  open finish on the old one.
- `node.listen`, `[node.tls]` (certificate and key), `admin.listen` and `http.listen` need a restart. A reload that
  changes them applies the rest, keeps the running values of these, and names them in `restart_required`, each time until
  the restart. `[admin]` and `[http]` are each kept as a whole: **a password that changes together with the address of its
  section does not change until the restart, and the old one stays in force**. `restart_required`, and the notices of
  `RELOAD`, then name `admin.password`, `http.password` or `http.status_page` as well. Environment variables are those the process was started with.
- Signals that arrive during a reload lead to one more after it, so the last content of the file wins. A `SIGHUP` before
  the log says `listening` is ignored.

## Admin console

A second listener for `psql`, to look at the proxy and to pause, resume and reload it. It is off unless configured:

```toml
[admin]
listen = "unix:/run/arco-proxy/.s.PGSQL.6432"   # preferred; or a loopback address: "127.0.0.1:6433"
password = { env = "ARCO_ADMIN_PASSWORD" }      # optional on a Unix socket, required on an address
```

```sh
psql -h /run/arco-proxy -p 6432 -U arco arco -c 'SHOW POOLS'
```

- It is reachable from the machine only: any address that is not loopback is refused, and so is a relative socket path.
  The directory of the socket must exist. `psql` finds a socket by the name `.s.PGSQL.<port>` in the directory given with
  `-h`, so name it like that. The file has mode 0600 (only the user the proxy runs as, and root, can connect) and is
  removed at exit. One left behind by a killed process is replaced; one that something listens on is not, and the proxy
  does not start.
- **Only the user the proxy runs as should be able to write in the socket's directory** (`install -d -m 0700 -o arco
  /run/arco-proxy`, or `RuntimeDirectory=` with `RuntimeDirectoryMode=0700` in systemd). Whoever else can write there can
  replace the socket with one of their own and read what is typed. Never use `/tmp`.
- Prefer the socket to a loopback address: every user and program of the machine can connect to an address, take the
  places to log in and guess at the password, and can listen there while the proxy does not run.
- The user is always `arco`; the database can be anything. The password, if there is one, is asked with SCRAM-SHA-256 and
  has the limit of 10 failures per minute that clients have, counted apart from theirs. A reload can change it; who is
  logged in stays so. There is no TLS.
- At most 8 sessions at once, and apart from them 8 connections that have not finished logging in, within
  `startup_timeout` (`53300` beyond either); 4 KiB per message (`54000`, and the connection is closed); and
  `client_write_timeout` for a client that does not read its rows. A session that sends nothing for 10 minutes is closed
  with `57P05`, so that forgotten ones do not keep you from logging in to `RESUME`; one that waits for `PAUSE` or `RELOAD`
  is not idle. When the proxy stops, all get `57P01` at once.
- Nothing typed there is sent to a database. One command per query, in upper or lower case, with or without a `;` at its
  end. Anything else is `42601`; the extended query protocol is `0A000`.

| Command | What it does |
|---|---|
| `SHOW POOLS` | One row per pool: `database`, `user`, `upstream`, `pool_size`, `paused`; clients that hold a server connection, wait for one, or neither (`cl_active`, `cl_waiting`, `cl_idle`); server connections in use or being opened, and free (`sv_active`, `sv_idle`); `maxwait_us`, how long the client that waits longest has waited, in microseconds |
| `SHOW CLIENTS` | One row per logged-in client: `pid` (the one it was given for cancel requests; no process has it), `database`, `user`, `source`, `state` (`idle`, `active`, `waiting`, `in_transaction`), `connected_seconds`, `state_seconds`, `tls` |
| `SHOW SERVERS` | One row per open server connection: `database`, `user`, `backend_pid`, `state` (`idle`, `active`), `age_seconds`, `idle_seconds`, `statements` (prepared ones the proxy keeps on it) |
| `SHOW STATS` | Counters since the start, one row per pool and a last one for the node, whose `database` and `user` are empty. See below |
| `SHOW CONFIG` | `key` and `value` of every setting in force, except that passwords, certificates and keys are left out; `node.tls` and `ca_file` say `true` if there is one. A timeout of `0s` is off. Then `config_generation` (1 at the start, one more for each reload) and `config_error`, why the last reload was refused (empty if it was not) |
| `SHOW VERSION`, `SHOW HELP` | The version, and the list of commands |
| `PAUSE [database]` | Stops serving the pools of the database (all its users), or all pools, and answers when no server connection of theirs is open, which takes as long as their running transactions. After `query_wait_timeout` it gives up waiting with `57014`, and **the pools stay paused**: `PAUSE` again to go on waiting, or `RESUME`. They also stay paused if the client disconnects meanwhile, which is the way to stop waiting (Ctrl-C does nothing). If someone resumes one of them meanwhile, or a reload adds one, it ends with `57014` too: `PAUSE` as the answer means that at that moment all of them are paused and none has a server connection |
| `RESUME [database]` | Ends a pause |
| `RELOAD` | Reads the configuration file again, as `SIGHUP` does and in turn with it, and answers when that is done. A file that is refused is the error `F0000` with the reason. A `NOTICE` names each setting that keeps its old value until a restart or that only new server connections have |

A database name is written as in the configuration, with the same upper and lower case; put it in double quotes if it has
anything but letters, digits, `_` and `$`. One that no pool has is `3D000`.

The columns of `SHOW STATS`:

- both kinds of row: `login_failures_total` (wrong passwords) and `login_limited_total` (refused after too many of them);
  for the node, those for a database and user that have no pool.
- pools only: `transactions_total`, `queries_total`, `bytes_received_total`, `bytes_sent_total` (from and to clients),
  `waits_total` and `wait_us_total` (how often a server connection was asked for, and the time that took in all),
  `wait_timeouts_total`, `server_connects_total`, `server_connect_errors_total`, `server_lost_total`,
  `client_timeouts_write_total`, `client_timeouts_idle_in_transaction_total`, `client_timeouts_idle_session_total`,
  `stale_statements_total`, `reprepared_total`, `cancels_total`.
- the node only: connections refused by reason (`refused_max_clients_total`, `refused_max_unauthenticated_total`,
  `refused_tls_required_total`, `refused_protocol_total`), `startup_timeouts_total`, `memory_refusals_total`,
  `accept_errors_total`, `log_dropped_total`.

The columns of the other kind are null. The console's own connections are in none of these numbers.

## Health, metrics and status page

An HTTP listener that only shows things: nothing that can be requested changes anything. It is off unless configured:

```toml
[http]
listen = "100.64.0.7:9187"                   # for example the address of the machine in a Tailscale network
password = { env = "ARCO_HTTP_PASSWORD" }    # required unless the address is loopback
status_page = true                           # the default; false leaves /status and /metrics
```

| Path | What it is |
|---|---|
| `/healthz` | `200` and `ok`, for load balancers; `503` from the moment the proxy is told to stop until it exits. It needs no password. It says that the process is alive and takes clients, **not that any upstream can be reached** |
| `/metrics` | The metrics below, in the text format of Prometheus (0.0.4) |
| `/status` | The same numbers as JSON, with a row for each client and each server connection: `time`, `node`, `pools`, `clients`, `servers`. At most 5,000 rows of each of the last two; `clients_total` and `servers_total` say how many there are |
| `/` | A page that shows `/status` and refreshes it every 5 seconds. It loads nothing from anywhere else |

- The user is always `arco`, with HTTP Basic authentication. A reload can change the password and `status_page`; `listen` needs a
  restart. **There is no TLS**: the password and what is shown can be read on the way, so listen on loopback or on a network that
  encrypts, such as Tailscale, and never on a public address.
- On loopback the password is optional, but every user and program of the machine can then read the names of databases and
  users and the addresses of clients.
- Pages of other sites, open in a browser that can reach the listener, are kept from reading it in two ways; `/healthz` is exempt
  from both. A request with an `Origin` that is not the listener's own address gets `403`. And as long as no password is set, so does
  one whose `Host` is missing or is anything but an IP address or `localhost`, with or without a port: a site can make its own name
  lead to 127.0.0.1, and then the browser takes the listener for a part of that site and sends no `Origin`. With a password `Host` is
  not looked at, since a browser does not send the password to such a name. So **a listener reached by a name, through a reverse
  proxy for example, needs a password**.
- 10 wrong passwords in a minute from one address (an IPv6 one counts as its /64) get `429` for whatever comes from it, the right
  password included, until the minute is over. This is apart from the logins of clients and from `/healthz`. The address is that
  of the connection: behind a reverse proxy everyone has the same one, so the wrong guesses of one person lock out all users and a
  Prometheus that comes through it. Let Prometheus connect directly.
- Only `GET` and `HEAD`, one request per connection. At most 32 connections at once, 8 KiB for the request (`431`), 5 seconds to
  send it and 10 seconds to read the whole response. When all 32 are taken, 4 more are given 1 second to ask for `/healthz`, and
  anything else gets `503`; beyond those, connections are closed at once, with `503` if that can still be sent.
- A response is made in memory and kept until it is read. As an estimate, `/status` takes 0.7 KB per pool and 0.2 KB per client or
  server connection, and `/metrics` 3 KB per pool, more with long names. Readers that stall can hold 32 responses for 10 seconds:
  about 200 MB with 2,000 pools, 20 MB with 200. Only someone who has the password, or is on the machine if there is none, can do that.
- No response has a password, a key, the text of a statement or a parameter value. While the proxy drains, every path answers `503`.

`scripts/status-page.sh` starts a proxy with a sample configuration and some load, to look at the page.
[`grafana/arco-proxy.json`](grafana/arco-proxy.json) is a Grafana dashboard for these metrics; import it and choose your
Prometheus data source. For Prometheus:

```yaml
scrape_configs:
  - job_name: arco-proxy
    basic_auth: { username: arco, password_file: /etc/prometheus/arco-proxy-password }
    static_configs: [{ targets: ["100.64.0.7:9187"] }]
```

Metrics of the node, without labels unless given. Those that end in `_total` are counters from the start of the process; the others
are gauges.

| Metric | Meaning |
|---|---|
| `arco_proxy_build_info{version}` | Always 1 |
| `arco_proxy_started_at_seconds` | When the process started serving, in seconds since 1970 |
| `arco_proxy_clients`, `arco_proxy_max_clients` | Logged-in clients, and the setting |
| `arco_proxy_unauthenticated` | Accepted sockets that have not finished authentication |
| `arco_proxy_memory_used`, `arco_proxy_memory_limit` | Bytes of client data held (batches not yet sent, stored prepared statements), and the setting |
| `arco_proxy_config_generation` | The number of the configuration in force: 1 is the one read at the start |
| `arco_proxy_config_error` | 1 if the last reload was refused, else 0. The reason is in `/status` and in the log |
| `arco_proxy_servers{upstream}`, `arco_proxy_upstream_max{upstream}` | Connections open or being opened to the upstream, all its pools together, and the setting |
| `arco_proxy_refused_total{reason}` | Connections refused: `max_clients`, `max_unauthenticated`, `tls_required`, `protocol` |
| `arco_proxy_login_failures_unknown_total`, `arco_proxy_login_limited_unknown_total` | Failed logins, and logins refused after too many of them, for a database and user that have no pool |
| `arco_proxy_startup_timeouts_total` | Connections that did not finish authentication within `startup_timeout` |
| `arco_proxy_memory_refusals_total` | Batches refused with `53200` because of `memory_limit` |
| `arco_proxy_accept_errors_total` | Failures of the operating system to accept a connection |
| `arco_proxy_log_dropped_total` | Log lines dropped because the log was not read |

Metrics of each pool, with the labels `database`, `user` and `upstream`:

| Metric | Meaning |
|---|---|
| `arco_proxy_pool_size`, `arco_proxy_paused` | The setting, and 1 while the pool is paused |
| `arco_proxy_clients_active`, `arco_proxy_clients_waiting`, `arco_proxy_clients_idle` | Clients that hold a server connection, wait for one (queued, or having one opened), or neither |
| `arco_proxy_oldest_wait_seconds` | How long the client that has waited longest for a server connection has waited so far; 0 if none waits. The first thing to look at in a spike |
| `arco_proxy_servers_active`, `arco_proxy_servers_idle` | Server connections in use or being opened, and free |
| `arco_proxy_oldest_transaction_seconds` | How long the client that has held a server connection longest has had it; 0 if none is held |
| `arco_proxy_transactions_total`, `arco_proxy_queries_total` | Transactions ended, and queries forwarded to a server |
| `arco_proxy_bytes_received_total`, `arco_proxy_bytes_sent_total` | Bytes from and to clients after their login, not counting TLS |
| `arco_proxy_wait_seconds` | Histogram (`_bucket{le}`, `_sum`, `_count`) of the whole wait for a server connection: the queue, a pause and the opening of a connection, whether it ended well or not. The buckets end at 0.001, 0.005, 0.025, 0.1, 0.5, 2, 10 and 30 seconds |
| `arco_proxy_wait_timeouts_total` | Waits that ended at `query_wait_timeout` |
| `arco_proxy_server_connects_total` | Server connections opened |
| `arco_proxy_server_connect_errors_total` | Attempts to open one that failed. **Not by itself proof that the upstream is down**: an attempt given up at `query_wait_timeout` counts too, and when a pool is saturated that can be a client that got its turn with almost no time left. The log has no `server_connect_failed` for such an attempt, only the client's `query_wait_timeout` |
| `arco_proxy_server_lost_total` | Server connections closed because they broke, or could no longer be trusted, while a client was using them |
| `arco_proxy_login_failures_total`, `arco_proxy_login_limited_total` | Wrong passwords, and logins refused after too many of them |
| `arco_proxy_client_timeouts_total{kind}` | Clients closed by a timeout: `write`, `idle_in_transaction`, `idle_session` |
| `arco_proxy_stale_statements_total`, `arco_proxy_reprepared_total` | Prepared statements a server refused after a schema change, and batches repeated because of it unseen by the client |
| `arco_proxy_cancels_total` | Cancel requests accepted for forwarding |

There is one set of these for each configured pool, and for a removed one as long as it has clients: what clients send never
makes a new one.

## Stopping

On `SIGTERM` or `SIGINT` the proxy stops listening, except that `/healthz` answers `503` until the end. Clients outside a transaction, also those waiting for a server
connection, get `57P01` at once; the others when their transaction ends. A login in progress may finish, within
`startup_timeout`, and its client is told then. The process exits with code 0 when no client is left, or when
`shutdown_grace` ends: whoever is still in a transaction then is cut, and PostgreSQL rolls the transaction back (what was
running at that moment, a `COMMIT` included, may still complete there). A second signal ends the wait at once. `SIGHUP`
is ignored meanwhile. While the proxy is still starting, `SIGTERM` or `SIGINT` ends it at once, also with code 0.

A client that was told to go and does not close its connection (a suspended Lambda) is waited for up to 1 second, so that
it does not lose the end of its last reply.

## Logs

After the configuration is loaded, the proxy writes one JSON object per line to stdout and nothing else there:

```json
{"ts":"2026-01-15T10:15:30.123Z","level":"warn","event":"login_failed","database":"app","user":"app","source":"10.0.0.7","reason":"wrong_password","count":1}
```

Every line starts with `ts` (UTC), `level` and `event`; the event's fields follow. Bad arguments and a
configuration that cannot be loaded at the start are plain text on stderr, and the process exits with a failure.
`ARCO_LOG` sets the level: `error`, `warn`, `info` (default) or `debug`. At `info` nothing is printed per query or per
connection while there are no errors.

`kind` is the standard library's name for an I/O error and can be `Uncategorized`; `errno`, the operating system's number,
is there to tell those apart.

No password, key, statement text or parameter value is logged at any level. Fields are configured names, database and
user names sent by clients (cut to 63 bytes and escaped), peer addresses, SQLSTATE codes, counts and words fixed in the
code. The one piece of server text is `message` in `server_connect_failed`, when the server refuses the pool's
credentials (class 28).

Events that can repeat quickly are rate limited: one line per window, with `count` saying how many occurrences it
stands for. The window is 1 second, and 10 seconds for failed logins per (database, user, source). Counts held back are
written when the window ends. A line that sums up held occurrences may have fewer fields (no `peer`). At most 256 login
keys are told apart at a time; the rest share a line that only has `count`.

A log that is not read never slows a client: past 4096 waiting lines, lines are dropped and counted (`log_dropped`).

| Event | Level | Fields |
|---|---|---|
| `config_loaded` | info | `generation` (1 at the start, one more for each reload), `pools`, `upstreams`; for a reload, the numbers of pools `added`, `removed` and `changed`, and if there are any, the names of the settings in `restart_required` (they keep their old value until a restart) and `new_connections` (only server connections opened from now on have them) |
| `config_rejected` | error | `reason` (`unreadable`, `no_pools`, `syntax`, `invalid_setting`, `password`, `duplicate_pool`, `unknown_upstream`, `pool_larger_than_upstream`, `zero_limit`, `too_small`, `admin_not_local`, `admin_needs_password`, `http_needs_password`, `internal`: a fault of the proxy, which goes on serving); when there is one, `field` (the setting), `database` and `user` (the pool), `line`, `kind` and `errno`. Never a value |
| `http_refused` | warn | The HTTP listener refused a request or closed a connection: `reason` (`auth`: a missing or wrong password, so the first visit of a browser as well, or too many wrong ones; `too_large`; `timeout`, for a request not sent or a response not read in time; `busy`: too many connections; `origin`: from a page of another site, or without a password under a name), `count`, `peer`. Requests that are answered have no line |
| `listening` | info | `listen` |
| `startup_failed` | error | `reason` (`runtime`, `listen`, `admin_listen`, `http_listen`, `signal`), `kind` and `errno` of the I/O error; `listen` (the address) for `listen` and `http_listen`, and for `admin_listen` if it is not a Unix socket |
| `accept_failed` | error | `kind`, `errno`, `count` |
| `admin_connected` | info | `peer`, if not on a Unix socket |
| `admin_command` | info; debug for `SHOW` | `command` (`SHOW POOLS`, `PAUSE` and so on), `database` if one was named that a pool has. Never what was typed otherwise |
| `admin_refused` | warn | The console refused or closed a connection: `reason` (`too_many_connections`, `unknown_user`, `wrong_password`, `no_password`, `too_many_failures`, `startup_timeout`, `write_timeout`, `idle_timeout`, `message_too_large`, `protocol`), `count`, `peer` |
| `client_connected` | debug | `peer`, `database`, `user` |
| `client_disconnected` | debug | `peer`, `reason` (`closed`, `connection_error`, `protocol`, `timeout`, `tls_handshake`, `auth_failed`, `refused`, `server`, `pool_removed`, `shutdown`), `database` and `user` once logged in |
| `client_refused` | warn | `reason` (`max_clients`, `max_unauthenticated`, `tls_required`, `protocol`), `count`, `peer` |
| `client_timeout` | warn; debug for `idle_session` | `kind` (`write`, `idle_in_transaction`, `idle_session`, `startup`); `source`, `database` and `user`; for `startup`, `peer` and `count` instead. A client that stops reading while it holds no server connection counts as `idle_session` |
| `login_failed` | warn | `database`, `user`, `source`, `reason` (`wrong_password`, `unknown_pool`), `count` |
| `login_limited` | warn | `database`, `user`, `source` (an IPv6 source is its /64), `reason` (`too_many_failures`), `count` |
| `server_connect_failed` | error | `database`, `user`, `upstream`, `reason` (`resolve` when the host name cannot be resolved, `io`, `tls`, `tls_unknown_issuer`, `tls_name_mismatch`, `tls_expired`, `tls_not_supported`, `auth`, `auth_rejected`, `protocol`, `server_error`, `timeout`), `count`; `kind` (I/O), `errno` (I/O, and a failed lookup that has one), `sqlstate`, `message` or `detail` when there is one |
| `server_lost` | warn | `database`, `user`, `reason` (`connection_failed`, `unexpected_reply`, `statements_changed`, `copy_both`), `count` |
| `query_wait_timeout` | warn | `database`, `user`, `count` |
| `memory_limit` | warn | `count` |
| `pool_added` | info | `database`, `user` |
| `pool_changed` | info | `database`, `user`; `size`, `password`, `target` (true for what changed; the target is the upstream, its address or TLS mode, or the database there) |
| `pool_removed` | info | `database`, `user` |
| `pool_paused` | info | `database`, `user` |
| `pool_resumed` | info | `database`, `user` |
| `shutdown_started` | info | `clients`, `unauthenticated` |
| `shutdown` | info | `cut` (logged-in clients that were cut because the grace time ran out or a second signal came; not those that had left by themselves). The last line of the log |
| `log_dropped` | warn | `count` |

## Running the tests

Everything runs in Docker; no local Rust or PHP is needed.

```sh
scripts/test-pg.sh up                       # throwaway PostgreSQL (PG_VERSION=14..18, default 16)
scripts/dev cargo test --workspace          # unit and integration tests (integration tests skip without it)
scripts/dev cargo test -p arco-proxy --test isolation -- --ignored --nocapture   # the isolation gate
php/run.sh 8.4                              # the PDO suite on PHP 8.4 (also 8.3, 8.5)
scripts/test-pgbouncer.sh up                # then: the comparison with PgBouncer
scripts/dev cargo test -p arco-proxy --test differential -- --nocapture
scripts/test-pgbouncer.sh down
scripts/test-pg.sh down
```

`scripts/dev` runs any command in a Rust toolchain container on the `arco-test` Docker network, e.g.
`scripts/dev cargo clippy --workspace --all-targets -- -D warnings`.

With `ARCO_TEST_UPSTREAM_TLS=1` in the environment, all of these run with the proxy connected to PostgreSQL over TLS
(`verify-full`, with a CA of the tests' own); without it the connection is plain. A test that cannot run where it is
prints a line `skipped: <test>: <reason>`.

The **comparison with PgBouncer** (`differential.rs`) sends the same scripts through the proxy and through PgBouncer in
transaction mode, and compares every message the clients get. The table `KNOWN` in it lists each difference with its
reason; any other fails the test. `random_input.rs` puts 200,000 random and damaged inputs into each parser of untrusted
bytes and is part of the workspace tests; `fuzz/` has the same parsers as targets for cargo-fuzz.

The **isolation gate** runs 400 clients of 4 tenants (100 each) on one PostgreSQL through pools of 3 server
connections under an `upstream_max` of 8, 200 iterations each: prepared selects (with the same text in every tenant,
and with a text that names the tenant), a transaction with an insert and a rollback, a plain query, a statement
prepared and closed on the spot, and, on a second raw-protocol session, a statement of the same client-side name in
every tenant with a tenant-specific text; plus, with 5 % probability each, an abrupt disconnect (idle inside a
transaction, while a statement runs, or between a Parse and its Sync), a cancel of a `pg_sleep`, and a
`SET application_name` of the client's own. With 2 % probability a further connection of the client freezes while it
holds a server connection: it stops reading a large result, or goes silent inside a transaction. The time limits for
both are 1 s here; the proxy must cut that connection, and the tenant's other clients must go on completing iterations
meanwhile. Every row is checked for `current_user`, `current_database()`, the
tenant's own `who` column or literal, and the client's own `application_name`. The first mismatch, a hang or any
error fails it, except a `57014` on the client's own cancelled `pg_sleep` and, on a connection that froze, the cut
itself. Afterwards no row of a rolled-back
transaction may remain. It also fails if PostgreSQL ever shows more than 8 tenant backends, or if fewer than 95 % of
the iterations succeed. It prints its seed; set
`ARCO_ISOLATION_SEED` to repeat the clients' decisions.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

MIT, see [LICENSE](LICENSE). Third-party notices are in [NOTICE](NOTICE).
