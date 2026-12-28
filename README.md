# arco-proxy

A PostgreSQL connection pooler written in Rust, built for many small tenants on shared PostgreSQL instances (Amazon
RDS and Aurora in particular) and for short-lived clients such as AWS Lambda functions running PHP.

## Status

**Pre-release. Do not run it in production yet**: see [Known gaps before production](#known-gaps-before-production).
Milestone 3 is the public beta. Built: the core proxy, timeouts and limits, logs, reload, the admin console, metrics and a
status page, and for the beta a limit on clients for each pool, replies that are never held whole, a release build and
the guides. Each version has archives and a container image: see [Installing](docs/operations.md#installing). Not there
yet: measurements on real hardware, AWS SSM Parameter Store as a configuration source, and Arco Cloud mode.

## What it is

- A transaction pooler. A client holds a server connection only from the first statement of a transaction until the
  server reports that the transaction is over; between transactions it holds nothing.
- One pool per (database, user) pair. A server connection is opened for one pool and never serves another, so a
  client can never run a statement on another tenant's connection. This is tested by the
  [isolation gate](CONTRIBUTING.md#the-isolation-gate).
- `pool_size` limits each pool; `upstream_max` limits all pools of one PostgreSQL instance together and is shared
  between them as connections are returned (see [Pools and limits](docs/operations.md#pools-and-limits), which also says
  what one tenant can still take from the others). A full pool queues clients up to `query_wait_timeout` (default 30 s)
  and then answers `53300`; it never closes or bans the pool.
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
held, the id of an inserted row (`INSERT ... RETURNING`, and `lastInsertId()` inside a transaction), and two tenants
interleaved in one process.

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
`pg_stat_force_next_flush()`, which 14 lacks, skips). The CI workflow runs them on
those five, and the isolation gate and the PDO suite on 16 and 18. By hand, the gate and the PDO suite have also passed
on 14, 15 and 17, at an earlier commit of Milestone 2.

## Quick start

To try it with only Docker installed, from the root of the repository. This is an example for a laptop, not a
deployment ([`examples/compose`](examples/compose)); the first start builds the proxy, which takes a few minutes.

```sh
docker compose -f examples/compose/compose.yaml up -d --build --wait </dev/null
docker compose -f examples/compose/compose.yaml exec -T postgres psql "host=proxy port=6432 dbname=shop user=shop password=example-shop" -c "select current_user" </dev/null
docker compose -f examples/compose/compose.yaml exec -T postgres psql "host=proxy port=6432 dbname=blog user=blog password=example-blog" -c "select current_user" </dev/null
```

Then open the status page, <http://127.0.0.1:9187/>, with user `arco` and password `example-status`. If port 9187 is
taken, put `ARCO_STATUS_PORT=9188` (or another) before the first command, and open that one. To stop it and remove its
containers and data: `docker compose -f examples/compose/compose.yaml down -v`. The image `arco-proxy:example`, the images it was built from,
that of PostgreSQL and the build cache stay.

To run it yourself, build the binary. Everything runs in Docker:

```sh
scripts/dev cargo build --release -p arco-proxy
```

`scripts/dev` uses a Rust toolchain image, and the binary it makes is a Linux one, in the Docker volume
`arco-proxy-target` as `release/arco-proxy`. With Rust 1.95 or later on the machine,
`cargo build --release -p arco-proxy` works too.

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
the same password. TLS toward clients is off until `[node.tls]` gives a certificate and key; on a network you do not
trust, configure it.

## Running it

[Operating arco-proxy](docs/operations.md) says how to install, configure, size, watch, reload and upgrade the proxy, and
what each of its errors means.

## Performance

**TODO: not measured yet.** The benchmarks on AWS are still to be run. The targets are to be measured with the released
image beside PgBouncer, on a `t4g.nano` and a `t4g.small` in front of RDS. The whole table, and how it is taken, is in
[`bench/RESULTS.md`](bench/RESULTS.md).

| Target | Result |
|---|---|
| 5,000 idle TLS clients within 200 MB resident on a `t4g.nano` | not measured yet |
| no more than 10 KB for an idle client without TLS | not measured yet |
| `pgbench`, simple and prepared, within 10 % of PgBouncer on one vCPU | not measured yet |
| `pgbench`, simple and prepared, above PgBouncer on two vCPUs | not measured yet |
| 1,000 clients at once, TLS and SCRAM, all logged in within 5 s on a `t4g.nano` without error | not measured yet |

If the burst of 1,000 clients misses on a `t4g.nano`, `t4g.micro` becomes the default size.

## Known gaps before production

- TODO: the performance targets have not been measured on real hardware (the benchmarks on AWS). The harness is in
  [`bench/`](bench/README.md).
- A password change has no grace period: the old password stops working at the reload.
- The configuration comes only from a file.
- A session-level advisory lock that a client leaves behind can block clients of other pools of the same database, up to
  `server_lifetime` or longer: see [Limitations](docs/limitations.md#what-transaction-pooling-breaks).
- A client that vanishes while its statement runs keeps its server connection until the server sends something, and a
  few of them can hold a whole pool. Set a `statement_timeout` on the role of each pool: see
  [Timeouts](docs/operations.md#timeouts-and-what-a-client-sees).
- A server that still accepts TCP but no longer speaks the protocol is waited for without a limit: see the same place.

The smaller gaps of the proxy itself are listed with these two in [Limitations](docs/limitations.md#known-gaps).

What the proxy does not do or does otherwise by design, such as `LISTEN`, `lastval()` and settings made by functions, is
in [Limitations](docs/limitations.md). **Read it before you point an application at the proxy.**

## Running the tests

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build and test with Docker, and what the
[isolation gate](CONTRIBUTING.md#the-isolation-gate) checks. What changed between versions is in the
[changelog](CHANGELOG.md).

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

MIT, see [LICENSE](LICENSE). Third-party notices are in [NOTICE](NOTICE).
