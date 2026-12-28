# Benchmarks

The harness that measures the targets of section 7 of the [design](../docs/superpowers/specs/arco-proxy-design.md),
arco-proxy beside PgBouncer on one machine. **The measurements on real hardware have not been made yet.**

**Numbers taken in Docker on a laptop are not valid for section 7**: not those of a Mac, not those of any machine that
also runs the load or the database. A local run shows that the harness works, nothing else.

## What is asked

Section 7, measured on a real `t4g.nano` and `t4g.small` in the same zone as an RDS instance, against PgBouncer on the
same box:

| Target | Row of the table |
|---|---|
| 5,000 idle TLS clients within 200 MB resident on a `t4g.nano` (about 30 KB per client) | `idle: RSS with the clients`, `idle: KiB per client` |
| `pgbench`, simple and prepared: throughput and added latency within 10 % of PgBouncer on one vCPU, above it on two | `pgbench ...` |
| 1,000 clients connecting at once with TLS and SCRAM all authenticate without errors within 5 s on a `t4g.nano` | `burst 1000: errors`, `burst 1000: all logged in after` |

The 10 KB per idle client without TLS is not measured by the harness.

A `t4g.nano` has two vCPUs. "On one vCPU" needs the pooler limited to one: for that run, add `--cpus 1` to both
`docker run` lines of `server.sh`, or take the CPUs offline on the machine.

## The machines

All in one availability zone, in a private subnet:

1. **The poolers' machine** (`<proxy-host>`): `t4g.nano`, then again `t4g.small`, Amazon Linux 2023 arm64.
2. **The load generator**: a `t4g.medium` or larger. A load generator that runs out of CPU measures itself, so watch it.
3. **The database** (`<pg-host>`): RDS PostgreSQL. Its `max_connections` must hold the two poolers' `BENCH_POOL`
   connections (20 each) at once with those of the direct runs (50) and a few of its own.

Security groups: the load generator reaches the poolers' machine on 22, 6432 and 6433 and the database on 5432; the
poolers' machine reaches the database on 5432. Nothing is reachable from the internet.

## Steps

On both EC2 machines: install Docker and git, check out the same commit, and build in the toolchain container (no Rust
is installed; a `t4g.nano` does not have the memory to build, so build as a larger instance type and change the type
afterwards, or copy the Docker volume `arco-proxy-target` over).

```sh
scripts/dev cargo build --release -p arco-proxy     # on the poolers' machine
scripts/dev cargo build --release -p arco-bench     # on the load generator
```

In the database, as its master user, the role and database the benchmark uses (`\password` asks for the password and
sends only its verifier):

```sql
CREATE ROLE bench LOGIN;
\password bench
GRANT bench TO CURRENT_USER;
CREATE DATABASE bench OWNER bench;
```

On the poolers' machine:

```sh
read -rs BENCH_PG_PASSWORD && export BENCH_PG_PASSWORD
export BENCH_PG_HOST=<pg-host>
bench/server.sh up
```

On the load generator, with SSH keys that reach the poolers' machine without a question (`BENCH_SSH` is used to read the
memory of the two poolers and the proxy's counters, with `docker` there):

```sh
read -rs BENCH_PG_PASSWORD && export BENCH_PG_PASSWORD
export BENCH_SSH=ec2-user@<proxy-host>
bench/run.sh <proxy-host> <pg-host> | tee result.txt
bench/server.sh down                                # on the poolers' machine
```

Run `bench/server.sh up` again before every `run.sh`: the memory and SCRAM measurements want fresh poolers. The scripts
say at the top which variables change the sizes (`BENCH_SECONDS`, `BENCH_CLIENTS`, `BENCH_BURST`, `BENCH_IDLE`,
`BENCH_SCALE`, `BENCH_POOL`, ...). The load generator needs no credential but `BENCH_PG_PASSWORD` (and
`BENCH_SCRAM_PASSWORD`, below) and your SSH key; the scripts write no password to disk and print none. `docker inspect`
on a machine shows the environment of a running container to whoever may use Docker there.

The table goes to standard output, the progress and what `pgbench` says to standard error.

### The SCRAM iteration count

PostgreSQL 16 and later can store a password with more iterations than the usual 4,096, and the proxy accepts up to
10,000,000. It derives the key anew for every server connection it opens. To see what that costs, create two more roles
with the same password, as the master user:

```sql
SET scram_iterations = 4096;
CREATE ROLE bench_scram_4096 LOGIN;
\password bench_scram_4096
SET scram_iterations = 10000000;
CREATE ROLE bench_scram_max LOGIN;
\password bench_scram_max
GRANT CONNECT ON DATABASE bench TO bench_scram_4096, bench_scram_max;
```

and set `BENCH_SCRAM_PASSWORD` on both machines before `server.sh up` and `run.sh`.

## How to read the table

One row per measurement, one column each for arco-proxy, PgBouncer and, where it was run, PostgreSQL directly.

- `idle: ...`: the resident memory (`VmRSS`) of the pooler's process before and with `BENCH_IDLE` logged-in TLS clients
  that send nothing, and the difference per client. `clients held` below the number asked for means logins failed: the
  errors are on standard error, and the other numbers of the rows are for fewer clients.
- `burst N: ...`: N clients start at once, each logs in (TLS, SCRAM) and runs `select 1`. The times are from the start
  to the last login and to the last answer. The proxy runs with its default `startup_timeout` and `max_unauthenticated`
  here; the four `burst: ...` rows are its counters' increase during the burst: logins cut by `startup_timeout`,
  connections refused (any reason), failed logins that count against the limit, and logins refused by that limit. A
  client's error is listed on standard error with its count.
- `pgbench <mode> <clients>c: ...`: transactions per second without the time to connect, and the 50th, 95th and 99th
  percentile of the latency of all transactions, in milliseconds. Added latency is a pooler's column minus `direct`.
  `(FAILED)` beside a rate means that `pgbench` did not finish: see standard error. Direct runs are only made with at
  most 50 clients.
- `SCRAM <iterations>: login and query`: one login and its first query while the pool has no server connection, so it
  includes opening one. `worst other query meanwhile`: the slowest `select 1` of another user during that login. In the
  `direct` column the load generator's own client derives the key, with the same code as the proxy.

The two poolers are configured alike where they have the same setting (pool size, 200 prepared statements, 30 s queue,
60 s idle and 1 h lifetime of server connections, TLS to clients). Toward PostgreSQL the proxy verifies the certificate
(`verify-full`), PgBouncer only encrypts unless you give it `BENCH_CA_FILE`; this matters to the time of opening a
server connection, not to a query. PgBouncer is single-threaded, the proxy uses every CPU it is given.
