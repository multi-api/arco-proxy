# Benchmarks

The harness that measures the targets of section 7 of the [design](../docs/superpowers/specs/arco-proxy-design.md),
arco-proxy beside PgBouncer on one machine. The proxy it measures is the released one: the image that
[`scripts/release-build`](../scripts/release-build) makes, with the static binary, not a development build. **The
measurements on real hardware have not been made yet.** Their page is [RESULTS.md](RESULTS.md).

**Numbers taken in Docker on a laptop are not valid for section 7**: not those of a Mac, not those of any machine that
also runs the load or the database. A local run shows that the harness works, nothing else.

## What is asked

Section 7, measured on a real `t4g.nano` and `t4g.small` in the same zone as an RDS instance, against PgBouncer on the
same box:

| Target | Run that judges it |
|---|---|
| 5,000 idle TLS clients within 200 MB resident on a `t4g.nano` (about 30 KB per client) | on a `t4g.nano`, with TLS |
| no more than 10 KB for an idle client without TLS | on a `t4g.nano` or `t4g.small`, `BENCH_SSLMODE=disable` |
| `pgbench`, simple and prepared: throughput and added latency within 10 % of PgBouncer on one vCPU | on either, `BENCH_CPUSET=0`, with TLS |
| the same: above PgBouncer on two vCPUs | on either, both vCPUs, with TLS |
| 1,000 clients connecting at once with TLS and SCRAM all authenticate without errors within 5 s on a `t4g.nano` | on a `t4g.nano`, with TLS |

A missed burst on a `t4g.nano` makes `t4g.micro` the default size.

## The machines

All in one availability zone, in a private subnet:

1. **The poolers' machine** (`<proxy-host>`): `t4g.nano`, then again `t4g.small`, Amazon Linux 2023 arm64.
2. **The load generator**: a `t4g.medium` or larger. A load generator that runs out of CPU measures itself, so watch it.
3. **The database** (`<pg-host>`): RDS PostgreSQL. Its `max_connections` must hold the two poolers' `BENCH_POOL`
   connections (20 each) at once with those of the direct runs (50) and a few of its own.

Security groups: the load generator reaches the poolers' machine on 22, 6432 and 6433 and the database on 5432; the
poolers' machine reaches the database on 5432. Nothing is reachable from the internet.

## Steps

On both EC2 machines: install Docker and git, and check out the same commit, with nothing changed.

```sh
scripts/release-build                               # the poolers' image, arco-proxy:<version>
scripts/dev cargo build --release -p arco-bench     # on the load generator
```

A `t4g.nano` does not have the memory to build. Build the image on a larger arm64 machine at the same commit and copy
it over (or build on a larger instance type and change the type afterwards):

```sh
docker save arco-proxy:<version> | ssh ec2-user@<proxy-host> docker load
```

The image's label `org.opencontainers.image.revision` names the commit it was built from, with `-dirty` after it if
something was not committed. The tables print it as the commit of the image, beside the commits of the two checkouts of
the harness, and `server.sh` refuses an image that has none. The tag `arco-proxy:<version>` stays the same from one
commit to the next: read that row. The image ID is that of the local Docker, not a registry digest.

**No verdict is recorded from an image whose commit ends in `-dirty`**, nor from such a checkout of the harness: nobody
could build it again. The harness does not refuse one, so look at the "Run" table before you copy a `met` or `missed`.
The instance types are those you declare in `BENCH_PROXY_INSTANCE`, `BENCH_LOAD_INSTANCE` and `BENCH_DB_INSTANCE`;
nothing detects them, and a wrong one gives a wrong verdict.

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
memory and CPU time of the two poolers and the proxy's counters, with `docker` there, which the SSH user must be able to
run without `sudo`):

```sh
read -rs BENCH_PG_PASSWORD && export BENCH_PG_PASSWORD
export BENCH_SSH=ec2-user@<proxy-host>
export BENCH_PROXY_INSTANCE=t4g.nano BENCH_LOAD_INSTANCE=<type> BENCH_DB_INSTANCE=<class>
bench/run.sh <proxy-host> <pg-host> | tee result.md
bench/server.sh down                                # on the poolers' machine
```

The poolers' image has no shell and no tools. `run.sh` reads memory, CPU time and metrics from a small Alpine container
that shares a pooler's process namespace, and the proxy's network, and ends at once.

On each of the two instance types, three runs:

| Run | `server.sh up` with | `run.sh` with |
|---|---|---|
| both vCPUs | | |
| one vCPU | `BENCH_CPUSET=0` | |
| without TLS | | `BENCH_SSLMODE=disable` |

Run `bench/server.sh up` again before every `run.sh`: the memory and SCRAM measurements want fresh poolers. The scripts
say at the top which variables change the sizes (`BENCH_SECONDS`, `BENCH_CLIENTS`, `BENCH_BURST`, `BENCH_IDLE`,
`BENCH_SCALE`, `BENCH_POOL`, ...). The load generator needs no credential but `BENCH_PG_PASSWORD` (and
`BENCH_SCRAM_PASSWORD`, below) and your SSH key; the scripts write no password to disk and print none. `docker inspect`
on a machine shows the environment of a running container to whoever may use Docker there.

Every container of the harness has a name that starts with `arco-bench-`. `bench/server.sh down` removes all of them on
its machine, with their volumes. The harness makes no Docker network.

The tables go to standard output, in Markdown; the progress and what `pgbench` says go to standard error.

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

### A glibc build, to compare

The released binary is static, with the allocator of musl. [RESULTS.md](RESULTS.md#open-question-the-allocator-of-the-static-build)
asks what that costs in CPU. This makes an image of the same commit, with the same compiler, linked with glibc. Run it
at the root of the repository, on the machine that builds the released image:

```sh
dirty="$([ -z "$(git status --porcelain)" ] || echo -dirty)"
docker build -t arco-proxy:glibc --build-arg REVISION="$(git rev-parse HEAD)$dirty" -f - . <<'DOCKERFILE'
FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY bench/burst.rs bench/
RUN cargo build --locked --release -p arco-proxy

FROM debian:bookworm-slim
COPY --from=build /src/target/release/arco-proxy /arco-proxy
ARG REVISION=unknown
LABEL org.opencontainers.image.revision="$REVISION"
USER 65532:65532
ENTRYPOINT ["/arco-proxy"]
CMD ["--config", "/etc/arco-proxy/arco-proxy.toml"]
DOCKERFILE
```

Run it with nothing changed in the checkout. The compiler's version is that of the [`Dockerfile`](../Dockerfile)'s build
image; change both together. Load this image on the poolers' machine as the released one:

```sh
docker save arco-proxy:glibc | ssh ec2-user@<proxy-host> docker load
```

Then `BENCH_PROXY_IMAGE=arco-proxy:glibc bench/server.sh up` serves it there.

## How to read the tables

`run.sh` prints what was run, the targets, and every measurement, one row each, with a column for arco-proxy, PgBouncer
and, where it was run, PostgreSQL directly.

A target is `met` or `missed` only if this run was set up as the target says: the instance type as
`BENCH_PROXY_INSTANCE` gives it (`t4g.nano` where the target names it, else `t4g.nano` or `t4g.small`), the number of
vCPUs, TLS or not, the number of clients. Otherwise it is `not judged`, with the reason. 200 MB and 10 KB are read as
200,000,000 and 10,000 bytes, and compared with the memory as read, not as rounded in the full table.

The `pgbench` targets are judged at every number of clients: throughput, and added latency, taken as the median minus
that of the direct run, where there is one. With `a` what arco-proxy adds and `b` what PgBouncer adds:

| | missed if, at any number of clients |
|---|---|
| one vCPU | arco-proxy's throughput is below 90 % of PgBouncer's, or `a > b + 0.1 * max(b, 0)` |
| two vCPUs | arco-proxy's throughput is not above PgBouncer's, or `a >= b` |

A pooler's median can be below the direct one. When `b` is zero or less, on one vCPU any added latency above PgBouncer's
is a miss: the 10 % never works in the proxy's favour. A run of arco-proxy that fails is a miss. A miss at one number of
clients stays a miss when another cannot be compared. The 95th and 99th percentiles are in the full table and are not
judged.

- `idle: ...`: the resident memory (`VmRSS`) of the pooler's process before and with `BENCH_IDLE` logged-in clients
  that send nothing, and the difference per client. `clients held` below the number asked for means logins failed: the
  errors are on standard error, and the other numbers of the rows are for fewer clients.
- `burst N: ...`: N clients start at once, each logs in (TLS, SCRAM) and runs `select 1`. The times are from the start
  to the last login and to the last answer. The proxy runs with its default `startup_timeout` and `max_unauthenticated`
  here; the four `burst: ...` rows are its counters' increase during the burst: logins cut by `startup_timeout`,
  connections refused (any reason), failed logins that count against the limit, and logins refused by that limit. A
  client's error is listed on standard error with its count.
- `pgbench <mode> <clients>c: ...`: transactions per second without the time to connect, the 50th, 95th and 99th
  percentile of the latency of all transactions in milliseconds, and the CPU time the pooler's process used for each
  transaction, in microseconds. Added latency is a pooler's column minus `direct`. `(FAILED)` beside a rate means that
  `pgbench` did not finish: see standard error. Direct runs are only made with at most 50 clients.
- `SCRAM <iterations>: login and query`: one login and its first query while the pool has no server connection, so it
  includes opening one. `worst other query meanwhile`: the slowest `select 1` of another user during that login. In the
  `direct` column the load generator's own client derives the key, with the same code as the proxy.

The two poolers are configured alike where they have the same setting (pool size, 200 prepared statements, 30 s queue,
60 s idle and 1 h lifetime of server connections, TLS offered to clients and not required). Toward PostgreSQL the proxy
verifies the certificate (`verify-full`), PgBouncer only encrypts unless you give it `BENCH_CA_FILE`; this matters to
the time of opening a server connection, not to a query. PgBouncer is single-threaded, the proxy uses every CPU it is
given.
