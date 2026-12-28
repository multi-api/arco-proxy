# Benchmark results

**Not measured yet.** The targets of section 7 of the [design](../docs/superpowers/specs/arco-proxy-design.md)
have not been measured on real hardware. No number taken on a laptop goes on this page.

How to measure, and what each row means, is in [README.md](README.md#steps). `bench/run.sh` prints the three tables below
for one run. The runs are three on each instance type ([which](README.md#steps)): keep the "Run" and "Full table" of
each under a heading of its own, and give each row of "Targets" the result and number of the run that judges it. A row
for the `t4g.small` goes beside that of the `t4g.nano` where the target does not name a machine.

This page never records a verdict from an image or a harness checkout whose commit ends in `-dirty`. The instance types
are the ones declared by whoever ran the harness, not detected.

## Run

| | |
|---|---|
| date | not measured yet |
| commit of the image | not measured yet |
| commit of the harness checkout | not measured yet |
| image ID (local, not a registry digest) | not measured yet |
| poolers' machine | not measured yet |
| load generator | not measured yet |
| database | not measured yet |
| PostgreSQL | not measured yet |
| PgBouncer | not measured yet |
| load | not measured yet |

## Targets

| target | result | number |
|---|---|---|
| 5,000 idle TLS clients within 200 MB resident on a t4g.nano | not measured yet | not measured yet |
| no more than 10 KB for an idle client without TLS | not measured yet | not measured yet |
| pgbench simple within 10 % of PgBouncer on one vCPU | not measured yet | not measured yet |
| pgbench prepared within 10 % of PgBouncer on one vCPU | not measured yet | not measured yet |
| pgbench simple above PgBouncer on two vCPUs | not measured yet | not measured yet |
| pgbench prepared above PgBouncer on two vCPUs | not measured yet | not measured yet |
| 1,000 clients at once, TLS and SCRAM, all logged in within 5 s on a t4g.nano without error | not measured yet | not measured yet |

A missed burst on a `t4g.nano` makes `t4g.micro` the default size.

## Full table

With the default sizes. `-`: not measured for that column.

| measurement | arco-proxy | pgbouncer | direct |
|---|---|---|---|
| idle: clients held (of 5000) | not measured yet | not measured yet | - |
| idle: RSS before, MiB | not measured yet | not measured yet | - |
| idle: RSS with the clients, MiB | not measured yet | not measured yet | - |
| idle: KiB per client | not measured yet | not measured yet | - |
| burst 1000: logged in | not measured yet | not measured yet | - |
| burst 1000: errors | not measured yet | not measured yet | - |
| burst 1000: all logged in after, s | not measured yet | not measured yet | - |
| burst 1000: all answered after, s | not measured yet | not measured yet | - |
| burst: startup_timeout hits | not measured yet | - | - |
| burst: connections refused | not measured yet | - | - |
| burst: failed logins counted | not measured yet | - | - |
| burst: logins limited | not measured yet | - | - |
| pgbench simple 50c: pooler CPU per transaction, us | not measured yet | not measured yet | - |
| pgbench simple 50c: tps | not measured yet | not measured yet | not measured yet |
| pgbench simple 50c: p50 ms | not measured yet | not measured yet | not measured yet |
| pgbench simple 50c: p95 ms | not measured yet | not measured yet | not measured yet |
| pgbench simple 50c: p99 ms | not measured yet | not measured yet | not measured yet |
| pgbench simple 500c: pooler CPU per transaction, us | not measured yet | not measured yet | - |
| pgbench simple 500c: tps | not measured yet | not measured yet | - |
| pgbench simple 500c: p50 ms | not measured yet | not measured yet | - |
| pgbench simple 500c: p95 ms | not measured yet | not measured yet | - |
| pgbench simple 500c: p99 ms | not measured yet | not measured yet | - |
| pgbench prepared 50c: pooler CPU per transaction, us | not measured yet | not measured yet | - |
| pgbench prepared 50c: tps | not measured yet | not measured yet | not measured yet |
| pgbench prepared 50c: p50 ms | not measured yet | not measured yet | not measured yet |
| pgbench prepared 50c: p95 ms | not measured yet | not measured yet | not measured yet |
| pgbench prepared 50c: p99 ms | not measured yet | not measured yet | not measured yet |
| pgbench prepared 500c: pooler CPU per transaction, us | not measured yet | not measured yet | - |
| pgbench prepared 500c: tps | not measured yet | not measured yet | - |
| pgbench prepared 500c: p50 ms | not measured yet | not measured yet | - |
| pgbench prepared 500c: p95 ms | not measured yet | not measured yet | - |
| pgbench prepared 500c: p99 ms | not measured yet | not measured yet | - |
| SCRAM 4096: login and query, ms | not measured yet | - | not measured yet |
| SCRAM 4096: worst other query meanwhile, ms | not measured yet | - | not measured yet |
| SCRAM 10000000: login and query, ms | not measured yet | - | not measured yet |
| SCRAM 10000000: worst other query meanwhile, ms | not measured yet | - | not measured yet |

## Open question: the allocator of the static build

The released binary is static and uses the allocator of musl, which uses more CPU than a glibc build does. Another
allocator was tried and rejected for the memory it takes. Whether the CPU matters on the instance types of the targets
is for this measurement to show.

| question | answer |
|---|---|
| Does the CPU cost of the static build change a result on the machines of the targets? | not measured yet |

What to compare: the same `pgbench` runs with the released image and with a
[glibc build of the same commit](README.md#a-glibc-build-to-compare).

1. On one instance type, `t4g.nano` first, with one database and one load generator, run `bench/server.sh up` and
   `bench/run.sh` with the released image.
2. Build the glibc image and load it on the `t4g.nano` too (`docker save | ssh ... docker load`,
   [how](README.md#a-glibc-build-to-compare)). `bench/server.sh down`, then the same with
   `BENCH_PROXY_IMAGE=arco-proxy:glibc` for `server.sh`, and
   `BENCH_SKIP_INIT=1` for `run.sh`. Keep every other variable.
3. Do both with one vCPU (`BENCH_CPUSET=0`) and with two, and repeat in turns, so that a change of the machines or the
   network does not fall on one build only.
4. Compare arco-proxy's `pooler CPU per transaction`, `tps` and latency of one image with the other's. Watch whether the
   poolers' machine runs out of CPU or of CPU credits: only then does the CPU used change what a client gets.

`pgbench -S` reads one small row. It says nothing about long results; for those, give both images the same
`BENCH_PGBENCH_ARGS` with a script that reads what your applications read.

| pgbench runs | released image (musl) | glibc build |
|---|---|---|
| proxy CPU per transaction, one vCPU | not measured yet | not measured yet |
| proxy CPU per transaction, two vCPUs | not measured yet | not measured yet |
| throughput and latency, one vCPU | not measured yet | not measured yet |
| throughput and latency, two vCPUs | not measured yet | not measured yet |
