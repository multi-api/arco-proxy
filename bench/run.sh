#!/usr/bin/env bash
# The measurements of the performance targets (README.md), from a load generator, against the arco-proxy and the PgBouncer that
# bench/server.sh started on <proxy-host>, in front of the PostgreSQL <pg-host>. Prints, in Markdown, the tables of
# bench/RESULTS.md for this run: what was run, the targets this run can judge, and every measurement.
# Usage: bench/run.sh <proxy-host> <pg-host>          see bench/README.md
#
# Before: `scripts/dev cargo build --release -p arco-bench` here. In the environment:
#   BENCH_PG_PASSWORD                  required; BENCH_PG_USER (bench), BENCH_PG_DATABASE (bench), BENCH_PG_PORT (5432)
#   BENCH_SSH                          user@<proxy-host>, to read the poolers' memory and the proxy's counters; without
#                                      it, their containers are expected on this machine
#   BENCH_SCRAM_PASSWORD               also time logins at 4,096 and 10,000,000 SCRAM iterations
#   BENCH_SECONDS (60), BENCH_SCALE (10), BENCH_CLIENTS ("50 500"), BENCH_BURST (1000), BENCH_IDLE (5000)
#   BENCH_PGBENCH_ARGS (-S)            what each pgbench transaction does
#   BENCH_SKIP_INIT (0)                1: keep the tables pgbench made before
#   BENCH_SSLMODE (require)            of pgbench toward the poolers; BENCH_PG_SSLMODE (require) toward <pg-host>
#   BENCH_PG_TLS (require)             require or disable: of the SCRAM test's direct login
#   BENCH_NET (host)                   Docker network of the client containers
#   BENCH_PROXY_INSTANCE, BENCH_LOAD_INSTANCE, BENCH_DB_INSTANCE
#                                      instance types, for the tables. A target is judged only with
#                                      BENCH_PROXY_INSTANCE=t4g.nano, or t4g.small where it does not name a t4g.nano
#
# With BENCH_SSLMODE=disable the clients of the poolers use no TLS: the run that the target without TLS needs.
#
# It needs no other credentials, writes none to disk and prints none: the passwords go to the containers by the name of
# their variable.
set -euo pipefail

[ $# = 2 ] || { echo "usage: $0 <proxy-host> <pg-host>" >&2; exit 2; }
proxy_host="$1" pg_host="$2"
: "${BENCH_PG_PASSWORD:?the password of the benchmark role}"
export BENCH_PG_PASSWORD PGPASSWORD="$BENCH_PG_PASSWORD"
export BENCH_SCRAM_PASSWORD="${BENCH_SCRAM_PASSWORD:-}"
user="${BENCH_PG_USER:-bench}" db="${BENCH_PG_DATABASE:-bench}" pg_port="${BENCH_PG_PORT:-5432}"
seconds="${BENCH_SECONDS:-60}" scale="${BENCH_SCALE:-10}" clients="${BENCH_CLIENTS:-50 500}"
burst="${BENCH_BURST:-1000}" idle="${BENCH_IDLE:-5000}" bench_args="${BENCH_PGBENCH_ARGS:--S}"
sslmode="${BENCH_SSLMODE:-require}" pg_sslmode="${BENCH_PG_SSLMODE:-require}" pg_tls="${BENCH_PG_TLS:-require}"
net="${BENCH_NET:-host}"
pgbench_image="${BENCH_PGBENCH_IMAGE:-postgres:16-alpine}"
client_image="${BENCH_CLIENT_IMAGE:-arco-proxy-dev}"
proxy_instance="${BENCH_PROXY_INSTANCE:-not given}"
# alpine:3.22. Reads what the poolers' images have no tool for.
helper_image=alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

work="$(mktemp -d "${TMPDIR:-/tmp}/arco-bench.XXXXXX")"
# Every container of this run is one of these; only one of each runs at a time.
client_container="arco-bench-client-$$" load_container="arco-bench-load-$$" helper_container="arco-bench-helper-$$"
cleanup() {
  trap '' HUP INT TERM
  exec 3>&-
  docker rm -f -v "$client_container" "$load_container" >/dev/null 2>&1 || true
  on_proxy docker rm -f -v "$helper_container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
: >"$work/rows"

say() { echo "== $*" >&2; }
# row <measurement> <arco-proxy|pgbouncer|direct> <value>
row() { printf '%s|%s|%s\n' "$1" "$2" "$3" >>"$work/rows"; }

# Runs a command where the poolers are.
on_proxy() {
  if [ -n "${BENCH_SSH:-}" ]; then
    # shellcheck disable=SC2029
    ssh -o BatchMode=yes "$BENCH_SSH" "$(printf '%q ' "$@")"
  else
    "$@"
  fi
}

# helper <pooler's container> <its network or none> <command...>: the command in a small container that sees the
# pooler's processes and, to the proxy, its loopback. The poolers' own images need no tool for this.
helper() {
  local of="$1" network="$2"
  shift 2
  on_proxy docker run --rm --name "$helper_container" --network "$network" --pid "container:$of" "$helper_image" "$@"
}

# Resident memory in KiB of the pooler, which is process 1 of its container.
rss() {
  local name=arco-bench-proxy network=container:arco-bench-proxy kib
  [ "$1" = arco-proxy ] || { name=arco-bench-pgbouncer network=none; }
  kib="$(helper "$name" "$network" cat /proc/1/status | awk '$1 == "VmRSS:" {print $2}')"
  [ -n "$kib" ] || { echo "no resident size of $name" >&2; return 1; }
  echo "$kib"
}

# CPU time the pooler has used, in ticks of 10 ms: user and system, of all its threads.
cpu() {
  local name=arco-bench-proxy network=container:arco-bench-proxy ticks
  [ "$1" = arco-proxy ] || { name=arco-bench-pgbouncer network=none; }
  ticks="$(helper "$name" "$network" cat /proc/1/stat | awk '{print $14 + $15}')"
  [ -n "$ticks" ] || { echo "no CPU time of $name" >&2; return 1; }
  echo "$ticks"
}

# The proxy's metrics, into a file.
metrics() {
  helper arco-bench-proxy container:arco-bench-proxy wget -qO- http://127.0.0.1:9187/metrics >"$1"
}

# Sum over all series of a counter in such a file. A counter that is not there is an error, not zero.
counter() {
  awk -v name="$1" '{split($1, m, "{")} m[1] == name {sum += $2; found = 1}
    END {if (!found) {print "no metric " name >"/dev/stderr"; exit 1} printf "%d\n", sum}' "$2"
}

# What bench/server.sh started.
about() { on_proxy docker inspect --format "$1" arco-bench-proxy; }

host_of() { [ "$1" = direct ] && echo "$pg_host" || echo "$proxy_host"; }
port_of() { case "$1" in arco-proxy) echo 6432 ;; pgbouncer) echo 6433 ;; direct) echo "$pg_port" ;; esac; }
ssl_of() { [ "$1" = direct ] && echo "$pg_sslmode" || echo "$sslmode"; }

# bench_client <mode> <target> [arguments]: the binary of bench/burst.rs.
bench_client() {
  local mode="$1" target="$2" tls=require
  shift 2
  [ "$(ssl_of "$target")" != disable ] || tls=disable
  [ "$target" != direct ] || tls="$pg_tls"
  docker run --rm -i --init --name "$client_container" --network "$net" --ulimit nofile=65536:65536 \
    -e BENCH_PG_PASSWORD -e BENCH_SCRAM_PASSWORD -v "${BENCH_TARGET_VOLUME:-arco-proxy-target}:/target:ro" \
    "$client_image" /target/release/arco-bench "$mode" --host "$(host_of "$target")" --port "$(port_of "$target")" \
    --database "$db" --tls "$tls" "$@"
}

value() { sed -n "s/^$1=//p" "$2" | head -1; }

# A PostgreSQL tool in a container: load <sslmode> [docker options] -- <command...>
# In the background and waited for, so that Ctrl-C ends it at once: a shell in a container does not pass the signal on.
load() {
  local mode="$1" options=()
  shift
  while [ "$1" != -- ]; do options+=("$1"); shift; done
  shift
  docker run --rm --init --name "$load_container" --network "$net" -e PGPASSWORD -e PGSSLMODE="$mode" \
    ${options[@]+"${options[@]}"} "$pgbench_image" "$@" &
  wait $!
}

image_id="$(about '{{.Image}}')" ||
  { echo "no arco-bench-proxy where the poolers are: bench/server.sh up" >&2; exit 1; }
revision="$(about '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
case "$revision" in
  '' | unknown | '<no value>')
    echo "the proxy's image does not name the commit it was built from: scripts/release-build, then server.sh up" >&2
    exit 1 ;;
esac
server_checkout="$(about '{{.Config.Labels.arco_bench_commit}}')"
checkout="$(git -C "$(dirname "$0")" describe --always --dirty 2>/dev/null || echo unknown)"
cpuset="$(about '{{.HostConfig.CpusetCpus}}')"
machine="$(on_proxy uname -srm)"
# The CPUs the poolers may use: those of the set they are held to, or all of their machine's.
if [ -n "$cpuset" ]; then
  vcpus="$(awk -v set="$cpuset" 'BEGIN {n = split(set, part, ",")
    for (i = 1; i <= n; i++) {m = split(part[i], end, "-"); count += m == 2 ? end[2] - end[1] + 1 : 1}
    print count}')"
else
  vcpus="$(helper arco-bench-proxy none nproc)"
fi
bouncer_version="$(on_proxy docker exec arco-bench-pgbouncer pgbouncer --version | sed -n 's/^PgBouncer //p')"

for target in arco-pg arco-proxy pgbouncer; do
  t="$target"
  [ "$t" != arco-pg ] || t=direct
  load "$(ssl_of "$t")" -- psql -qAt -h "$(host_of "$t")" -p "$(port_of "$t")" -U "$user" -d "$db" -c 'select 1' >/dev/null ||
    { echo "no connection to $t ($(host_of "$t"):$(port_of "$t"))" >&2; exit 1; }
done
pg_version="$(load "$pg_sslmode" -- psql -qAt -h "$pg_host" -p "$pg_port" -U "$user" -d "$db" -c 'show server_version')"

# Idle memory first: the poolers have to be fresh, or what they keep of earlier work hides the cost of a client.
for target in arco-proxy pgbouncer; do
  say "idle memory: $idle clients on $target"
  before="$(rss "$target")"
  rm -f "$work/in" "$work/out" && mkfifo "$work/in"
  : >"$work/out"
  bench_client idle "$target" --user "$user" --count "$idle" <"$work/in" >"$work/out" &
  holder=$!
  exec 3>"$work/in"
  while ! grep -q '^ready ' "$work/out"; do
    kill -0 "$holder" 2>/dev/null || { cat "$work/out" >&2; echo "the idle clients ended early" >&2; exit 1; }
    sleep 1
  done
  sleep 5
  after="$(rss "$target")"
  exec 3>&-
  wait "$holder"
  grep '^error=' "$work/out" >&2 || true
  open="$(sed -n 's/^ready open=\([0-9]*\).*/\1/p' "$work/out")"
  [ "$target" != arco-proxy ] || { proxy_before="$before" proxy_after="$after" proxy_held="$open"; }
  row "idle: clients held (of $idle)" "$target" "$open"
  row "idle: RSS before, MiB" "$target" "$(awk -v k="$before" 'BEGIN {printf "%.1f", k / 1024}')"
  row "idle: RSS with the clients, MiB" "$target" "$(awk -v k="$after" 'BEGIN {printf "%.1f", k / 1024}')"
  row "idle: KiB per client" "$target" \
    "$(awk -v a="$after" -v b="$before" -v n="$open" 'BEGIN {if (n > 0) printf "%.1f", (a - b) / n; else print "-"}')"
done

# The burst: at the proxy's default startup_timeout and max_unauthenticated, which bench/server.sh does not set.
for target in arco-proxy pgbouncer; do
  say "burst: $burst clients at once on $target"
  [ "$target" != arco-proxy ] || metrics "$work/metrics.before"
  bench_client burst "$target" --user "$user" --count "$burst" >"$work/out"
  cat "$work/out" >&2
  row "burst $burst: logged in" "$target" "$(value logged_in "$work/out")"
  row "burst $burst: errors" "$target" "$(value errors "$work/out")"
  row "burst $burst: all logged in after, s" "$target" "$(value all_logged_in_s "$work/out")"
  row "burst $burst: all answered after, s" "$target" "$(value all_answered_s "$work/out")"
  if [ "$target" = arco-proxy ]; then
    metrics "$work/metrics.after"
    for counted in "startup_timeout hits=startup_timeouts_total" "connections refused=refused_total" \
      "failed logins counted=login_failures_total" "logins limited=login_limited_total"; do
      name="arco_proxy_${counted#*=}"
      before="$(counter "$name" "$work/metrics.before")"
      after="$(counter "$name" "$work/metrics.after")"
      row "burst: ${counted%%=*}" "$target" $((after - before))
    done
  fi
done

if [ "${BENCH_SKIP_INIT:-0}" != 1 ]; then
  say "pgbench -i at scale $scale on $pg_host"
  load "$pg_sslmode" -- pgbench -i -q -s "$scale" -h "$pg_host" -p "$pg_port" -U "$user" "$db" >&2
fi

# Run inside the pgbench image: the percentiles come from the log of every transaction (third column: microseconds).
# shellcheck disable=SC2016
measure='
  cd /tmp
  c="$1"; shift
  j="$(nproc)"; [ "$j" -le "$c" ] || j="$c"
  status=0
  pgbench -n -c "$c" -j "$j" -l --log-prefix=/tmp/tx "$@" >report 2>&1 || status=$?
  cat report >&2
  cat /tmp/tx.* 2>/dev/null | awk "{print \$3}" | sort -n >latencies
  n="$(wc -l <latencies)"
  at() { [ "$n" -gt 0 ] || { echo -; return; }; sed -n "$(((n * $1 + 99) / 100))p" latencies | awk "{printf \"%.2f\", \$1 / 1000}"; }
  echo "tps=$(sed -n "s/^tps = \([0-9]*\).*/\1/p" report | head -1)"
  echo "p50=$(at 50)"
  echo "p95=$(at 95)"
  echo "p99=$(at 99)"
  echo "transactions=$n"
  echo "status=$status"
'
for mode in simple prepared; do
  for c in $clients; do
    for target in arco-proxy pgbouncer direct; do
      # Directly, more clients than the server has connections for cannot be run.
      [ "$target" != direct ] || [ "$c" -le "${BENCH_DIRECT_MAX:-50}" ] || continue
      say "pgbench $mode, $c clients, $target"
      [ "$target" = direct ] || ticks="$(cpu "$target")"
      # shellcheck disable=SC2086
      load "$(ssl_of "$target")" --ulimit nofile=65536:65536 -- sh -c "$measure" measure "$c" -h "$(host_of "$target")" -p "$(port_of "$target")" \
        -U "$user" -M "$mode" -T "$seconds" $bench_args "$db" >"$work/out"
      name="pgbench $mode ${c}c"
      if [ "$target" != direct ]; then
        ticks=$(($(cpu "$target") - ticks))
        row "$name: pooler CPU per transaction, us" "$target" \
          "$(awk -v t="$ticks" -v n="$(value transactions "$work/out")" \
            'BEGIN {if (n > 0) printf "%.1f", t * 10000 / n; else print "-"}')"
      fi
      tps="$(value tps "$work/out")"
      [ "$(value status "$work/out")" = 0 ] || tps="${tps:--} (FAILED)"
      row "$name: tps" "$target" "$tps"
      for p in p50 p95 p99; do row "$name: $p ms" "$target" "$(value $p "$work/out")"; done
    done
  done
done

# What a server that asks for many SCRAM iterations costs a login. Meaningful only right after `bench/server.sh up`
# (or after server_idle_timeout), when the proxy has no server connection of these roles.
if [ -n "$BENCH_SCRAM_PASSWORD" ]; then
  for iterations in 4096 max; do
    say "one login at $iterations SCRAM iterations"
    shown="$iterations"
    [ "$iterations" != max ] || shown=10000000
    for target in arco-proxy direct; do
      if bench_client login "$target" --user "bench_scram_$iterations" --probe-user "$user" >"$work/out"; then
        row "SCRAM $shown: login and query, ms" "$target" "$(value login_ms "$work/out")"
        row "SCRAM $shown: worst other query meanwhile, ms" "$target" "$(value probe_worst_ms "$work/out")"
      else
        row "SCRAM $shown: login and query, ms" "$target" FAILED
      fi
    done
  done
fi

echo
cat <<MARKDOWN
## Run

| | |
|---|---|
| date | $(date -u +%Y-%m-%dT%H:%MZ) |
| commit of the image | $revision |
| commit of the harness checkout | $server_checkout on the poolers' machine, $checkout on the load generator |
| image ID (local, not a registry digest) | \`$image_id\` |
| poolers' machine | instance type $proxy_instance; $machine; $vcpus vCPU for the poolers |
| load generator | instance type ${BENCH_LOAD_INSTANCE:-not given}; $(uname -srm) |
| database | instance type ${BENCH_DB_INSTANCE:-not given} |
| PostgreSQL | $pg_version |
| PgBouncer | $bouncer_version |
| load | pgbench $bench_args, scale $scale, ${seconds}s a run; sslmode $sslmode toward the poolers |

## Targets

| target | result | number |
|---|---|---|
MARKDOWN

# The performance targets of README.md. One that this run was not set up for says why, never "met". Memory is judged on
# the KiB that were read, not on the rounded figures of the full table, and shown with enough digits that a miss by one
# KiB does not read as the limit.
awk -F'|' -v instance="$proxy_instance" -v plain="$([ "$sslmode" = disable ] && echo 1)" -v vcpus="$vcpus" \
  -v idle="$idle" -v burst="$burst" -v clients="$clients" -v before="$proxy_before" -v after="$proxy_after" \
  -v held="$proxy_held" '
  {cell[$1, $2] = $3}
  function line(target, why, ok, number,   result) {
    if (why != "") result = "not judged: " why
    else result = ok ? "met" : "missed"
    printf "| %s | %s | %s |\n", target, result, number
  }
  function get(m, t) { return (m, t) in cell ? cell[m, t] : "-" }
  # Why this machine does not judge a target that names a t4g.nano, or one of the two instance types of the targets.
  function not_nano() { return instance == "t4g.nano" ? "" : "instance type " instance ", not t4g.nano" }
  function not_either() {
    return instance == "t4g.nano" || instance == "t4g.small" ? "" : "instance type " instance ", not t4g.nano or t4g.small"
  }
  END {
    why = not_nano()
    if (why == "" && plain) why = "run without TLS"
    if (why == "" && idle != 5000) why = idle " clients asked for, not 5000"
    line("5,000 idle TLS clients within 200 MB resident on a t4g.nano", why,
      held == idle && after * 1024 <= 200e6,
      sprintf("%.3f MB with %d clients held", after * 1024 / 1e6, held))

    why = not_either()
    if (why == "" && !plain) why = "run with TLS"
    if (why == "" && idle != 5000) why = idle " clients asked for, not 5000"
    if (why == "" && held != idle) why = held " of " idle " clients held"
    line("no more than 10 KB for an idle client without TLS", why, (after - before) * 1024 <= 10000 * held,
      plain && held > 0 ? sprintf("%.4f KB a client, %d held", (after - before) * 1.024 / held, held) : "-")

    pgbench(1, "simple"); pgbench(1, "prepared"); pgbench(2, "simple"); pgbench(2, "prepared")

    errors = get("burst " burst ": errors", "arco-proxy")
    last = get("burst " burst ": all logged in after, s", "arco-proxy")
    why = not_nano()
    if (why == "" && plain) why = "run without TLS"
    if (why == "" && burst != 1000) why = burst " clients, not 1000"
    line("1,000 clients at once, TLS and SCRAM, all logged in within 5 s on a t4g.nano without error", why,
      errors == 0 && get("burst " burst ": logged in", "arco-proxy") == burst && last <= 5,
      sprintf("%s s, %s errors", last, errors))
  }
  # One vCPU: within 10 % of PgBouncer. Two: above it. In throughput at every number of clients, and in added latency
  # (median minus that of the direct run) at those that have a direct run. A miss at one number of clients stays a miss
  # whatever cannot be compared at another.
  function pgbench(cpus, mode,   n, c, i, m, ours, theirs, a, b, direct, ok, why, unknown, number, latencies, target) {
    target = "pgbench " mode (cpus == 1 ? " within 10 % of PgBouncer on one vCPU" : " above PgBouncer on two vCPUs")
    why = not_either()
    if (why == "" && vcpus != cpus) why = "the poolers had " vcpus " vCPU"
    if (why == "" && plain) why = "run without TLS"
    ok = 1
    n = split(clients, c, " ")
    for (i = 1; why == "" && i <= n; i++) {
      m = "pgbench " mode " " c[i] "c: "
      ours = get(m "tps", "arco-proxy"); theirs = get(m "tps", "pgbouncer")
      if (ours + 0 <= 0 || ours ~ /FAILED/) { ok = 0; number = number c[i] "c: arco-proxy failed; "; continue }
      if (theirs + 0 <= 0 || theirs ~ /FAILED/) { unknown = "PgBouncer has no rate at " c[i] " clients"; continue }
      if (cpus == 1 ? ours < 0.9 * theirs : ours + 0 <= theirs + 0) ok = 0
      number = number sprintf("%sc: %.2f x tps", c[i], ours / theirs)
      direct = get(m "p50 ms", "direct")
      if (direct != "-") {
        a = get(m "p50 ms", "arco-proxy") - direct; b = get(m "p50 ms", "pgbouncer") - direct
        # The 10 % is of what PgBouncer adds, and nothing when it adds nothing or less than nothing.
        if (cpus == 1 ? a > b + 0.1 * (b > 0 ? b : 0) + 1e-9 : a >= b) ok = 0
        number = number sprintf(", added p50 %.2f against %.2f ms", a, b)
        latencies++
      }
      number = number "; "
    }
    if (why == "" && ok && unknown != "") why = unknown
    if (why == "" && ok && !latencies) why = "no direct run to take the added latency from"
    sub(/; $/, "", number)
    line(target, why, ok, number == "" ? "-" : number)
  }
' "$work/rows"

printf '\n## Full table\n\n| measurement | arco-proxy | pgbouncer | direct |\n|---|---|---|---|\n'
awk -F'|' '
  !($1 in seen) {seen[$1] = 1; order[++n] = $1}
  {cell[$1, $2] = $3}
  END {
    for (i = 1; i <= n; i++) {
      m = order[i]
      printf "| %s | %s | %s | %s |\n", m, at(m, "arco-proxy"), at(m, "pgbouncer"), at(m, "direct")
    }
  }
  function at(m, t) { return (m, t) in cell && cell[m, t] != "" ? cell[m, t] : "-" }
' "$work/rows"
