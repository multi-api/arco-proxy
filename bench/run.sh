#!/usr/bin/env bash
# The measurements of section 7 of the design, from a load generator, against the arco-proxy and the PgBouncer that
# bench/server.sh started on <proxy-host>, in front of the PostgreSQL <pg-host>. Prints one table.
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

work="$(mktemp -d "${TMPDIR:-/tmp}/arco-bench.XXXXXX")"
client_container="arco-bench-client-$$"
trap 'exec 3>&- 2>/dev/null || true; docker rm -f -v "$client_container" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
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

# Resident memory in KiB of the pooler, which is process 1 of its container.
rss() {
  local name=arco-bench-proxy
  [ "$1" = arco-proxy ] || name=arco-bench-pgbouncer
  on_proxy docker exec "$name" grep VmRSS /proc/1/status | awk '{print $2}'
}

# Sum over all pools of a counter of the proxy.
counter() {
  on_proxy docker exec arco-bench-proxy curl -fsS http://127.0.0.1:9187/metrics |
    awk -v name="$1" '{split($1, m, "{")} m[1] == name {sum += $2} END {printf "%d\n", sum}'
}

host_of() { [ "$1" = direct ] && echo "$pg_host" || echo "$proxy_host"; }
port_of() { case "$1" in arco-proxy) echo 6432 ;; pgbouncer) echo 6433 ;; direct) echo "$pg_port" ;; esac; }
ssl_of() { [ "$1" = direct ] && echo "$pg_sslmode" || echo "$sslmode"; }

# bench_client <mode> <target> [arguments]: the binary of bench/burst.rs.
bench_client() {
  local mode="$1" target="$2" tls=require
  shift 2
  [ "$(ssl_of "$target")" != disable ] || tls=disable
  [ "$target" != direct ] || tls="$pg_tls"
  docker run --rm -i --name "$client_container" --network "$net" --ulimit nofile=65536:65536 \
    -e BENCH_PG_PASSWORD -e BENCH_SCRAM_PASSWORD -v "${BENCH_TARGET_VOLUME:-arco-proxy-target}:/target:ro" \
    "$client_image" /target/release/arco-bench "$mode" --host "$(host_of "$target")" --port "$(port_of "$target")" \
    --database "$db" --tls "$tls" "$@"
}

value() { sed -n "s/^$1=//p" "$2" | head -1; }

for target in arco-pg arco-proxy pgbouncer; do
  t="$target"
  [ "$t" != arco-pg ] || t=direct
  docker run --rm --network "$net" -e PGPASSWORD -e PGSSLMODE="$(ssl_of "$t")" "$pgbench_image" \
    psql -qAt -h "$(host_of "$t")" -p "$(port_of "$t")" -U "$user" -d "$db" -c 'select 1' >/dev/null ||
    { echo "no connection to $t ($(host_of "$t"):$(port_of "$t"))" >&2; exit 1; }
done
pg_version="$(docker run --rm --network "$net" -e PGPASSWORD -e PGSSLMODE="$pg_sslmode" "$pgbench_image" \
  psql -qAt -h "$pg_host" -p "$pg_port" -U "$user" -d "$db" -c 'show server_version')"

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
  row "idle: clients held (of $idle)" "$target" "$open"
  row "idle: RSS before, MiB" "$target" "$(awk -v k="$before" 'BEGIN {printf "%.1f", k / 1024}')"
  row "idle: RSS with the clients, MiB" "$target" "$(awk -v k="$after" 'BEGIN {printf "%.1f", k / 1024}')"
  row "idle: KiB per client" "$target" \
    "$(awk -v a="$after" -v b="$before" -v n="$open" 'BEGIN {if (n > 0) printf "%.1f", (a - b) / n; else print "-"}')"
done

# The burst: at the proxy's default startup_timeout and max_unauthenticated, which bench/server.sh does not set.
for target in arco-proxy pgbouncer; do
  say "burst: $burst clients at once on $target"
  if [ "$target" = arco-proxy ]; then
    failures="$(counter arco_proxy_login_failures_total)" limited="$(counter arco_proxy_login_limited_total)"
    timeouts="$(counter arco_proxy_startup_timeouts_total)" refused="$(counter arco_proxy_refused_total)"
  fi
  bench_client burst "$target" --user "$user" --count "$burst" >"$work/out"
  cat "$work/out" >&2
  row "burst $burst: logged in" "$target" "$(value logged_in "$work/out")"
  row "burst $burst: errors" "$target" "$(value errors "$work/out")"
  row "burst $burst: all logged in after, s" "$target" "$(value all_logged_in_s "$work/out")"
  row "burst $burst: all answered after, s" "$target" "$(value all_answered_s "$work/out")"
  if [ "$target" = arco-proxy ]; then
    row "burst: startup_timeout hits" "$target" $(($(counter arco_proxy_startup_timeouts_total) - timeouts))
    row "burst: connections refused" "$target" $(($(counter arco_proxy_refused_total) - refused))
    row "burst: failed logins counted" "$target" $(($(counter arco_proxy_login_failures_total) - failures))
    row "burst: logins limited" "$target" $(($(counter arco_proxy_login_limited_total) - limited))
  fi
done

if [ "${BENCH_SKIP_INIT:-0}" != 1 ]; then
  say "pgbench -i at scale $scale on $pg_host"
  docker run --rm --network "$net" -e PGPASSWORD -e PGSSLMODE="$pg_sslmode" "$pgbench_image" \
    pgbench -i -q -s "$scale" -h "$pg_host" -p "$pg_port" -U "$user" "$db" >&2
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
  echo "status=$status"
'
for mode in simple prepared; do
  for c in $clients; do
    for target in arco-proxy pgbouncer direct; do
      # Directly, more clients than the server has connections for cannot be run.
      [ "$target" != direct ] || [ "$c" -le "${BENCH_DIRECT_MAX:-50}" ] || continue
      say "pgbench $mode, $c clients, $target"
      # shellcheck disable=SC2086
      docker run --rm --network "$net" --ulimit nofile=65536:65536 -e PGPASSWORD -e PGSSLMODE="$(ssl_of "$target")" \
        "$pgbench_image" sh -c "$measure" measure "$c" -h "$(host_of "$target")" -p "$(port_of "$target")" \
        -U "$user" -M "$mode" -T "$seconds" $bench_args "$db" >"$work/out"
      name="pgbench $mode ${c}c"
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
echo "arco-proxy benchmark, $(date -u +%Y-%m-%dT%H:%MZ): PostgreSQL $pg_version at $pg_host, poolers at $proxy_host"
echo "pgbench $bench_args, scale $scale, ${seconds}s a run; sslmode $sslmode; load generator: $(uname -srm), $(nproc 2>/dev/null || sysctl -n hw.ncpu) CPUs"
echo
awk -F'|' '
  !($1 in seen) {seen[$1] = 1; order[++n] = $1}
  {cell[$1, $2] = $3}
  END {
    printf "%-46s %16s %16s %16s\n", "measurement", "arco-proxy", "pgbouncer", "direct"
    for (i = 1; i <= n; i++) {
      m = order[i]
      printf "%-46s %16s %16s %16s\n", m, at(m, "arco-proxy"), at(m, "pgbouncer"), at(m, "direct")
    }
  }
  function at(m, t) { return (m, t) in cell ? cell[m, t] : "-" }
' "$work/rows"
