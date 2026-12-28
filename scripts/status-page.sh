#!/usr/bin/env bash
# Look at the status page: starts a proxy with a sample configuration in front of the PostgreSQL of scripts/test-pg.sh,
# puts some load on it, prints the URL and serves until Ctrl-C. Usage: scripts/status-page.sh [--reject | --quiet | --many]
#   --reject  also reloads a broken configuration, for the banner
#   --quiet   without clients, for the empty state
#   --many    with 2,000 pools more, all of which the page has to show (the start takes a while)
# ARCO_PAGE_PORT is the port on 127.0.0.1 (default 9187).
#
# No automated test covers what status.js computes, the wait times (`gained` and `quantile`): the toolchain image has no
# JavaScript runtime. After a change there, paste these lines, without the "# ", into the browser's console on the page.
# It must answer "ok"; otherwise it lists the cases that are wrong. h(...): counts up to 0.1, 0.5 and 2 s, and of all.
#
# (() => { const h = (a, b, c, all) => ({ buckets: [[0.1, a], [0.5, b], [2, c]], count: all }), any = h(0, 0, 0, 0);
# const wrong = [
#   ["first fetch", gained(h(1, 2, 3, 4), undefined), null],
#   ["nothing new", gained(h(1, 2, 3, 4), h(1, 2, 3, 4)), null],
#   ["some new", gained(h(5, 6, 6, 9), h(1, 1, 1, 3)), [4, 5, 5, 6]],
#   ["counters began anew", gained(h(0, 0, 1, 9), h(5, 5, 5, 5)), null],
#   ["no gain, no quantile", quantile(0.5, any, null), null],
#   ["half", quantile(0.5, any, [5, 9, 10, 10]), 0.1],
#   ["on a boundary", quantile(0.9, any, [5, 9, 10, 10]), 0.5],
#   ["p99 in the last bucket", quantile(0.99, any, [5, 9, 10, 10]), 2],
#   ["p99 above the last bucket", String(quantile(0.99, any, [5, 9, 9, 10])), "Infinity"],
#   ["one value", quantile(0.99, any, [0, 1, 1, 1]), 0.5],
# ].filter(([, got, want]) => JSON.stringify(got) !== JSON.stringify(want));
# return wrong.length ? wrong : "ok"; })()
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
port="${ARCO_PAGE_PORT:-9187}"
grep -qx arco-test-pg <<<"$(docker ps --format '{{.Names}}')" || { echo "run scripts/test-pg.sh up first" >&2; exit 1; }
"$root/scripts/dev" cargo build -q -p arco-proxy

dir="$(mktemp -d "${TMPDIR:-/tmp}/arco-page.XXXXXX")"
trap 'docker rm -f -v arco-page-proxy arco-page-load >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
trap 'exit 0' INT TERM

long="a_customer_with_a_name_that_is_as_long_as_postgresql_allows_it_"
{
  cat <<'TOML'
[node]
listen = "0.0.0.0:6432"
query_wait_timeout = "2s"
server_idle_timeout = "10s"

[http]
listen = "0.0.0.0:9187"
password = { value = "sample" }

[upstreams.main]
host = "arco-test-pg"
upstream_max = 8
tls = "disable"

[upstreams.reports]
host = "arco-test-pg"
upstream_max = 250
tls = "disable"
TOML
  pool() {
    printf '\n[[pools]]\nupstream = "%s"\ndatabase = "%s"\nuser = "postgres"\nupstream_database = "postgres"\n' "$1" "$2"
    printf 'password = { value = "adminpw" }\npool_size = %s\n' "$3"
  }
  pool main shop 3
  pool main blog 4
  pool main "$long" 2
  pool main '<b>not bold</b>' 2
  pool reports reports 20
  if [ "${1:-}" = --many ]; then
    for i in $(seq -f %04g 1 2000); do pool main "tenant_$i" 2; done
  fi
} >"$dir/arco-proxy.toml"

docker rm -f -v arco-page-proxy arco-page-load >/dev/null 2>&1 || true
docker run -d --name arco-page-proxy --network arco-test -p "127.0.0.1:$port:9187" \
  -v "$dir":/config:ro -v arco-proxy-target:/target:ro "${ARCO_RUST_IMAGE:-arco-proxy-dev}" \
  /target/debug/arco-proxy --config /config/arco-proxy.toml >/dev/null
for _ in $(seq 1 600); do
  if curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
curl -fs "http://127.0.0.1:$port/healthz" >/dev/null || { docker logs arco-page-proxy >&2; exit 1; }

if [ "${1:-}" != --quiet ]; then
  cat >"$dir/load.sql" <<'SQL'
\set ms random(1, 300)
begin;
select pg_sleep(:ms / 1000.0);
commit;
\sleep :ms ms
SQL
  # shellcheck disable=SC2016
  docker run -d --name arco-page-load --network arco-test -v "$dir":/load:ro -e PGPASSWORD=adminpw \
    -e LONG="$long" --entrypoint sh postgres:16-alpine -c '
      run() { while :; do pgbench -n -h arco-page-proxy -p 6432 -U postgres -c "$2" -T 3600 -f /load/load.sql "$1"; sleep 1; done; }
      run shop 9 & run blog 3 & run "$LONG" 2 & run reports 6 & wait' >/dev/null
fi
if [ "${1:-}" = --reject ]; then
  echo 'pool_size = "many"' >>"$dir/arco-proxy.toml"
  docker kill -s HUP arco-page-proxy >/dev/null
fi

echo "http://127.0.0.1:$port/   user arco, password sample   (Ctrl-C ends it)"
docker wait arco-page-proxy >/dev/null &
wait $!
