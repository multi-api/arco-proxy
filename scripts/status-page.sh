#!/usr/bin/env bash
# Look at the status page: starts a proxy with a sample configuration in front of the PostgreSQL of scripts/test-pg.sh,
# puts some load on it, prints the URL and serves until Ctrl-C. Usage: scripts/status-page.sh [--reject | --quiet]
#   --reject  also reloads a broken configuration, for the banner
#   --quiet   without clients, for the empty state
# ARCO_PAGE_PORT is the port on 127.0.0.1 (default 9187).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
port="${ARCO_PAGE_PORT:-9187}"
docker ps --format '{{.Names}}' | grep -qx arco-test-pg || { echo "run scripts/test-pg.sh up first" >&2; exit 1; }
"$root/scripts/dev" cargo build -q -p arco-proxy

dir="$(mktemp -d "${TMPDIR:-/tmp}/arco-page.XXXXXX")"
trap 'docker rm -f arco-page-proxy arco-page-load >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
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
} >"$dir/arco-proxy.toml"

docker rm -f arco-page-proxy arco-page-load >/dev/null 2>&1 || true
docker run -d --name arco-page-proxy --network arco-test -p "127.0.0.1:$port:9187" \
  -v "$dir":/config:ro -v arco-proxy-target:/target:ro "${ARCO_RUST_IMAGE:-arco-proxy-dev}" \
  /target/debug/arco-proxy --config /config/arco-proxy.toml >/dev/null
for _ in $(seq 1 50); do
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
