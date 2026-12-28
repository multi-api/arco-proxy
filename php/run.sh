#!/usr/bin/env bash
# PHP/PDO compatibility suite. Usage: php/run.sh <php-version>      e.g. php/run.sh 8.4
#
# Needs only Docker. Builds the proxy with scripts/dev, starts it in a container on the arco-test network next to the
# throwaway PostgreSQL (scripts/test-pg.sh; started here if it is not running), builds php:<version>-cli with
# pdo_pgsql, and runs every php/cases/*.php twice: through the proxy and directly against PostgreSQL. A case passes
# when both runs exit 0 and print the same output. Prints one PASS/FAIL line per case, then which message this
# pdo_pgsql build uses to free a prepared statement, and exits non-zero if any case failed.
# With ARCO_TEST_UPSTREAM_TLS=1 the server is the one with TLS, and the proxy verifies its certificate.
# Removes the containers it started (the proxy, and PostgreSQL if it started it) and its temporary files.
set -euo pipefail

version="${1:-}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 <php-version>   (e.g. 8.4)" >&2
  exit 2
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
image="arco-proxy-php:$version"
dev_image="${ARCO_RUST_IMAGE:-arco-proxy-dev}"
proxy=arco-php-proxy
work="$(mktemp -d)"
started_pg=0

# shellcheck disable=SC2329  # the trap runs it
cleanup() {
  docker rm -f -v "$proxy" >/dev/null 2>&1 || true
  if [ "$started_pg" = 1 ]; then "$root/scripts/test-pg.sh" down || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

pg=arco-test-pg
upstream_tls='tls = "disable"'
case "${ARCO_TEST_UPSTREAM_TLS:-0}" in
  0) ;;
  1)
    pg=arco-test-pg-tls
    upstream_tls='tls = "verify-full"
ca_file = "/certs/ca.crt"' ;;
  *) echo "ARCO_TEST_UPSTREAM_TLS must be 0 or 1" >&2; exit 2 ;;
esac

if ! grep -qx "$pg" <<<"$(docker ps --format '{{.Names}}')"; then
  echo "starting the test PostgreSQL (PG_VERSION=${PG_VERSION:-16})"
  "$root/scripts/test-pg.sh" up
  started_pg=1
fi
docker rm -f -v "$proxy" >/dev/null 2>&1 || true

echo "building $image"
docker build -q -t "$image" --build-arg PHP_VERSION="$version" "$root/php" >/dev/null

echo "building the proxy"
"$root/scripts/dev" cargo build --locked -q -p arco-proxy

# Two tenants, each a role and a database of the same name, with table t(id, who, n) of 1000 rows as in the Rust
# integration tests. Passwords are random per run and never leave $work and the containers' environment.
psql_admin() { docker exec -i "$pg" psql -q -v ON_ERROR_STOP=1 -U postgres "$@" >/dev/null; }
random_password() { LC_ALL=C tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 24 || true; }
pw_a="$(random_password)"
pw_b="$(random_password)"
for t in "php_a:$pw_a" "php_b:$pw_b"; do
  name="${t%%:*}"
  pw="${t#*:}"
  psql_admin -d postgres <<SQL
SET client_min_messages = warning;
DROP DATABASE IF EXISTS $name WITH (FORCE);
DROP ROLE IF EXISTS $name;
SET password_encryption = 'scram-sha-256';
CREATE ROLE $name LOGIN PASSWORD '$pw';
CREATE DATABASE $name OWNER $name;
REVOKE CONNECT ON DATABASE $name FROM PUBLIC;
SQL
  psql_admin -d "$name" <<SQL
CREATE TABLE t (id serial, who text, n int);
INSERT INTO t (who, n) SELECT '$name', g FROM generate_series(1, 1000) g;
ALTER TABLE t OWNER TO $name;
SQL
done

cat >"$work/arco-proxy.toml" <<TOML
[node]
listen = "0.0.0.0:6432"

[upstreams.test]
host = "$pg"
port = 5432
upstream_max = 6
$upstream_tls

[[pools]]
upstream = "test"
database = "php_a"
user = "php_a"
password = { value = "$pw_a" }
pool_size = 3

[[pools]]
upstream = "test"
database = "php_b"
user = "php_b"
password = { value = "$pw_b" }
pool_size = 3
TOML
chmod 644 "$work/arco-proxy.toml"

# The binary is built in the dev image, so it runs there, from the target volume.
docker run -d --name "$proxy" --network arco-test \
  -v arco-proxy-target:/target:ro -v "$work":/cfg:ro -v "$root/.test-certs":/certs:ro \
  "$dev_image" /target/debug/arco-proxy --config /cfg/arco-proxy.toml >/dev/null
listening=0
for _ in $(seq 1 100); do
  if grep -q '"event":"listening"' <<<"$(docker logs "$proxy" 2>/dev/null)"; then listening=1; break; fi
  [ "$(docker inspect -f '{{.State.Running}}' "$proxy")" = true ] || break
  sleep 0.1
done
if [ "$listening" != 1 ]; then
  echo "the proxy did not start (no 'listening' event within 10 s); its log:" >&2
  docker logs "$proxy" >&2 || true
  exit 1
fi

env_file() { # target host port
  printf 'ARCO_HOST=%s\nARCO_PORT=%s\nARCO_DB_A=php_a\nARCO_PW_A=%s\nARCO_DB_B=php_b\nARCO_PW_B=%s\n' \
    "$1" "$2" "$pw_a" "$pw_b" >"$work/$3.env"
}
env_file "$proxy" 6432 proxy
env_file "$pg" 5432 direct

run_case() { # target case
  docker run --rm --network arco-test --env-file "$work/$1.env" \
    -v "$root/php/cases":/cases:ro "$image" php /cases/"$2" >"$work/$1.out" 2>"$work/$1.err"
}

failed=0
for path in "$root"/php/cases/*.php; do
  case_name="$(basename "$path")"
  [ "$case_name" = lib.php ] && continue
  rc_direct=0
  run_case direct "$case_name" || rc_direct=$?
  rc_proxy=0
  run_case proxy "$case_name" || rc_proxy=$?
  if [ "$rc_direct" = 0 ] && [ "$rc_proxy" = 0 ] && cmp -s "$work/direct.out" "$work/proxy.out"; then
    echo "PASS $case_name"
  else
    failed=1
    echo "FAIL $case_name (exit: direct $rc_direct, proxy $rc_proxy)"
    if [ "$rc_direct" != 0 ] || [ "$rc_proxy" != 0 ]; then
      sed 's/^/    direct stdout: /' "$work/direct.out"
      sed 's/^/    proxy stdout: /' "$work/proxy.out"
    else
      diff -u --label direct --label proxy "$work/direct.out" "$work/proxy.out" | sed 's/^/    /' || true
    fi
    sed 's/^/    direct stderr: /' "$work/direct.err"
    sed 's/^/    proxy stderr: /' "$work/proxy.err"
  fi
done

# The cases prove something about TLS, or about its absence, only if the proxy's own connections have it. The process
# that answers a client of the proxy is the one at the end of such a connection.
encrypted="$(docker run --rm --network arco-test --env-file "$work/proxy.env" -v "$root/php/cases":/cases:ro "$image" \
  php -r 'require "/cases/lib.php";
    echo one(connect("A"), "select ssl::int from pg_stat_ssl where pid = pg_backend_pid()");')"
if [ "$encrypted" = "${ARCO_TEST_UPSTREAM_TLS:-0}" ]; then
  echo "PASS upstream encryption is $encrypted"
else
  failed=1
  echo "FAIL upstream encryption is '$encrypted', not ${ARCO_TEST_UPSTREAM_TLS:-0}"
fi

# Which message frees a statement object: run directly against PostgreSQL with log_statement = all for php_a, so a
# plain DEALLOCATE shows in the server log while a protocol Close does not; pg_prepared_statements tells whether the
# statement was freed at all.
psql_admin -d postgres -c 'ALTER ROLE php_a SET log_statement = '"'"'all'"'"''
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sleep 1
probe="$(docker run --rm --network arco-test --env-file "$work/direct.env" -v "$root/php/cases":/cases:ro "$image" \
  php -r 'require "/cases/lib.php";
    $pdo = connect("A", [PDO::ATTR_EMULATE_PREPARES => false]);
    $st = $pdo->prepare("select 1"); $st->execute(); $st = null;
    echo PHP_VERSION, " ", $pdo->getAttribute(PDO::ATTR_CLIENT_VERSION), " ",
      one($pdo, "select count(*) from pg_prepared_statements where name = '"'"'pdo_stmt_00000001'"'"'");')"
psql_admin -d postgres -c 'ALTER ROLE php_a RESET log_statement'
read -r php_full libpq left <<<"$probe"
log="$(docker logs --since "$since" "$pg" 2>&1)"
if ! grep -q 'execute pdo_stmt_00000001' <<<"$log"; then
  how="an unknown message (the probe's statements did not show in the server log)"
elif grep -q 'statement: DEALLOCATE pdo_stmt_00000001' <<<"$log"; then
  how="a plain DEALLOCATE query"
elif [ "$left" = 0 ]; then
  how="a protocol Close message"
else
  how="nothing (the statement stayed prepared)"
fi
echo "INFO PHP $php_full with libpq $libpq frees a statement object with $how"

exit "$failed"
