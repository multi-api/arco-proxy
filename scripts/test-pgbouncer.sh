#!/usr/bin/env bash
# Start or stop the PgBouncer that crates/arco-proxy/tests/differential.rs compares the proxy with.
# Usage: scripts/test-pgbouncer.sh up|down      (after scripts/test-pg.sh up, whose arco-test-pg it connects to)
# It is reachable as arco-test-pgbouncer:6432 on the arco-test Docker network only; scripts/dev tells the tests.
#
# Its configuration is written inside the container when it starts, and so is its auth file, from the superuser password
# of the throwaway PostgreSQL: nothing of it is on the host. The passwords of the tests' own roles, new in every run, it
# asks PostgreSQL for (auth_query).
set -euo pipefail
name=arco-test-pgbouncer
image=edoburu/pgbouncer:v1.26.2-p0@sha256:001ba8507c02529935f25116d7ca678b95a1112c7b1d8b682f6d986b8c76f28c
case "${1:-}" in
  up)
    grep -qx arco-test-pg <<<"$(docker ps --format '{{.Names}}')" || { echo "run scripts/test-pg.sh up first" >&2; exit 1; }
    docker rm -f -v "$name" >/dev/null 2>&1 || true
    # The databases, their pool sizes and query_wait_timeout are those of the proxy in differential.rs.
    docker run -d --name "$name" --network arco-test -e SUPERUSER_PASSWORD=adminpw --entrypoint sh "$image" -c '
      set -e; umask 077; cd /tmp
      printf "\"postgres\" \"%s\"\n" "$SUPERUSER_PASSWORD" >users.txt
      cat >pgbouncer.ini <<INI
[databases]
postgres = host=arco-test-pg port=5432
t14_diff_one = host=arco-test-pg port=5432 pool_size=1
t14_diff_two = host=arco-test-pg port=5432 pool_size=2
t14_diff_apart = host=arco-test-pg port=5432 pool_size=1

[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
unix_socket_dir =
auth_type = scram-sha-256
auth_file = /tmp/users.txt
auth_user = postgres
auth_dbname = postgres
pool_mode = transaction
max_prepared_statements = 200
query_wait_timeout = 2
server_tls_sslmode = disable
INI
      exec pgbouncer /tmp/pgbouncer.ini' >/dev/null
    for _ in $(seq 1 30); do
      if grep -q 'process up' <<<"$(docker logs "$name" 2>&1)"; then exit 0; fi
      sleep 0.5
    done
    docker logs "$name" >&2
    echo "$name did not become ready" >&2
    exit 1 ;;
  down) docker rm -f -v "$name" >/dev/null 2>&1 || true ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
