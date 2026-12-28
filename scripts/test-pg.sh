#!/usr/bin/env bash
# Start or stop the throwaway PostgreSQL the integration tests use.
# Usage: scripts/test-pg.sh up|down      PG_VERSION=14..18 (default 16)
# Reachable as arco-test-pg:5432 on the arco-test Docker network (see scripts/dev) and on 127.0.0.1:55432.
set -euo pipefail
case "${1:-}" in
  up)
    docker network inspect arco-test >/dev/null 2>&1 || docker network create arco-test >/dev/null
    docker rm -f arco-test-pg >/dev/null 2>&1 || true
    docker run -d --name arco-test-pg --network arco-test -p 127.0.0.1:55432:5432 \
      -e POSTGRES_PASSWORD=adminpw "postgres:${PG_VERSION:-16}-alpine" -c max_connections=60 >/dev/null
    for _ in $(seq 1 30); do docker exec arco-test-pg pg_isready -U postgres >/dev/null 2>&1 && exit 0; sleep 1; done
    echo "PostgreSQL did not become ready" >&2; exit 1 ;;
  down) docker rm -f arco-test-pg >/dev/null 2>&1 || true ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
