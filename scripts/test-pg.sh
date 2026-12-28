#!/usr/bin/env bash
# Start or stop the throwaway PostgreSQL servers the integration tests use.
# Usage: scripts/test-pg.sh up|down      PG_VERSION=14..18 (default 16)
# arco-test-pg (no TLS) is reachable as arco-test-pg:5432 on the arco-test Docker network (see scripts/dev) and on
# 127.0.0.1:55432. arco-test-pg-tls has TLS with a private CA (SAN arco-test-pg-tls); its CA certificate is written to
# .test-certs/ca.crt (git-ignored, generated on every `up`).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
img="postgres:${PG_VERSION:-16}-alpine"
case "${1:-}" in
  up)
    docker network inspect arco-test >/dev/null 2>&1 || docker network create arco-test >/dev/null
    docker rm -f -v arco-test-pg arco-test-pg-tls >/dev/null 2>&1 || true
    # POSTGRES_HOST_AUTH_METHOD=md5 lets roles with SCRAM or MD5 verifiers log in with the method their verifier has.
    docker run -d --name arco-test-pg --network arco-test -p 127.0.0.1:55432:5432 \
      -e POSTGRES_PASSWORD=adminpw -e POSTGRES_HOST_AUTH_METHOD=md5 "$img" -c max_connections=60 >/dev/null

    certs="$root/.test-certs"
    rm -rf "$certs" && mkdir -p "$certs"
    # A private CA and a server certificate for arco-test-pg-tls, made with the openssl of the dev image.
    docker run --rm -v "$certs":/certs --entrypoint sh "${ARCO_RUST_IMAGE:-rust:1-bookworm}" -c '
      set -e; cd /certs
      openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=arco-test-ca" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
      openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=arco-test-pg-tls" 2>/dev/null
      printf "subjectAltName=DNS:arco-test-pg-tls\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" > ext.cnf
      openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 30 -extfile ext.cnf 2>/dev/null
      rm -f ca.key server.csr ext.cnf ca.srl; chmod 644 ca.crt server.crt server.key'
    docker run -d --name arco-test-pg-tls --network arco-test -v "$certs":/certs:ro \
      -e POSTGRES_PASSWORD=adminpw -e POSTGRES_HOST_AUTH_METHOD=md5 --entrypoint sh "$img" -c '
      install -m 600 -o postgres -g postgres /certs/server.key /tmp/server.key
      install -m 644 -o postgres -g postgres /certs/server.crt /tmp/server.crt
      exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key \
        -c max_connections=60' >/dev/null

    for c in arco-test-pg arco-test-pg-tls; do
      ok=0
      for _ in $(seq 1 30); do
        if docker exec "$c" pg_isready -U postgres >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
      done
      [ "$ok" = 1 ] || { echo "$c did not become ready" >&2; exit 1; }
    done ;;
  down)
    docker rm -f -v arco-test-pg arco-test-pg-tls >/dev/null 2>&1 || true
    rm -rf "$root/.test-certs" ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
