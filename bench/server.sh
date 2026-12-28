#!/usr/bin/env bash
# The two poolers under test, on the machine whose <proxy-host> bench/run.sh is given: arco-proxy on port 6432 and
# PgBouncer on 6433, both in containers with the host's network, both with TLS toward clients and toward PostgreSQL.
# The proxy is the released one: the image that scripts/release-build loads, not a development build.
# Usage: bench/server.sh up|down
#
# Before `up`: `scripts/release-build` on this machine (or `docker load` of the image it made at the same commit), and
# these in the environment.
#   BENCH_PG_HOST, BENCH_PG_PASSWORD   the PostgreSQL, and the password of the role the benchmark uses (required)
#   BENCH_PG_PORT (5432), BENCH_PG_USER (bench), BENCH_PG_DATABASE (bench)
#   BENCH_POOL (20)                    server connections of each pooler
#   BENCH_UPSTREAM_TLS                 verify-full (default), require or disable: the proxy's toward PostgreSQL.
#                                      PgBouncer gets require, or verify-full if BENCH_CA_FILE is given
#   BENCH_CA_FILE                      CA bundle for PgBouncer (and added to the proxy's own, which has the RDS one)
#   BENCH_SCRAM_PASSWORD               also serve the two roles of the SCRAM iteration test (bench/README.md)
#   BENCH_NET (host)                   Docker network of the containers
#   BENCH_PROXY_IMAGE                  the proxy's image (arco-proxy:<version of Cargo.toml>)
#   BENCH_CPUSET                       CPUs both poolers are held to, as `docker run --cpuset-cpus`: 0 for one vCPU
# `down` removes every container whose name starts with arco-bench- on this machine, with its volumes.
#
# The passwords are passed to the containers by the name of their variable, so they are in no command line. `docker
# inspect` shows them to whoever may use Docker here until `down`. The configurations name them; PgBouncer's list of
# users, which has them, is in memory (tmpfs) in its container. The throwaway TLS key of the two poolers is in
# /dev/shm, where there is one, until `down`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
pgbouncer=edoburu/pgbouncer:v1.26.2-p0@sha256:001ba8507c02529935f25116d7ca678b95a1112c7b1d8b682f6d986b8c76f28c
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")"
proxy_image="${BENCH_PROXY_IMAGE:-arco-proxy:$version}"
net="${BENCH_NET:-host}"
if [ -d /dev/shm ]; then dir=/dev/shm/arco-bench-server; else dir="${TMPDIR:-/tmp}/arco-bench-server"; fi

down() {
  local ids id
  ids="$(docker ps -aq --filter 'name=^arco-bench-')"
  for id in $ids; do
    # A helper or a client that ends by itself meanwhile is gone already.
    docker rm -f -v "$id" >/dev/null 2>&1 || ! docker inspect "$id" >/dev/null 2>&1 ||
      { echo "cannot remove container $id" >&2; return 1; }
  done
  rm -rf "$dir"
}

case "${1:-}" in
  down) down; exit 0 ;;
  up) ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac

: "${BENCH_PG_HOST:?the PostgreSQL to pool}" "${BENCH_PG_PASSWORD:?the password of the benchmark role}"
export BENCH_PG_HOST BENCH_PG_PASSWORD
export BENCH_PG_PORT="${BENCH_PG_PORT:-5432}" BENCH_PG_USER="${BENCH_PG_USER:-bench}"
export BENCH_PG_DATABASE="${BENCH_PG_DATABASE:-bench}" BENCH_POOL="${BENCH_POOL:-20}"
tls="${BENCH_UPSTREAM_TLS:-verify-full}"
ca="${BENCH_CA_FILE:-}"
case "$tls" in
  verify-full) bouncer_tls=require; [ -z "$ca" ] || bouncer_tls=verify-full ;;
  require) bouncer_tls=require ;;
  disable) bouncer_tls=disable ;;
  *) echo "BENCH_UPSTREAM_TLS is verify-full, require or disable" >&2; exit 2 ;;
esac

image_id="$(docker image inspect --format '{{.Id}}' "$proxy_image" 2>/dev/null)" ||
  { echo "no image $proxy_image on this machine: scripts/release-build makes it" >&2; exit 1; }
revision="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$proxy_image")"
case "$revision" in
  '' | unknown | '<no value>')
    echo "image $proxy_image does not name the commit it was built from: build it with scripts/release-build" >&2
    exit 1 ;;
esac
commit="$(git -C "$root" describe --always --dirty 2>/dev/null || echo unknown)"
cpus=()
[ -z "${BENCH_CPUSET:-}" ] || cpus=(--cpuset-cpus "$BENCH_CPUSET")

down
# From here on, an `up` that does not finish leaves nothing behind.
up=0
trap '[ "$up" = 1 ] || down' EXIT
trap 'exit 130' HUP INT TERM
mkdir -m 700 "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 -subj /CN=arco-bench \
  -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
# Read by the user of each container; the directory keeps the other users of the machine out.
chmod 644 "$dir/key.pem" "$dir/cert.pem"
ca_mount=() ca_line=""
if [ -n "$ca" ]; then
  cp "$ca" "$dir/ca.pem" && chmod 644 "$dir/ca.pem"
  ca_mount=(-v "$dir/ca.pem:/certs/ca.pem:ro")
  [ "$tls" != verify-full ] || ca_line='ca_file = "/certs/ca.pem"'
fi

# Only what bench/run.sh needs differs from the defaults: in particular startup_timeout, max_clients and
# max_unauthenticated are left alone, so that the burst and the idle clients meet the proxy as it comes.
{
  cat <<TOML
[node]
listen = "0.0.0.0:6432"

[node.tls]
cert_file = "/certs/cert.pem"
key_file = "/certs/key.pem"

[http]
listen = "127.0.0.1:9187"

[upstreams.main]
host = "$BENCH_PG_HOST"
port = $BENCH_PG_PORT
upstream_max = $((BENCH_POOL + 4))
tls = "$tls"
$ca_line
TOML
  pool() {
    printf '\n[[pools]]\nupstream = "main"\ndatabase = "%s"\nuser = "%s"\npassword = { env = "%s" }\npool_size = %s\n' \
      "$BENCH_PG_DATABASE" "$1" "$2" "$3"
  }
  pool "$BENCH_PG_USER" BENCH_PG_PASSWORD "$BENCH_POOL"
  if [ -n "${BENCH_SCRAM_PASSWORD:-}" ]; then
    pool bench_scram_4096 BENCH_SCRAM_PASSWORD 2
    pool bench_scram_max BENCH_SCRAM_PASSWORD 2
  fi
} >"$dir/arco-proxy.toml"
# The image runs as its own user (65532), whatever the umask here.
chmod 644 "$dir/arco-proxy.toml"

# The image is started as it comes: its own user, entry point and path of the configuration.
docker run -d --name arco-bench-proxy --network "$net" --ulimit nofile=65536:65536 ${cpus[@]+"${cpus[@]}"} \
  --label arco_bench_commit="$commit" -e BENCH_PG_PASSWORD -e BENCH_SCRAM_PASSWORD \
  -v "$dir/arco-proxy.toml:/etc/arco-proxy/arco-proxy.toml:ro" -v "$dir/cert.pem:/certs/cert.pem:ro" \
  -v "$dir/key.pem:/certs/key.pem:ro" ${ca_mount[@]+"${ca_mount[@]}"} \
  "$proxy_image" >/dev/null

# One address for both, whatever the network: with another than the host's, PgBouncer shares the proxy's.
bouncer_net="$net"
[ "$net" = host ] || bouncer_net=container:arco-bench-proxy
# The settings that have a counterpart in the proxy have its values. The script is in single quotes on purpose: it is
# expanded in the container.
# shellcheck disable=SC2016
docker run -d --name arco-bench-pgbouncer --network "$bouncer_net" --ulimit nofile=65536:65536 ${cpus[@]+"${cpus[@]}"} \
  --tmpfs /bench:mode=1777 \
  -e BENCH_PG_HOST -e BENCH_PG_PORT -e BENCH_PG_USER -e BENCH_PG_PASSWORD -e BENCH_PG_DATABASE -e BENCH_POOL \
  -e BOUNCER_TLS="$bouncer_tls" \
  -v "$dir/cert.pem:/certs/cert.pem:ro" -v "$dir/key.pem:/certs/key.pem:ro" ${ca_mount[@]+"${ca_mount[@]}"} \
  --entrypoint sh "$pgbouncer" -c '
    set -e; umask 077; cd /bench
    quoted() { printf %s "$1" | sed "s/\"/\"\"/g"; }
    printf "\"%s\" \"%s\"\n" "$(quoted "$BENCH_PG_USER")" "$(quoted "$BENCH_PG_PASSWORD")" >users.txt
    cat >pgbouncer.ini <<INI
[databases]
$BENCH_PG_DATABASE = host=$BENCH_PG_HOST port=$BENCH_PG_PORT

[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6433
unix_socket_dir =
auth_type = scram-sha-256
auth_file = /bench/users.txt
pool_mode = transaction
default_pool_size = $BENCH_POOL
max_client_conn = 10000
max_prepared_statements = 200
query_wait_timeout = 30
server_idle_timeout = 60
server_lifetime = 3600
client_tls_sslmode = allow
client_tls_cert_file = /certs/cert.pem
client_tls_key_file = /certs/key.pem
server_tls_sslmode = $BOUNCER_TLS
INI
    [ ! -f /certs/ca.pem ] || echo "server_tls_ca_file = /certs/ca.pem" >>pgbouncer.ini
    exec pgbouncer /bench/pgbouncer.ini' >/dev/null

for c in arco-bench-proxy:'"event":"listening"' arco-bench-pgbouncer:'process up'; do
  name="${c%%:*}" ready=0
  for _ in $(seq 1 60); do
    # Not `grep -q`: it would leave `docker logs` with a broken pipe.
    if docker logs "$name" 2>&1 | grep -F "${c#*:}" >/dev/null; then ready=1; break; fi
    sleep 0.5
  done
  [ "$ready" = 1 ] || { docker logs "$name" >&2; echo "$name did not start" >&2; exit 1; }
done
echo "arco-proxy on port 6432, PgBouncer on port 6433, in front of $BENCH_PG_HOST:$BENCH_PG_PORT"
echo "commit of the image $revision"
echo "commit of the harness checkout $commit"
echo "image ID (local, not a registry digest) $image_id: $proxy_image"
up=1
