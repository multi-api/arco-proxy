#!/usr/bin/env bash
# Run the fuzz targets of fuzz/ in Docker. Usage: scripts/fuzz.sh <target>|all <seconds>
# <seconds> is how long each target runs. The corpus is kept in fuzz/corpus/<target>; an input that fails is written to
# fuzz/artifacts/<target>/. Exits non-zero if a target fails, after naming the input; with `all`, the others still run.
# Needs only Docker. The crate registry and the build are kept in the volumes arco-fuzz-cargo-registry and
# arco-fuzz-target. CARGO_BUILD_JOBS is passed on.
# One run at a time: two share those volumes, also from two checkouts, and one could run what the other has built.
set -euo pipefail

# rust:1-bookworm, for amd64 and arm64. It has rustup, which adds the nightly compiler of a fixed date.
base=rust@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
nightly='nightly-2026-12-01'
cargo_fuzz=0.13.2
image=arco-fuzz

usage() {
  echo "usage: $0 <target>|all <seconds>" >&2
  exit 2
}

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# The targets are the files of fuzz/fuzz_targets. The workflow names them one by one, so that each has a job of its own.
targets=()
for file in fuzz/fuzz_targets/*.rs; do
  name="${file##*/}"
  targets+=("${name%.rs}")
done
files="$(printf '%s\n' "${targets[@]}" | LC_ALL=C sort)"
matrix="$(sed -n 's/^ *target: \[\(.*\)\]$/\1/p' .github/workflows/fuzz.yml | tr -d ' ' | tr ',' '\n' | LC_ALL=C sort)"
if [ "$files" != "$matrix" ]; then
  echo "the matrix of .github/workflows/fuzz.yml and the files of fuzz/fuzz_targets differ:" >&2
  diff <(echo "$matrix") <(echo "$files") >&2 || true
  exit 1
fi

[ "$#" = 2 ] || usage
[[ "$2" =~ ^[1-9][0-9]*$ ]] || usage
seconds="$2"
if [ "$1" != all ]; then
  grep -qxF -- "$1" <<<"$files" || { echo "no target '$1'; there are: ${targets[*]}" >&2; exit 2; }
  targets=("$1")
fi

container="arco-fuzz-$$"
cleanup() {
  local status=$?
  trap '' HUP INT TERM
  docker rm -f -v "$container" >/dev/null 2>&1 || true
  # Stopped before it could give its files back (see below).
  if [ "$status" -gt 128 ]; then
    docker run --rm --pull never -v "$root/fuzz/corpus":/out/corpus -v "$root/fuzz/artifacts":/out/artifacts \
      "$image" chown -R "$(id -u):$(id -g)" /out/corpus /out/artifacts >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Quick once it has been built: every layer is cached.
docker build -q -t "$image" - >/dev/null <<EOF_DOCKERFILE
FROM $base
RUN rustup toolchain install $nightly --profile minimal \\
 && cargo +$nightly install cargo-fuzz --version $cargo_fuzz --locked \\
 && rm -rf /usr/local/cargo/registry
EOF_DOCKERFILE

mkdir -p fuzz/corpus fuzz/artifacts

# What runs in the container. The repository is read-only there, and cargo writes beside what it builds, so the sources
# are copied. The copy of Cargo.lock keeps the dependencies at the versions the program is built with.
IFS= read -r -d '' inside <<'EOF_INSIDE' || true
set -euo pipefail
mkdir -p /work/fuzz
cp -r /repo/crates /repo/Cargo.toml /work/
cp -r /repo/fuzz/Cargo.toml /repo/fuzz/fuzz_targets /work/fuzz/
cp /repo/Cargo.lock /work/fuzz/
ln -s /out/corpus /work/fuzz/corpus
ln -s /out/artifacts /work/fuzz/artifacts
cd /work
# Files made here belong to root; they are given back to whoever ran the script.
trap 'chown -R "$OWNER" /out/corpus /out/artifacts' EXIT
seconds="$1"
shift
for target in "$@"; do
  cargo "+$NIGHTLY" fuzz build "$target"
done
failed=() said=()
failure() { said+=("$1"); echo "$1" >&2; }
for target in "$@"; do
  echo "=== $target, $seconds s"
  status=0
  cargo "+$NIGHTLY" fuzz run "$target" -- -max_total_time="$seconds" -timeout=5 -rss_limit_mb=1024 2>&1 |
    tee /tmp/run.log || status=$?
  [ "$status" != 0 ] || continue
  failed+=("$target")
  # libFuzzer names the file it wrote. A slow unit is written too, but is no failure.
  input="$(sed -n "s|.*Test unit written to /work/fuzz/artifacts/||p" /tmp/run.log | grep -v '/slow-unit-' || true)"
  if [ -n "$input" ]; then
    while read -r path; do
      failure "FAILED $target, the input is $HOST_ROOT/fuzz/artifacts/$path"
    done <<<"$input"
  else
    failure "FAILED $target with status $status and wrote no input"
  fi
done
if [ "${#failed[@]}" != 0 ]; then
  # Again, as with several targets the lines above are far up by now.
  [ "$#" = 1 ] || printf '%s\n' "${said[@]}" >&2
  echo "failed: ${failed[*]}" >&2
  exit 1
fi
EOF_INSIDE

# In the background, so that a signal is handled at once and not when the run ends.
docker run --rm --init --name "$container" \
  -v "$root":/repo:ro \
  -v "$root/fuzz/corpus":/out/corpus \
  -v "$root/fuzz/artifacts":/out/artifacts \
  -v arco-fuzz-cargo-registry:/usr/local/cargo/registry \
  -v arco-fuzz-target:/work/fuzz/target \
  -e CARGO_TERM_COLOR=never -e CARGO_BUILD_JOBS \
  -e NIGHTLY="$nightly" -e HOST_ROOT="$root" -e OWNER="$(id -u):$(id -g)" \
  "$image" bash -c "$inside" fuzz "$seconds" "${targets[@]}" &
wait "$!"
