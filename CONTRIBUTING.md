# Contributing

## What you need

Docker, git and bash. No local Rust, PostgreSQL or PHP: the scripts run everything in containers, and the first run
downloads the images and the crates and builds, which takes several minutes. Run every command from the root of the
repository.

`scripts/dev` runs any command in a Rust toolchain container on the `arco-test` Docker network. The build and the crates
are kept in the Docker volumes `arco-proxy-target` and `arco-proxy-cargo-registry`.

## Before you send a change

```sh
scripts/dev cargo fmt --all -- --check      # no output; without "-- --check" it formats
scripts/dev cargo clippy --locked --workspace --all-targets -- -D warnings
scripts/dev cargo build --locked --workspace --all-targets
scripts/test-pg.sh up                       # throwaway PostgreSQL (PG_VERSION=14..18, default 16)
ARCO_TEST_REQUIRED=1 scripts/dev cargo test --locked --workspace      # unit and integration tests
```

Test suites run one at a time: they share one PostgreSQL. `scripts/test-pg.sh down` removes it when you are done; run it
also before `up` with another `PG_VERSION`.

**Without a PostgreSQL the integration tests skip themselves and still pass.** Set `ARCO_TEST_REQUIRED=1` whenever the run
is meant to prove something: a test that finds no PostgreSQL then fails instead. Without it, look for lines
`skipped: <test>: <reason>` in the output. A test that cannot run where it is prints such a line either way; the
comparison with PgBouncer, below, is one until PgBouncer is started.

## Every fix starts with a failing test

Write the test first, run it, and see it fail for the reason you are fixing. Then make the change and see it pass. A pull
request shows both.

## The isolation gate

The gate checks that a client never gets another tenant's connection or data. It takes a few minutes.

```sh
ARCO_TEST_REQUIRED=1 scripts/dev cargo test --locked -p arco-proxy --test isolation -- --ignored --nocapture
```

**Run it, alone, before committing any change to the pool, server, cancel or session code**
(`crates/arco-proxy-core/src/pool/`, `server/`, `cancel.rs`, `session/`), a change that only moves code included. It
needs the PostgreSQL of `scripts/test-pg.sh up`. CI runs it on every pull request. If it fails, find the cause; a change
that weakens the gate is not accepted.

It runs 400 clients of 4 tenants (100 each) on one PostgreSQL through pools of 3 server
connections under an `upstream_max` of 8, 200 iterations each: prepared selects (with the same text in every tenant,
and with a text that names the tenant), a transaction with an insert and a rollback, a plain query, a statement
prepared and closed on the spot, and, on a second raw-protocol session, a statement of the same client-side name in
every tenant with a tenant-specific text; plus, with 5 % probability each, an abrupt disconnect (idle inside a
transaction, while a statement runs, or between a Parse and its Sync), a cancel of a `pg_sleep`, and a
`SET application_name` of the client's own. With 2 % probability a further connection of the client freezes while it
holds a server connection: it stops reading a large result, or goes silent inside a transaction. The time limits for
both are 1 s here; the proxy must cut that connection, and the tenant's other clients must go on completing iterations
meanwhile. Every row is checked for `current_user`, `current_database()`, the
tenant's own `who` column or literal, and the client's own `application_name`. The first mismatch, a hang or any
error fails it, except a `57014` on the client's own cancelled `pg_sleep` and, on a connection that froze, the cut
itself. Afterwards no row of a rolled-back
transaction may remain. It also fails if PostgreSQL ever shows more than 8 tenant backends, or if fewer than 95 % of
the iterations succeed. It prints its seed; set
`ARCO_ISOLATION_SEED` to repeat the clients' decisions.

## The other suites

Start with `scripts/test-pg.sh up`: the tests and the comparison with PgBouncer need that PostgreSQL.

```sh
ARCO_TEST_REQUIRED=1 ARCO_RANDOM_ROUNDS=3000 scripts/dev cargo test --locked -p arco-proxy --test params -- random_transactions
ARCO_COST_MIB=16 scripts/dev cargo test --locked --release -p arco-proxy-core --test classifier_cost
php/run.sh 8.4                              # the PDO suite on PHP 8.4 (also 8.3, 8.5)
scripts/test-pgbouncer.sh up                # then the comparison with PgBouncer
ARCO_DIFFERENTIAL_REQUIRED=1 scripts/dev cargo test --locked -p arco-proxy --test differential -- --nocapture
scripts/test-pgbouncer.sh down
ARCO_RUST_IMAGE=rust:1.95-bookworm scripts/dev cargo check --locked --workspace --all-targets   # oldest supported Rust
docker run --rm -v "$PWD":/repo:ro -w /repo koalaman/shellcheck@sha256:c9a9cafadb136460fb5a362f6d111427486be1762adb3493d80a56a53c1cc00f scripts/* php/run.sh bench/*.sh
```

- **Longer runs.** `ARCO_RANDOM_ROUNDS=3000` makes the random transactions of `params.rs` run 3000 rounds instead of 400
  (about a minute), and `ARCO_COST_MIB=16` makes `classifier_cost.rs` read texts of 16 MiB instead of 2 (use
  `--release` with it).
- **TLS toward PostgreSQL.** With `ARCO_TEST_UPSTREAM_TLS=1` in the environment the tests, the gate and the PDO suite run
  with the proxy connected to PostgreSQL over TLS (`verify-full`, with a CA of the tests' own); without it the
  connection is plain.
- **The comparison with PgBouncer** (`differential.rs`) sends the same scripts through the proxy and through PgBouncer in
  transaction mode, and compares every message the clients get. The table `KNOWN` in it lists each difference with its
  reason; any other fails the test.
- **Random input.** `random_input.rs` puts 200,000 random and damaged inputs into each parser of untrusted bytes and is
  part of the workspace tests. The same parsers are targets for cargo-fuzz, see [`fuzz/README.md`](fuzz/README.md):
  `scripts/fuzz.sh <target>|all <seconds>`, for example `scripts/fuzz.sh statement 60`.

Supported are PostgreSQL 14 to 18, PHP 8.3 to 8.5 and Rust 1.95 or later. CI
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs formatting, Clippy, the build, the tests without
PostgreSQL, the long cost test, shellcheck, a release build for amd64, and the gate with the long random transactions on
PostgreSQL 16 and 18. It also runs the tests on PostgreSQL 14 to 18, the comparison with PgBouncer, the build with Rust
1.95, the tests and gate over TLS and the PDO suite; while the repository is private those run only when the workflow is
started by hand.

## The release build

```sh
scripts/release-build --check               # or: scripts/release-build --check amd64|arm64
```

It writes the static binary, its `.sha256` and `THIRD-PARTY-LICENSES` to `dist/` and loads the image
`arco-proxy:<version>`; `--check` then tests both. It pushes nothing. Without an architecture it builds this machine's;
the other one is emulated and slow. Do not run two at once, or one beside a test suite: it uses `arco-test-pg`.
The image names the commit it was built from, marked `-dirty` if there are changes that are not committed. `--release`
is `--check` for what will be published, and refuses to build from such a tree, or from one whose commit is unknown.

### A new dependency

The release build runs [`scripts/third-party-licenses`](scripts/third-party-licenses), which fails if a crate in the
binary has a licence that is not on its list of accepted ones (`accepted`, near the top of the script), or comes without
a licence file. An ordinary `cargo build` does not notice, so run the release build after you add or update a dependency.
Read a new licence before adding it to the list, and say so in the pull request. `THIRD-PARTY-LICENSES` is not kept in
git: `scripts/release-build` writes it anew, as `dist/THIRD-PARTY-LICENSES`.

## Trying it and measuring it

- [`examples/compose/`](examples/compose/compose.yaml): PostgreSQL and the proxy with Docker Compose; the commands are
  in the README under [Quick start](README.md#quick-start). If you change the configuration format, try it.
- `scripts/status-page.sh` (after `scripts/test-pg.sh up`) serves the status page with some load on it.
- [`bench/`](bench/README.md): the performance measurements. Numbers from a laptop are not results.

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org/) (`fix:`, `feat:`, `docs:`, ...). The pull request
template asks for the failing test and the gate's seed. Say in [`CHANGELOG.md`](CHANGELOG.md) what changes for whoever
runs the proxy.

No password, key, statement text or parameter value may appear in a log line, an error message, a metric, an admin
console row or an HTTP response, and no real one belongs in a test fixture.

## Reporting a defect

Open an issue in this repository with the **Defect** form, or the **Question** form if you are not sure it is one. Remove
passwords and other secrets from the configuration and the log lines first.

**Do not report a security defect in an issue**: see [SECURITY.md](SECURITY.md).
