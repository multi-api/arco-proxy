<!-- A security defect is not fixed in a public pull request: see SECURITY.md. -->

## What changes

## The failing test

The test that fails without the change, how to run it, and what it printed before the change:

```text

```

## Isolation gate

Needed for a change to the pool, server, cancel or session code (CONTRIBUTING.md says which files).

- [ ] Passed. Seed:
- [ ] Not needed, because:

## Checks

- [ ] `cargo fmt` and `cargo clippy` are clean, and the tests pass with `ARCO_TEST_REQUIRED=1`.
- [ ] A new or updated dependency: `scripts/release-build` passes.
- [ ] `CHANGELOG.md` says what changes for whoever runs the proxy, if anything does.
