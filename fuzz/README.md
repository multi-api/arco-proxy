# Fuzzing

A [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) target for each parser of untrusted input. They call the same
functions as `crates/arco-proxy-core/tests/random_input.rs` (`tests/entry/mod.rs`), which CI runs; these look further,
because libFuzzer follows which code an input reaches.

| Target | Input |
|---|---|
| `client_messages` | messages of a client after login |
| `server_messages` | messages of a server |
| `startup` | the first packet of a client |
| `scram_server` | `client-first`, a NUL, `client-final` (`@`: the server's nonce) |
| `scram_client` | `server-first` (`@`: the client's nonce), a NUL, `server-final` |
| `statement` | the text of a statement |
| `console` | a command of the admin console |
| `http` | the head of an HTTP request |

They need a nightly compiler, so this directory is no member of the workspace and has a `Cargo.lock` of its own, which is
not kept. With Docker and nothing else installed:

```sh
scripts/fuzz.sh statement 60   # one target, for 60 seconds
scripts/fuzz.sh all 60         # every target in turn, 60 seconds each
```

The script makes an image with a nightly compiler and cargo-fuzz, both of a fixed version, and builds with the versions
in the root `Cargo.lock`; what only fuzzing needs has its version in `Cargo.toml`. Do not start two runs at once. It
runs each target with `-timeout=5 -rss_limit_mb=1024`. What is worth keeping stays in `fuzz/corpus/<target>` (not in
git) and the next run starts from it. The build and the crates are kept in the Docker volumes `arco-fuzz-target` and
`arco-fuzz-cargo-registry`; `docker volume rm` them to start afresh.

An input that fails is written to `fuzz/artifacts/<target>/`, and the script names it and exits non-zero. To repeat it,
copy it into `fuzz/corpus/<target>/` and run the target again: the corpus is run first. Once it is understood, add it to
the unit tests of the parser and take it out of the corpus if it was only copied there to repeat it.

`.github/workflows/fuzz.yml` runs every target for ten minutes once a week, and when started by hand. A new target is
also named in its matrix and in `Cargo.toml`; the script fails while the matrix and `fuzz_targets/` differ.
