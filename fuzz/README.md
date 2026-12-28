# Fuzzing

A [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) target for each parser of untrusted input. They call the same
functions as `crates/arco-proxy-core/tests/random_input.rs` (`tests/entry/mod.rs`), which CI runs; these are run by hand
and look further, because libFuzzer follows which code an input reaches.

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
not kept. From the root of the repository, with nothing installed on the host (`scripts/dev` makes the image):

```sh
scripts/dev true
docker run --rm -it --name arco-fuzz -v "$PWD":/repo:ro -v "$PWD/fuzz/corpus":/src/fuzz/corpus \
  -v "$PWD/fuzz/artifacts":/src/fuzz/artifacts arco-proxy-dev bash
# In the container:
rustup toolchain install nightly --profile minimal && cargo +nightly install cargo-fuzz --locked
cp -r /repo/crates /repo/Cargo.toml /repo/Cargo.lock /src/ && cp -r /repo/fuzz/Cargo.toml /repo/fuzz/fuzz_targets /src/fuzz/
cd /src
cargo +nightly fuzz run statement -- -max_total_time=60 -timeout=5 -rss_limit_mb=1024
```

An input that fails is written to `fuzz/artifacts/<target>/`; `cargo +nightly fuzz run <target> <file>` repeats it. Once it
is understood, add it to the unit tests of the parser.
