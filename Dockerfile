# The published binary and image. scripts/release-build builds both.

# rust:1.100.1-alpine3.25, for amd64 and arm64. Its C library is musl, which Rust links statically.
FROM rust@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
# A member of the workspace names it, so cargo wants it there.
COPY bench/burst.rs bench/
RUN cargo build --locked --release -p arco-proxy
COPY scripts/third-party-licenses scripts/
RUN scripts/third-party-licenses >THIRD-PARTY-LICENSES

# Only what is exported.
FROM scratch AS binary
COPY --from=build /src/target/release/arco-proxy /src/THIRD-PARTY-LICENSES /

# The certificates for Amazon RDS are in the binary. Any other CA is mounted, as the configuration is.
FROM scratch AS runtime
COPY --from=binary /arco-proxy /THIRD-PARTY-LICENSES /
COPY LICENSE NOTICE /
# The commit the image was built from, which scripts/release-build passes. A build without it, such as that of
# examples/compose, says unknown. It is in this stage only, so that it changes nothing of the compilation.
ARG REVISION=unknown
LABEL org.opencontainers.image.revision="$REVISION"
# The version in Cargo.toml, passed by scripts/release-build as well.
ARG VERSION=unknown
LABEL org.opencontainers.image.version="$VERSION"
USER 65532:65532
ENTRYPOINT ["/arco-proxy"]
CMD ["--config", "/etc/arco-proxy/arco-proxy.toml"]
