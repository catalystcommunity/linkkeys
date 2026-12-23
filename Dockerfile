# LinkKeys server Dockerfile
# Build context: repo root (workspace needed for liblinkkeys)
#
# Multi-platform: build with `--opt platform=linux/amd64,linux/arm64`. The
# compiler runs on the build platform and cross-compiles for the target, so no
# Rust code runs under emulation. Only the `RUN` steps of the runtime stage run
# under emulation for arm64.
#
# Stages:
# - `artifacts`: the release binary only, for the release tarballs
#   (`--opt target=artifacts --output type=local,dest=...`).
# - the last stage: the server image.

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder

ARG TARGETARCH
# The cross toolchain and the target libraries of libpq and SQLite. For an
# amd64 target on an amd64 builder this installs the native packages only.
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) packages="libpq-dev libsqlite3-dev" ;; \
      arm64) dpkg --add-architecture arm64; \
             packages="gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross libpq-dev:arm64 libsqlite3-dev:arm64" ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends pkg-config cmake $packages; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY demoappsite/ demoappsite/
COPY csil/ csil/
COPY migrations/ migrations/

# The cargo registry and the target directory are BuildKit cache mounts: a
# later build compiles only what changed. One target directory per target
# architecture. The binary is copied out of the cache mount to /out.
RUN --mount=type=cache,id=linkkeys-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=linkkeys-target-${TARGETARCH},target=/build/target,sharing=locked \
    set -eux; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu ;; \
      arm64) triple=aarch64-unknown-linux-gnu; \
             export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
                    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
                    CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
                    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
                    PKG_CONFIG_ALLOW_CROSS=1 \
                    PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig \
                    PQ_LIB_DIR=/usr/lib/aarch64-linux-gnu ;; \
    esac; \
    rustup target add "$triple"; \
    cargo build --release --locked --bin linkkeys --target "$triple"; \
    mkdir -p /out; \
    cp "target/$triple/release/linkkeys" /out/linkkeys

FROM scratch AS artifacts
COPY --from=builder /out/linkkeys /linkkeys

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libpq5 libsqlite3-0 && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -r -u 2000 -m linkkeys
RUN mkdir -p /data && chown linkkeys:linkkeys /data

COPY --from=builder /out/linkkeys /usr/local/bin/linkkeys

USER linkkeys
# HTTPS + LinkKeys TCP protocol port. These match the Helm chart defaults
# (server.httpsPort / server.tcpPort); both are configurable via env
# (HTTPS_PORT / TCP_PORT). EXPOSE is informational only. (deploy-03)
EXPOSE 8443 9000

CMD ["linkkeys", "serve"]
