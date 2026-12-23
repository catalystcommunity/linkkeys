# Build context must be the repo root (for workspace deps)
#
# Multi-platform: build with `--opt platform=linux/amd64,linux/arm64`. The
# compiler runs on the build platform and cross-compiles for the target. Only
# the `RUN` steps of the runtime stage run under emulation for arm64.
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder

ARG TARGETARCH
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) packages="" ;; \
      arm64) packages="gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends cmake $packages; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY demoappsite/ demoappsite/

RUN --mount=type=cache,id=linkkeys-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=demoappsite-target-${TARGETARCH},target=/build/target,sharing=locked \
    set -eux; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu ;; \
      arm64) triple=aarch64-unknown-linux-gnu; \
             export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
                    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
                    CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
                    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar ;; \
    esac; \
    rustup target add "$triple"; \
    cargo build --release --locked --bin demoappsite --target "$triple"; \
    mkdir -p /out; \
    cp "target/$triple/release/demoappsite" /out/demoappsite

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd -r -u 2000 -m demoapp

COPY --from=builder /out/demoappsite /usr/local/bin/demoappsite

USER demoapp
EXPOSE 9090

CMD ["demoappsite"]
