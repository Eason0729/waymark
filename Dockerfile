# syntax=docker/dockerfile:1
# Targets: `core` and `edge`. Both keep their state in /data.
# Builds run on the build host and cross-compile for linux/amd64 and linux/arm64.
FROM --platform=$BUILDPLATFORM golang:1.27.3-bookworm AS go
FROM --platform=$BUILDPLATFORM node:24.18.0-bookworm AS node

FROM --platform=$BUILDPLATFORM rust:1.97.1-bookworm AS build
ARG BUILDARCH
ARG TARGETARCH
# The Rust target triple is in /rust-target; a foreign target gets a GNU cross toolchain.
RUN case "$TARGETARCH" in \
        amd64) rust_target=x86_64-unknown-linux-gnu cross=x86-64 libc=amd64 ;; \
        arm64) rust_target=aarch64-unknown-linux-gnu cross=aarch64 libc=arm64 ;; \
        *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && if [ "$TARGETARCH" = "$BUILDARCH" ]; then toolchain=; \
       else toolchain="gcc-$cross-linux-gnu libc6-dev-$libc-cross"; fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates clang cmake libclang-dev protobuf-compiler libprotobuf-dev pkg-config patch $toolchain \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add --toolchain 1.97.1 "$rust_target" \
    && echo "$rust_target" > /rust-target
COPY --from=go /usr/local/go /usr/local/go
WORKDIR /build
# TMPDIR lives in the target cache, so each build step creates it first.
ENV PATH="/usr/local/go/bin:${PATH}" \
    TMPDIR=/build/target/scratch \
    CARGO_BUILD_JOBS=2 \
    RUSTUP_TOOLCHAIN=1.97.1 \
    PROTOC_INCLUDE=/usr/include \
    GOMAXPROCS=2 \
    GOFLAGS=-p=2 \
    GOMODCACHE=/build/target/go-modules \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
COPY . .

# The dashboard build exports its OpenAPI schema with Cargo, so it runs here.
FROM build AS core-build
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && npm install -g pnpm@11.1.2
RUN --mount=type=cache,target=/build/target,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    mkdir -p /build/target/scratch \
    && pnpm config set store-dir /build/target/pnpm-store \
    && pnpm --dir dashboard install --frozen-lockfile \
    && pnpm --dir dashboard build \
    && cargo build --release --locked --target "$(cat /rust-target)" \
        --bin core \
    && cp "/build/target/$(cat /rust-target)/release/core" /build/core \
    && cp -r /build/target/dashboard/dist /build/dashboard-dist

FROM build AS edge-build
RUN --mount=type=cache,target=/build/target,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    mkdir -p /build/target/scratch \
    && cargo build --release --locked --target "$(cat /rust-target)" \
        --bin edge \
    && cp "/build/target/$(cat /rust-target)/release/edge" /build/edge

FROM debian:bookworm-slim AS runtime
ENV WAYMARK_STATE_DIR=/data
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -m 700 /data

FROM runtime AS edge
COPY --from=edge-build /build/edge /usr/local/bin/edge
ENTRYPOINT ["/usr/local/bin/edge"]
CMD ["start"]

FROM runtime AS core
ENV WAYMARK_DASHBOARD_DIR=/usr/share/waymark/dashboard
COPY --from=core-build /build/dashboard-dist /usr/share/waymark/dashboard
COPY --from=core-build /build/core /usr/local/bin/core
ENTRYPOINT ["/usr/local/bin/core"]
CMD ["start"]
