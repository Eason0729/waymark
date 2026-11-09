# syntax=docker/dockerfile:1
FROM golang:1.27.3-bookworm AS go
FROM node:24.18.0-bookworm AS node
FROM rust:1.97.1-bookworm AS build

COPY --from=go /usr/local/go /usr/local/go
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
WORKDIR /build
RUN mkdir -p /build/target/scratch
ENV PATH="/usr/local/go/bin:${PATH}" \
    TMPDIR=/build/target/scratch \
    CARGO_BUILD_JOBS=2 \
    RUSTUP_TOOLCHAIN=1.97.1 \
    PROTOC_INCLUDE=/usr/include \
    GOMAXPROCS=2 \
    GOFLAGS=-p=2 \
    GOMODCACHE=/build/target/go-modules
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates clang libclang-dev protobuf-compiler libprotobuf-dev pkg-config patch \
    && rm -rf /var/lib/apt/lists/* \
    && ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && npm install -g pnpm@11.1.2
COPY . .
RUN --mount=type=cache,target=/build/target,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    mkdir -p /build/target/scratch \
    && pnpm config set store-dir /build/target/pnpm-store \
    && pnpm --dir dashboard install --frozen-lockfile \
    && pnpm --dir dashboard build \
    && cargo build --release --locked --package waymark-core --bin core \
    && cp /build/target/release/core /build/core

FROM debian:bookworm-slim
ENV WAYMARK_STATE_DIR=/var/lib/waymark TMPDIR=/var/lib/waymark/scratch
RUN mkdir -p /var/lib/waymark/scratch && chmod 700 /var/lib/waymark /var/lib/waymark/scratch \
    && apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/core /usr/local/bin/core
ENTRYPOINT ["/usr/local/bin/core"]
CMD ["start"]
