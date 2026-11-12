check: dashboard-check
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --package waymark-core --package waymark-edge --package waymark-devkit --all-targets --features development --locked -- -D warnings
    cargo test --workspace --locked
    just test-go

test-go:
    WAYMARK_GO_TEST=1 cargo check --package cloudflared-sys --locked

test: dashboard-build
    cargo test --workspace --locked

fmt:
    cargo fmt --all
    pnpm --dir dashboard format

dashboard-build:
    pnpm --dir dashboard build

dashboard-check:
    pnpm --dir dashboard format:check
    pnpm --dir dashboard check
    pnpm --dir dashboard build

dashboard-test: dashboard-build
    pnpm --dir dashboard test

# Live-reloading dashboard on an in-memory backend with seeded accounts.
dashboard-dev:
    #!/usr/bin/env bash
    set -euo pipefail
    pnpm --dir dashboard generate
    cargo build --package waymark-management --example dashboard_dev --locked
    trap 'kill 0' EXIT
    cargo run --quiet --package waymark-management --example dashboard_dev --locked &
    pnpm --dir dashboard dev

core-build: dashboard-build
    cargo build --package waymark-core --bin core --features development --locked

# State lives in target/waymark/<program> with the development feature.
core-start: core-build
    cargo run --package waymark-core --bin core --features development --locked -- start

edge *args:
    cargo run --package waymark-edge --bin edge --features development --locked -- {{args}}

devkit *args:
    cargo run --package waymark-devkit --bin devkit --features development --locked -- {{args}}

# Install Devkit and the programs `devkit start` runs, with state in $XDG_DATA_HOME/waymark or ~/.local/share/waymark.
devkit-install state_dir="":
    cargo install --path crates/devkit --locked
    state='{{state_dir}}'; crates/devkit/programs/install.sh "${state:-${XDG_DATA_HOME:-$HOME/.local/share}/waymark}/programs" target/devkit-programs

# Install the programs `just devkit start` runs into target/waymark/devkit.
devkit-programs:
    crates/devkit/programs/install.sh target/waymark/devkit/programs target/devkit-programs

image-build:
    docker build --target core --tag waymark-core:local .
    docker build --target edge --tag waymark-edge:local .

# Cross-compiled linux/amd64 and linux/arm64 images; pass e.g. `--push` or `--output ...`.
image-build-multiarch *args:
    docker buildx build --platform linux/amd64,linux/arm64 --target core --tag waymark-core:local {{args}} .
    docker buildx build --platform linux/amd64,linux/arm64 --target edge --tag waymark-edge:local {{args}} .

