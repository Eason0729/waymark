check: dashboard-build
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo test --workspace --locked
    just test-go
    just dashboard-check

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

core-build: dashboard-build
    cargo build --package waymark-core --bin core --locked

core-start: core-build
    cargo run --package waymark-core --bin core --locked -- start

image-build:
    docker build --tag waymark-core:local .

