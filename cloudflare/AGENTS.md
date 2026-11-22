# Cloudflare crates

`cloudflared` is Cloudflare's tunnel connector, embedded here to carry HTTP(S) traffic to a local service.

- `cloudflare-api` provides high-level DNS and tunnel management operations.
- `cloudflared` provides the safe Rust interface to the embedded connector.
- `cloudflared-sys` builds the Go connector and generates its unsafe Rust FFI bindings.
