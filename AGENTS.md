## Spec

The high-level contract is the user-approved Waymark specification: ./spec.md

- When conflict with spec, follow spec.
- When ambiguous, ask user.
- For detail, it goes to code comment and docblock.

### Technical writing

- keep common sense out of writing.
- Use few word and technical term on spec.md:
  - waymark is a centralized distributed system: few word hint the reader that we don't solve "Byzantine Generals Problem".
  - don't write exact step of how to do token rotation, just write token rotation.

## Stack

Use cargo and just for Rust work. Use pnpm, Volta, and `npx sv create` when adding the frontend.

Define third-party Rust dependency versions in `[workspace.dependencies]` and inherit them with `workspace = true` in member crates. Enable features in the consuming crate; keep test-only features in `[dev-dependencies]`.

Use go to interact with cloudflare tunnel.

## Temporary files and caches

Do not use /tmp. It is tmpfs and consumes real memory; this system has no disk swap.
Build scripts place generated files, build caches and scratch files under Cargo's OUT_DIR, within ./target by default.

## Guideline

- Name struct/variable/anything properly, if a term is not defined on hackMD, please tell user and discuss the missing piece.
