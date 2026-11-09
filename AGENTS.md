## HackMD

The contract is the user-approved Waymark specification in the HackMD book (https://hackmd.io/c/HkpDEwspGl).

Use 6.1-Terra/Haiku-5.5 subagent to explore/read HackMD with HackMD MCP.
Direct read/write HackMD only when user request edit.

## Stack

Use cargo and just for Rust work. Use pnpm, Volta, and `npx sv create` when adding the frontend.

Define third-party Rust dependency versions in `[workspace.dependencies]` and inherit them with `workspace = true` in member crates. Enable features in the consuming crate; keep test-only features in `[dev-dependencies]`.

Use go to interact with cloudflare tunnel.

## Temporary files and caches

Do not use /tmp. It is tmpfs and consumes real memory; this system has no disk swap.
Build scripts place generated files, build caches and scratch files under Cargo's OUT_DIR, within ./target by default.

## Guideline

- Name struct/variable/anything properly, if a term is not defined on hackMD, please tell user and discuss the missing piece.
