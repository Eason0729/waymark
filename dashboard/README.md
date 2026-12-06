# Waymark dashboard

Install dependencies with `pnpm --dir dashboard install --frozen-lockfile` using the Node version pinned by Volta.

- `just dashboard-build`: generate the OpenAPI contract and TypeScript client types, then build the static SPA.
- `just dashboard-check`: format, type, and production-build checks.
- `just dashboard-test`: build and run Chromium against Core's real HTTP handlers.

For browser tests, install Chromium once:

```sh
PLAYWRIGHT_BROWSERS_PATH="$PWD/target/dashboard/browsers" TMPDIR="$PWD/target/dashboard/scratch" pnpm --dir dashboard exec playwright install chromium
```

Create `target/dashboard/scratch` first. Tests use a disposable in-memory Core on loopback port 18747; credentials, screenshots, reports, and generated files stay under `target/dashboard/`.

Core serves `target/dashboard/dist` (`WAYMARK_DASHBOARD_DIR` in the image) through `http::frontend_from_directory`, with the build's precompressed `.br` and `.gz` files, alongside its API router. Pages use same-origin `/web` requests. API types come from the Rust handler payloads through `http::openapi`; generated TypeScript is not checked in.

`/users` lets administrators enroll and delete users, manage access, reset passwords or MFA, and revoke sessions. `/account` provides personal password, authenticator, recovery-code, and session controls. Sensitive forms keep credentials only in memory.

`/mcp` shows the OAuth client identity and the route's label before approval. `/access` lists and revokes OAuth approvals; administrators can manage all users’ approvals.

SvelteKit requires TypeScript 6. The OpenAPI generator's peer range still lists TypeScript 5; `pnpm-workspace.yaml` permits 6 for that package, verified by generation and type checks.
