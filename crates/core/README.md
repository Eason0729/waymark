# Core

Core serves the dashboard, Interconnect API and Docker services through its assigned Cloudflare tunnel. The embedded connector forwards HTTP to a private Unix socket. Core opens no TCP listener, and Compose publishes no ports.

## Docker Compose

Build the image from the project root:

```sh
just image-build
cp .env.example .env
```

Fill the four required values in `.env`. The Cloudflare API token needs tunnel management for the account and DNS record management for the zone. The management hostname defaults to `dashboard.<zone>`.

```sh
docker compose up -d
docker compose logs -f core
```

On first initialization, the logs contain the generated administrator password. Open the dashboard URL printed during startup. SQLite persists in the `core-state` volume. Without `WAYMARK_ENCRYPTION_KEY`, Core creates `encryption.key` in the state directory before the first database; a copy of the volume then includes the key to its secrets. Core refuses to start when the database exists but the key file is missing.

Compose uses host networking so Core can reach the Docker backends it discovers, including applications using host networking. Management traffic enters through the tunnel and Unix socket. Docker observation failures suspend local services and retry while the dashboard remains available.

For deployment on another machine, push the built image to your registry and set `WAYMARK_IMAGE` in `.env`. That machine needs only `compose.yaml`, `.env`, and access to the image and Docker socket.

Two Devkit terminals can then use the same installed state:

```sh
devkit install --core https://dashboard.example.com
devkit proxy --port 1234 --hostname first.example.com
# In another terminal:
devkit proxy --port 5678 --hostname second.example.com
```

Approve installation in the dashboard before proxying. Stopping one command keeps the other running; stopping the last command shuts down their daemon. Registrations remain visible as inactive.

## Native development

```sh
just core-build
# Set the required WAYMARK_* environment variables from .env.example in your shell.
target/debug/core start
```

The native state directory defaults to `$XDG_STATE_HOME/waymark/core`, or `~/.local/state/waymark/core`. `core start --help` lists environment settings and defaults without displaying secret values. Run `just dashboard-build` before Cargo builds. Debug and release binaries embed `target/dashboard/dist` with `rust-embed-for-web`.

SIGINT and SIGTERM stop and join the connector, HTTP listener, Docker discovery, proxy and provider work before releasing the state lock. Startup retries interrupted Cloudflare provisioning using the persisted installation and tunnel assignment.

The dashboard includes user administration, personal account security, the MCP consent page (`/mcp`) and MCP access approvals. Core issues MCP access tokens at `/oauth/token`.
