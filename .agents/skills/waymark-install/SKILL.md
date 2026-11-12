---
name: waymark-install
description: Install or configure Waymark Core or Edge for a user. Use when setting up a Waymark installation or adding an Edge machine.
---

# Install Waymark

Use documentation and deployment files matching the user's Waymark version. Determine the target machine, deployment method, existing installation, and whether the request concerns Core or Edge before changing anything. Preserve existing state and configuration.

## Core

Core requires Docker Compose, a Cloudflare DNS zone, and an API token with account tunnel management and zone DNS record management permissions. The source distribution contains `compose.yaml` and `.env.example`; its `just image-build` recipe builds `waymark-core:local` and `waymark-edge:local`. For another machine, make the image available there and set `WAYMARK_CORE_IMAGE` as needed.

Copy `.env.example` to `.env` without overwriting an existing configuration. Set `WAYMARK_ZONE`, `WAYMARK_CLOUDFLARE_ACCOUNT_ID`, `WAYMARK_CLOUDFLARE_ZONE_ID`, and `WAYMARK_CLOUDFLARE_API_TOKEN`. Arrange for the user to provide credentials securely; do not put secrets in chat or command arguments. The management hostname defaults to `dashboard.<zone>`.

Start with `docker compose --profile core up -d` and inspect startup with `docker compose logs core`. On first initialization the logs contain the administrator password and dashboard URL; avoid exposing the password in reports. Core state defaults to `./data/core`; preserve its encryption key with its database. Verify the dashboard is reachable.

## Edge

Make the matching Edge image and `compose.yaml` available on the Edge machine. Run `docker compose --profile edge run --rm edge install --core https://<dashboard-host>` and provide the printed approval URL to an administrator. Once approved, run `docker compose --profile edge up -d` and check its logs and connection. Edge state defaults to `./data/edge`; preserve it across updates.

Core and Edge use host networking and a Docker socket mount in the supplied Compose file. Consult the version's Core and Edge documentation for additional settings and deployment details.
