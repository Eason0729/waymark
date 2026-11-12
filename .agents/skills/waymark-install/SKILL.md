---
name: waymark-install
description: Install or configure Waymark Core or Edge for a user. Use when setting up a Waymark installation or adding an Edge machine.
---

## What's waymark

Waymark is a centralized distributed reverse proxy for Docker services and local processes.

It has three components:
- core: system state, credentials, accounts, SSO and the dashboard; also proxies Docker services on its own host.
- edge: proxies Docker services on another host, connected to core.
- devkit: proxies local processes on a development machine, and serves T3 Code and code-server.

## Step

1. Identify what to install: core, edge or devkit, on which machine, and any existing installation. Preserve existing state and configuration.
2. Install.

## Install core

Core needs Docker Compose, a Cloudflare DNS zone, and a Cloudflare API token with account tunnel management and zone DNS record management permissions.

1. In the Waymark source checkout, build the images with `just image-build`. For another machine, push the image to a registry and set `WAYMARK_CORE_IMAGE`; that machine needs only `compose.yaml`, `.env` and the image.
2. Copy `.env.example` to `.env` unless `.env` exists. Set `WAYMARK_ZONE`, `WAYMARK_CLOUDFLARE_ACCOUNT_ID`, `WAYMARK_CLOUDFLARE_ZONE_ID` and `WAYMARK_CLOUDFLARE_API_TOKEN`. Ask the user to fill in the secrets; never put them in chat or command arguments.
3. Run `docker compose --profile core up -d` and check `docker compose logs core`.
4. On first start, the logs contain the administrator password and the dashboard URL (`https://dashboard.<zone>` by default). Point the user to the logs; do not repeat the password.

State lives in `./data/core`, including the encryption key; keep them together.

## Install edge

1. Make the edge image (`WAYMARK_EDGE_IMAGE`) and `compose.yaml` available on the edge machine.
2. Run `docker compose --profile edge run --rm edge install --core https://<dashboard-host>`.
3. Give the printed approval URL to an administrator; the command finishes after approval.
4. Run `docker compose --profile edge up -d` and check `docker compose logs edge`.

State lives in `./data/edge`; keep it across updates.

## Install devkit

1. In the Waymark source checkout, run `just devkit-install`. It also installs T3 Code and code-server and needs Volta.
2. Run `devkit install --core https://<dashboard-host>`.
3. Give the printed approval URL to an administrator; the command finishes after approval.

State lives in `$XDG_DATA_HOME/waymark` or `~/.local/share/waymark`; `--state-dir` overrides it.
