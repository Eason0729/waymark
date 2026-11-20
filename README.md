# Waymark

Waymark is a centralized distributed reverse proxy for Docker services and local processes.

It uses Cloudflare Tunnel to expose services under single Cloudflare DNS zone.

## Component

- Core: system state and manage all credentials.
- Edge: proxy docker service.
- Devkit: t3 code + codeserver + reverse proxy.

## Quick Start

### Run Core

You need Docker with Compose, a Cloudflare DNS zone, and a Cloudflare API token with account tunnel management and zone DNS record management permissions.

Build the images and create the configuration:

```sh
just image-build
cp .env.example .env
```

Set `WAYMARK_ZONE`, `WAYMARK_CLOUDFLARE_ACCOUNT_ID`, `WAYMARK_CLOUDFLARE_ZONE_ID`, and `WAYMARK_CLOUDFLARE_API_TOKEN` in `.env`. The management hostname defaults to `dashboard.<zone>`.

```sh
docker compose --profile core up -d
docker compose logs -f core
```

On first initialization, the logs contain the generated administrator password and dashboard URL. Core state is stored in `./data/core` by default. See [Core](crates/core/README.md) and [.env.example](.env.example) for configuration and state management.

### Expose a Docker service

Add labels to a running container on the Core or Edge machine. For example, with `WAYMARK_ZONE=example.com`:

```yaml
services:
  app:
    image: nginx
    labels:
      waymark.host: app
      waymark.port: "80"
      waymark.auth: user
```

Waymark exposes the service at `https://app.example.com`.

| Label | Description |
| --- | --- |
| `waymark.host` | Hostname label under the configured zone. |
| `waymark.port` | Backend port, from 1 to 65535. |
| `waymark.path` | Public path prefix; defaults to `/` and is forwarded without rewriting. |
| `waymark.auth` | Required authorization policy. |

Authorization policies include `public`, `user`, `admin`, `user:<name>`, `optional-user`, `mcp`, `mcp:admin`, and `mcp:user:<name>`.

### Add an Edge

On the Edge machine, make the Edge image and `compose.yaml` available, then install Edge using the Core dashboard URL:

```sh
docker compose --profile edge run --rm edge install --core https://dashboard.example.com
docker compose --profile edge up -d
```

Open the approval URL printed by the installation command and approve it as an administrator. Edge stores its credentials and state in `./data/edge` by default. See [Edge](crates/edge/README.md) for deployment and configuration details.

### Proxy a local process

Install Devkit on the development machine, register it with Core, and proxy a local port:

```sh
just devkit-install
devkit install --core https://dashboard.example.com
devkit proxy --port 1234 --domain app
```

Approve the installation in the dashboard. The proxy exposes `http://127.0.0.1:1234` at `https://app.<zone>`. The default policy is `public`; use `--authorization user` to require a signed-in user. See [Devkit](crates/devkit/README.md) for options and daemon behavior.

## Project documentation

- [Specification](spec.md): system behavior and protocol contract.
- [Feature map](feature-map.md): implemented capabilities, code locations, and existing test coverage.
- [Core](crates/core/README.md), [Edge](crates/edge/README.md), and [Devkit](crates/devkit/README.md): program setup and operation.
- [Management](crates/management/README.md), [proxy](crates/proxy/README.md), and [Docker discovery](crates/docker/README.md): implementation details.
