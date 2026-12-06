# Waymark

centralized distributed reverse proxy for Docker services and local processes.

Waymark isn't just another nginx, it's an opinionated hosting convention, here is how to use it:

1. Deploy on one of your machines:
```yaml
services:
  core:
    image: "ghcr.io/eason0729/waymark-core"
    network_mode: host
    environment:
      - WAYMARK_ZONE=my-domain.com
      - WAYMARK_CLOUDFLARE_ACCOUNT_ID=<redacted>
      - WAYMARK_CLOUDFLARE_ZONE_ID=<redacted>
      - WAYMARK_CLOUDFLARE_API_TOKEN=<redacted>
    volumes:
      - ./data:/data
      - /var/run/docker.sock:/var/run/docker.sock:ro
```

2. On every machine:
```yaml
services:
  edge:
    image: "ghcr.io/eason0729/waymark-edge"
    network_mode: host
    environment:
      - WAYMARK_ZONE=my-domain.com
    volumes:
      - ./data:/data
      - /var/run/docker.sock:/var/run/docker.sock:ro
```

3. Add a web service:
```yaml
services:
  llumen:
    image: ghcr.io/pinkfuwa/llumen:nightly
    environment:
      - TRUSTED_HEADER=Remote-User
      - API_KEY=<redacted>
    volumes:
      - ./data:/data
    labels:
      - waymark.host=llumen
      - waymark.port=80
      - waymark.auth=user # middleware
```

The opinionated hosting convention is simple:
- one folder for each application
- one docker compose for each application
- every deployment is defined by docker compose and label, NO fancy `code as infrastructure`.

## Quick Start

Ask claude `code`/`codex`/`antigravity` to use [waymark-install](./.agents/skills) skill.

## Feature

- distributed: run on multiple machines, the data is synced!
- minimal middleware: auth middleware, MCP auth.
- plain docker-compose: waymark is designed to work with plain docker compose instead of bringing *unique management convention.

## Screenshot

![Dashboard listing installations, domains, users and MCP access](screenshot/dashboard.webp)

![Sign-in page](screenshot/login.webp)

## Component

- Core: system state and manage all credentials.
- Edge: proxy docker service.
- Devkit: t3 code + code-server + reverse proxy.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshot/architecture-dark.svg">
  <img alt="Visitors reach my-domain.com on Cloudflare. Cloudflare forwards each hostname through a tunnel to Core, Edge or Devkit. Core manages DNS and tunnels, and Edge and Devkit ask Core who the user is." src="screenshot/architecture-light.svg">
</picture>

- design doc: [feature-map.md](feature-map.md)
- interconnect protocol: proto/waymark/interconnect/v1

> [!TIP]
> devkit is an example of consuming interconnect protocol(client)
