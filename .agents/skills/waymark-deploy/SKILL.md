---
name: waymark-deploy
description: Deploy or expose Docker applications through an existing Waymark Core or Edge using Waymark labels.
---

1. Identify the application, deployment host, configured zone, desired hostname label, backend port, path, and authorization policy.
2. Identify the SSH connection method.
3. Write the Docker Compose file.
4. SSH to the host and deploy.

## What's waymark

Waymark is a centralized distributed reverse proxy for Docker services and local processes.

It has three components:
- core: system state, credentials, accounts, SSO and the dashboard; also proxies Docker services on its own host.
- edge: proxies Docker services on another host, connected to core.
- devkit: proxies local processes on a development machine, and serves T3 Code and code-server.

## How to interact with core/edge

Core and edge scan running containers on their own Docker host for labels and connect to the container's current address and port. Deploy the application on a host that runs core or edge; if neither runs there, use the `waymark-install` skill.

Add labels to the Compose service:

```yaml
services:
  app:
    image: nginx
    labels:
      waymark.host: app
      waymark.port: "80"
      waymark.auth: user
```

With zone `example.com`, this serves `https://app.example.com`.

| Label | Value |
|---|---|
| `waymark.host` | Most specific DNS label of the hostname under the zone. |
| `waymark.port` | Backend port, 1–65535. |
| `waymark.path` | Public path prefix, default `/`; forwarded without rewriting. |
| `waymark.auth` | Authorization policy; required. |

| `waymark.auth` | Behavior |
|---|---|
| `public` | No Waymark authentication. |
| `user` | Any enabled user. |
| `admin` | An administrator. |
| `user:<name>` | Only the named user. |
| `optional-user` | Authenticate a presented cookie; anonymous access is allowed. |
| `mcp` | MCP bearer token covering this service address. |
| `mcp:admin` | MCP token approved by an administrator. |
| `mcp:user:<name>` | MCP token approved by the named user. |

Invalid labels reject the route. Ask for the authorization policy; do not assume `public`.

### MCP services

Set `waymark.path` to the application's MCP endpoint path, such as `/mcp`; the default is `/` for every policy. Waymark forwards the path unchanged and advertises `https://{host}{waymark.path}` as the OAuth resource, so the application path, `waymark.path` and the client's connection URL must match:

```yaml
labels:
  waymark.host: tools
  waymark.port: "8080"
  waymark.path: /mcp
  waymark.auth: mcp
```

Clients connect to `https://tools.example.com/mcp`. Report this URL after deployment.

After deployment, check the container logs and core/edge logs (`docker compose logs core` or `docker compose logs edge`), then verify the address and its authorization. Report the address and any check that could not be performed.

## Connection method

> If connection.md is missing or empty, ask user to fill it.

@connection.md
