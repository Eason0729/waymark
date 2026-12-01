---
name: waymark-devkit
description: Use Waymark Devkit to expose a local development application through an existing Waymark installation.
---

> If devkit is not installed, use `waymark-install` skill.

## What's waymark

Waymark is a centralized distributed reverse proxy for Docker services and local processes.

It has three components:
- core: system state, credentials, accounts, SSO and the dashboard; also proxies Docker services on its own host.
- edge: proxies Docker services on another host, connected to core.
- devkit: proxies local processes on a development machine, and serves T3 Code and code-server.

## What's devkit

devkit is a Waymark client for a development machine. Its commands share a background daemon, which owns the proxy, the core connection and the Cloudflare tunnel connector; the daemon stops after the last command ends. Devkit needs a private `$XDG_RUNTIME_DIR`.

It can:
1. serve `t3 code` and `code server` behind proxy.
2. expose local http service temporary for development purpose.

## Serve `t3 code` and `code server`

> Usually, user should do this step themself.

- `t3 code` is a web GUI for coding agents, served at `https://t3.<zone>`.
- `code server` is VS Code in the browser, served at `https://code.<zone>`.

1. Install both programs with `just devkit-install` from the Waymark source checkout; it needs Volta.
2. Run `devkit start --user <waymark-user>` and keep it running.

Only that Waymark user can access them; their own authentication is off. Only one devkit per zone can hold the `t3` and `code` labels. Program output is in `<state>/logs`; a stopped program restarts with backoff.

## Expose local http service temporary

1. Make the application listen on `127.0.0.1:<port>`.
2. Run `devkit proxy --port <port> --domain <label>` to serve it at `https://<label>.<zone>`.
3. Keep the command running while the application should be exposed; SIGINT or SIGTERM stops it.
4. Verify the local backend and the public address with its authorization.

The default authorization is `user`, any signed-in Waymark user; confirm the policy with the user. Devkit refuses `public`.

full option:

| Option | Default | Meaning |
|---|---|---|
| `--port <PORT>` | required | Local HTTP port, 1–65535. |
| `--domain <LABEL>` | required | Most specific DNS label of the hostname under the zone. |
| `--path <PREFIX>` | `/mcp` for `mcp` policies, otherwise `/` | Public path prefix, forwarded without rewriting. |
| `--authorization <POLICY>` | `user` | Same values as the `waymark.auth` Docker label, except `public`. |
| `--state-dir <DIR>` | `$XDG_DATA_HOME/waymark` or `~/.local/share/waymark` | Installation state. |
| `--log <FILTER>` (`WAYMARK_LOG`) | `warn,waymark_proxy=info,waymark_interconnect=info,cloudflared=info` | Tracing filter; the daemon logs to `daemon.log` next to its socket. |

Commands can share a service only when its settings match; a different port or authorization at a running address is rejected. The service registration stays in core after the proxy stops.
