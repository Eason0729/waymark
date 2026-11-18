# Devkit

```sh
just devkit-install
devkit install --core https://dashboard.example.com
devkit proxy --port 1234 --domain app
```

`install` works like Edge's, saving `devkit.json` in the state directory: `$XDG_DATA_HOME/waymark`, or `~/.local/share/waymark`. `--state-dir DIR` overrides it.

While developing Waymark, `just devkit install --core …` and `just devkit proxy …` build with the `development` feature, which keeps state in `target/waymark/devkit`.

`proxy` exposes `http://127.0.0.1:<port>` on `<domain>.<zone>`. `--path /prefix` and `--authorization user` change the defaults (`/` and `public`); authorization takes the same values as the `waymark.auth` Docker label. SIGINT and SIGTERM stop only that command's service.

Commands that use the same installation share one background daemon, which owns the proxy, the Interconnect connection, credential rotation and the Cloudflare tunnel connector. The first command starts it, and it stops after the last command ends. Commands can share a service when its settings match; a different port or authorization at an address that is already running is rejected. A service's registration stays in Core after the service stops.

IPC and lifecycle locks live in the user's private `$XDG_RUNTIME_DIR`, and Devkit reports an error if that directory is unavailable. The daemon logs to `daemon.log` next to the socket, using the `--log` (`WAYMARK_LOG`) filter of the command that started it. A daemon failure ends every attached command; the next command recovers the socket and locks.

## T3 Code and code-server

```sh
just devkit-install
devkit start --user alice
```

`start` serves T3 Code at `t3.<zone>` and code-server at `code.<zone>`, both only to the Waymark user named by `--user`; their own authentication is off. T3 Code's "Open in" opens the project folder in code-server.

`just devkit-install [STATE_DIR]` also installs both programs under `<state>/programs`: T3 Code v0.1.9 built from source with the patches in `programs/t3-code` (needs Volta, which fetches the pinned Node and pnpm), and the code-server v4.145.2 release, checked against its SHA-256. Rerun it after changing a pin or patch, then restart `start`. While developing Waymark, `just devkit-programs` installs them into `target/waymark/devkit`.

Their state lives in `<state>/t3-code` and `<state>/code-server`, and their output in `<state>/logs`. Programs start once Core accepts both labels. When available, util-linux `setpriv` sends `SIGTERM` to each program if `start` dies.

Each program starts with `oom_score_adj=1000`, which its descendants inherit. This makes the program and its descendants preferred victims of the kernel OOM killer. When systemd user scopes are available, each program gets its own scope with `OOMPolicy=kill`. An OOM kill in the scope takes down the entire program, including its language servers and terminals. Devkit cleans up the scope and starts the program again after 1 s, doubling the delay up to a minute. Without a systemd user scope, Devkit cleans up the program's process group and restarts when the main process exits.

Both programs listen on Unix sockets in the private `$XDG_RUNTIME_DIR` directory, so only Waymark and processes of the same local user reach them. Agents in T3 Code call its MCP endpoint over HTTP; `start` forwards only `/mcp`, which checks its own per-session token, from a loopback port to T3 Code's socket.

Licences: T3 Code and code-server are MIT. The installed T3 Code includes npm dependencies under other terms, such as `@anthropic-ai/claude-agent-sdk`; install it on each machine rather than redistributing the build.
