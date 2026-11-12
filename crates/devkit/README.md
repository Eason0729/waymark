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
