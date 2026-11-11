# Client commands

```sh
cargo run -p waymark-cli --bin edge -- install --core https://dashboard.example.com
cargo run -p waymark-cli --bin devkit -- install --core https://dashboard.example.com
```

Open the displayed approval URL, sign in as an administrator, and name the installation. The command polls until Core approves or rejects it, then saves the client credentials. State is saved to `$XDG_STATE_HOME/waymark/edge.json` or `devkit.json`, defaulting to `~/.local/state/waymark/`. The default directory is created automatically. Use `--state FILE` to override the path; an override's parent directory must exist.

Run the same command after interruption or a network failure. Confirmation and the latest refresh rotation resume from saved state. The credential file uses atomic replacement and mode 0600 on Unix; a separate file lock prevents concurrent rotation. Keep each installation's state file separate.

Start Edge with its saved installation:

```sh
cargo run -p waymark-cli --bin edge -- start
```

`edge start` runs Docker discovery, the proxy, and the assigned Cloudflare tunnel. Use `--docker-socket PATH` for a socket other than `/var/run/docker.sock`. SIGINT and SIGTERM stop all components.

A healthy Interconnect connection remains open after its access token expires. Reconnecting refreshes credentials when needed and saves the rotation before use. Revocation closes existing connections.

Devkit exposes an existing local application with:

```sh
devkit proxy --port 1234 --label app
```

Use `--path /prefix` and `--authorization user` to change the defaults (`/` and `public`). Authorization accepts the same values as `waymark.auth` Docker labels.

`devkit start` reads `waymark.json`, or the file passed through `--config`:

```json
{
  "processes": [
    {
      "command": ["pnpm", "dev"],
      "directory": "./app",
      "services": [
        { "label": "app", "port": 1234, "authorization": "user" }
      ]
    }
  ]
}
```

Process directories resolve relative to the configuration file. Output stays in the foreground; input is closed. If a process exits, Devkit stops the remaining processes. SIGINT and SIGTERM stop only that command's processes and services.

Commands using the same installation share a daemon, its tunnel connector, and credential rotation. The first command starts the daemon; the last command ends it. Matching service settings can be shared; a different backend or authorization at an already running address is rejected. A stopped service's registration remains in Core.

Unix IPC and lifecycle locks live in the user's private `$XDG_RUNTIME_DIR`. Devkit reports an error if that directory is unavailable. The daemon logs to `daemon.log` beside the socket. A daemon failure ends attached commands; the next invocation recovers its socket and locks automatically.

## Logs

Edge and the Devkit daemon log to stderr: Interconnect connection and refusal reasons, routes Core refused, Cloudflare tunnel connection changes, Docker observation failures and failed application connections. `WAYMARK_LOG` takes a tracing filter; the default is `warn` plus `info` for Waymark's crates. Waymark never logs tokens or cookies.
