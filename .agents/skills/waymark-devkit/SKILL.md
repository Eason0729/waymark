---
name: waymark-devkit
description: Use Waymark Devkit to expose a local development application through an existing Waymark installation.
---

# Proxy a development application

Identify the development machine, local port, desired hostname label, path, and access policy. Use the Devkit documentation matching the user's Waymark version. Ensure the application listens on `127.0.0.1` at the requested port.

If Devkit is not installed, use the installation method provided for that Waymark version. The source checkout provides `just devkit-install`. If it is not registered, run `devkit install --core https://<dashboard-host>` and provide the printed approval URL to an administrator. Devkit stores installation state under `$XDG_DATA_HOME/waymark`, or `~/.local/share/waymark`; `--state-dir` overrides it. Preserve that state.

Run `devkit proxy --port <port> --domain <label>` to expose `http://127.0.0.1:<port>` at `https://<label>.<zone>`. The default path is `/`; set `--path /prefix` when needed. The default authorization is `public`; use `--authorization <policy>` for the requested Waymark authorization policy and make the public default clear when choosing it.

Keep the proxy command running for as long as the application should be exposed. Verify the local backend and public address, including the intended authorization, where possible. Commands sharing an installation use a background daemon; the daemon stops after the last command ends. Devkit requires a private `$XDG_RUNTIME_DIR`, and a service registration remains in Core after the proxy stops.

# Run T3 Code and code-server

Run `devkit start --user <waymark-user>` to serve T3 Code at `https://t3.<zone>` and code-server at `https://code.<zone>` to that Waymark user only. `just devkit-install` installs both programs into the state directory and needs Volta. Only one Devkit per zone can hold the `t3` and `code` labels. Program output is in `<state>/logs`; stopped programs restart with backoff.
