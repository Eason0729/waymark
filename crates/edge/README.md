# Edge

## Docker Compose

```sh
just image-build
docker compose --profile edge run --rm edge install --core https://dashboard.example.com
docker compose --profile edge up -d
```

State lives in `/data`, bind-mounted from `./data/edge` (`WAYMARK_EDGE_DATA`).

## Native development

```sh
just edge install --core https://dashboard.example.com
just edge start
```

The `development` feature keeps state in `target/waymark/edge`. Without it, `--state-dir DIR` (`WAYMARK_STATE_DIR`) is required; the image sets `/data`.

## Commands

`install` prints an approval URL. Sign in as an administrator, name the installation, and the command saves the client credentials to `edge.json` in the state directory once Core approves. A missing state directory is created with mode 0700. Running the same command again resumes an interrupted installation or refresh rotation. The credential file is replaced atomically with mode 0600, and a separate file lock prevents concurrent rotation.

`start` runs Docker discovery, the proxy and the assigned Cloudflare tunnel. `--docker-socket PATH` (`WAYMARK_DOCKER_SOCKET`) defaults to `/var/run/docker.sock`. SIGINT and SIGTERM stop every component.

A healthy Interconnect connection stays open after its access token expires. Reconnecting refreshes credentials and saves the rotation before using them. Revocation closes existing connections.

## Logs

Edge logs to stderr: Interconnect connection and refusal reasons, routes Core refused, Cloudflare tunnel connection changes, Docker observation failures and failed application connections. `--log` (`WAYMARK_LOG`) takes a tracing filter; the default is `warn` plus `info` for Waymark's crates. Tokens and cookies are never logged.
