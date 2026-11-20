# Waymark Spec

Waymark is a centralized distributed reverse proxy system. Core owns the system state; Edge and Devkit proxy traffic where the services run.

## Cloudflare

waymark operates under one Cloudflare DNS zone with a most specific(RFC 1034 §3.1) label(RFC 1035 §3.1) reserved for core(reserved label).

Core manages its DNS records and tunnels.

Each running machine connects directly to its assigned Cloudflare tunnel.

Interconnect API clients receive tunnel connector credentials; the Cloudflare API credential stays in Core.

The management hostname exposes the dashboard and Interconnect API server through Core's tunnel. Service traffic reaches the corresponding proxy through that proxy's tunnel.

## Programs

- **Core:** management, accounts, SSO, dashboard, and a local Docker proxy.
- **Edge:** a Docker proxy connected to Core through Interconnect.
- **Devkit:** a proxy for local processes.

Interconnect carries public addresses, activity reports, and token authentication.

Each proxy authorize request in their own and authentication with core.

## Docker labels

Core and Edge read labels from running containers and connect to their current address and port.

| Label | Value |
|---|---|
| `waymark.host` | most specific label of domain under configured zone |
| `waymark.port` | Backend port, 1–65535. |
| `waymark.path` | Public path prefix, default `/`; forwarded without rewriting. |
| `waymark.auth` | Option from [Authorization](/@bY7-jtvfTlqMODVrDR33bQ/B1atVwoaGx); required. |

Invalid labels reject the route.

| `waymark.auth` | Behavior |
|---|---|
| `public` | Forward without Waymark authentication. |
| `user` | Require an authenticated enabled user. |
| `admin` | Require that user to be an administrator. |
| `user:<name>` | Require the named user; administrator status does not override it. |
| `optional-user` | Authenticate a presented cookie; absent or invalid credentials permit anonymous access. |
| `mcp` | Require an authenticated MCP bearer token covering this service address. |
| `mcp:admin` | Also require the approving user to be an administrator. |
| `mcp:user:<name>` | Also require the approving user to match the name. |

:::info
MCP services can be served without authorization.
:::

## Interconnect API

:::info
Interconnect API operate under `{reserved label}.{zone}.`

Interconnect server provide either:
- request deduplication (`request_id`) that caches the **latest** response.
- commutative operations
:::

API for communication in Waymark, modeled after client–server.

### HTTP Installation Endpoint and Installation Flow

| Endpoint | Request JSON | Response JSON |
|---|---|---|
| `POST /interconnect/install` | Empty body | `id`, `installation_token`, `url`, `expires_at` |
| `POST /interconnect/confirm` | `installation_token` | `client_id`, `refresh_token` |
| `POST /interconnect/refresh` | `refresh_token`, `request_id` | `refresh_token`, `access_token`, `expires_at`, `installation_secret` |

1. The client requests an installation token and approval URL(`/approve?id={id}`).
2. An administrator opens the URL and approves the installation.
3. The client confirms with its installation token to receive a refresh token.
4. Refresh issues an access token and rotates the refresh token.

Access tokens last one week. Refresh invalidates the previous refresh token.

Core derives each installation secret from its encryption key. The client pins it on its first refresh.

Client authentication uses plain HTTP. The remaining operations use gRPC over WebSocket. Authentication identifies the client; all authenticated clients use the same API, without a client permission model.

### gRPC API over WebSocket

`GET /interconnect` upgrades with these headers:

```http
Authorization: Waymark <access_token>
Waymark-Core-Challenge: <random>
Waymark-Interconnect-Version: 1
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Protocol: waymark.interconnect.v1
```

Core authentication: the `101` response carries `Waymark-Core-Proof`, an HMAC of the challenge under the installation secret. The client refuses a Core whose proof fails.

Binary WebSocket messages carry the gRPC HTTP/2 byte stream.

:::info
The access token is checked when establishing the connection; later expiry does not end it, but revocation does.
:::

```protobuf
syntax = "proto3";
package waymark.interconnect.v1;
import "google/protobuf/empty.proto";
import "google/protobuf/timestamp.proto";

service Interconnect {
  rpc GetTunnel(google.protobuf.Empty) returns (Tunnel);
  rpc AddRoute(Route) returns (google.protobuf.Empty);
  rpc Connect(stream Labels) returns (google.protobuf.Empty);
  // the token revocation is delayed for 1 second, allowing client to cache the token for 1 second.
  rpc Authenticate(Token) returns (Authentication);
  rpc Logout(Token) returns (google.protobuf.Empty);
}

message Labels{
  // specific DNS label
  repeated string labels = 1;
}
message Token {
  string token = 1;
}
message Tunnel {
  string token = 2;
}
message Route {
  // specific DNS label
  string label = 1;
}
message User {
  string name = 2;
  bool admin = 3;
}
message McpAuthentication {
  User user = 1;
  // specific DNS label
  repeated string label = 2;
}
message Authentication {
  reserved 2;
  oneof identity {
    User user = 1;
    McpAuthentication mcp = 5;
  }
  google.protobuf.Timestamp expires_at = 3;
}
```

:::info
Route are idempotent operations serialized by Core.

Here is how conflict is solved:
- routse with one from core: keep core's one.
- routes with same label from same client: the operation is commutative!
- routes with same label from different client: first win.
- deletion from user: delete the route if the route has not cliented connected.
:::

## Cookies and Bearer Token

To simplify the authentication implementation, we use simple Cookies and Bearer Token:
- Domain Cookie: `waymark_session`, `Domain={zone}; Path=/; Secure; HttpOnly; SameSite=Lax`
- Dashboard Cookie: `waymark_dashboard`, `Domain={reserved label}.{zone}; Path=/; Secure; HttpOnly; SameSite=Lax`
- Bearer Token: for MCP

### Login Flow for Cookie

:::info
dashboard use frontend to check if login because middleware cannot do such complex login
:::

1. middleware redirect to `{reserved label}.{zone};`
2. `https://{reserved label}.{zone}/login?return_url={URIEncodedReturnURL}`
3. frontend check if the URIEncodedReturnURL is valid.
4. Login and backend set both `waymark_session` and `waymark_dashboard`

### Login Flow for Bearer Token

:::info
Here the official term is kind of weird.

keypoint:
1. core is the entity that issue the token.
2. client like chatgpt is redirect to `https://{reserved label}.{zone}/oauth/...` to obtain token.
3. user is redirected to `https://{reserved label}.{zone}/mcp?...`, which user may got their url being wrapped again in `https://{reserved label}.{zone}/login?return_url={URIEncodedReturnURL}`
4. chatgpt use Bearer Token to access mcp server
5. middleware use interconnect API to authenticate the user then use local rule to authorization request.
:::

Follow normal OAuth with core being Authorization Server that do authentication.

## Rate Limit

| Traffic | Requests per 1-second window | Request burst |
|---|---:|---:|
| Global | 512 | 1,024 |
| Per IP, authenticated | 128 | 256 |
| Per IP, unauthenticated | 64 | 128 |

Ingress and egress use byte-based fair scheduling per IP, with stream rotation within each IP. No fixed bandwidth ceiling or installation-specific configuration.

## Devkit

`devkit proxy --port 1234 --domain <label>` exposes `http://127.0.0.1:1234` on `<label>.<zone>`.
`devkit start --user <name>` runs t3 code(`t3.<zone>`) and code-server(`code.<zone>`) as `user:<name>`, with their own authentication disabled.

- t3 code is patched to open folders in code-server.
- Both programs and their state live in the installation's state directory.
- Both programs listen on Unix sockets. Devkit forwards only t3 code's MCP endpoint, which has its own token, on loopback for its agents.

Both commands share a background daemon per installation. The first command starts it; the daemon stops when the last command ends. The background daemon owns the proxy, Interconnect connection, and Cloudflare tunnel connector.

A lock serializes daemon startup and shutdown; IPC uses a Unix socket under `$XDG_RUNTIME_DIR`.

## Dashboard

:::info
While people often use enrollment and registration interchangeably, they refer to distinct steps...

北美豆包都會查字典了，你也可以！
:::

Dashboard handle user enrollmenet(by admin), token/cookie revocation.

For route deletion, show a confirm modal if the route has client connected is past 3 seconds.
Installation deletion follows the same rule, requires its routes deleted first, and deletes its tunnel.
