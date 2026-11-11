# Proxy library

Pass a generated client from `waymark_interconnect::in_process(core)` or `connect_websocket` to `InterconnectClient::new`. `waymark_interconnect::connect_installation` loads renewable credentials into a reconnecting WebSocket channel; it refreshes when a new transport needs a current token. Both transports use the messages and service generated once in `waymark-protocol`; in-process calls use the generated server without a socket.

`InterconnectClient::new` returns the client runner, HTTP proxy, and local service inventory writer. The client keeps state in memory. After reconnect or restart it adds a route for each local label again and reports its active labels over `Connect`. Supply `ProxyConfig { core_hostname }` for login redirects and OAuth discovery, and share the process's `RateLimiter`.

After supplying a complete inventory, call `run_with_tunnel` to serve the proxy. It binds a loopback listener, calls `GetTunnel`, and starts the embedded connector with the returned tunnel token. The local destination survives remote tunnel configuration updates. Cancellation closes the listener, active exchanges, Interconnect session, and connector. An Interconnect reconnect preserves the existing connector. `run` remains available for callers that serve the proxy themselves.

Service rules use Interconnect `Authenticate` identity facts. The proxy caches those facts for at most one second, shortened by token expiry. Private exchanges pause and reauthenticate once their identity is a second old, so a revocation reaches open streams within one second. Connection loss pauses them for at most three seconds; reconnect requires fresh authentication. Public traffic continues independently. Private responses use `Cache-Control: no-store`.

Request uploads, SSE responses, and WebSocket transfers use the same authorization checks without collecting complete bodies. Reauthentication continues the existing exchange; it does not repeat its upstream operation.

MCP authorization checks that the approval covers the route's label and follows the [MCP authorization profile](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). Discovery is public at the corresponding [RFC 9728 metadata URL](https://www.rfc-editor.org/rfc/rfc9728.html#section-3). Public application routes forward their own metadata unchanged. Core's OAuth issuance endpoints are separate work.
