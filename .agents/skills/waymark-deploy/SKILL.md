---
name: waymark-deploy
description: Deploy or expose Docker applications through an existing Waymark Core or Edge using Waymark labels.
---

# Deploy an application with Waymark

Identify the application, deployment host, configured zone, desired hostname label, backend port, path, and authorization policy. Inspect the existing deployment and preserve its conventions. Waymark Core or Edge must run on the Docker host where the application runs. Use the Waymark documentation matching the user's installation when details differ.

Add labels to the application container or its Compose service:

```yaml
labels:
  waymark.host: app
  waymark.port: "80"
  waymark.auth: user
```

`waymark.host` is the most specific label under the configured zone, and `waymark.port` is the backend port from 1 to 65535. `waymark.path` is optional, defaults to `/`, and is forwarded without rewriting. `waymark.auth` is required: `public`, `user`, `admin`, `user:<name>`, `optional-user`, `mcp`, `mcp:admin`, and `mcp:user:<name>` are supported. Determine the intended access policy instead of assuming that public access is acceptable.

Apply the change using the user's deployment workflow. Check the container and Waymark logs and verify the expected hostname, path, and access policy where possible. Report the resulting address and any verification that could not be performed.
