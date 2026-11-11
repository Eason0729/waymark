# Account authentication

Call `Core::initialize_authentication` with a persistent 32-byte encryption key before serving HTTP. It returns the initial administrator password once. Keep that key outside SQLite and reuse it on restart.

The `/web` adapter requires the management hostname and, for mutations, its HTTPS Origin plus `X-Waymark-CSRF: 1`. Sign-in sets two cookies for one session: `waymark_session` (`Domain=<zone>`), which proxies check through Interconnect, and `waymark_dashboard` (`Domain=<management hostname>`), the only credential `/web` accepts. Both are `Path=/; Secure; HttpOnly; SameSite=Lax`. The pending challenge cookie stays on the management host at `/web/session`.

Passwords, TOTP, recovery codes, session revocation and identical mutation retries use SQLite transactions. Password/factor changes preserve sessions; disabling an account revokes them. Interconnect `Authenticate` returns the current user identity, expiry and cache lifetime. Service authorization belongs in the proxy.

See [Accounts and SSO](https://hackmd.io/@bY7-jtvfTlqMODVrDR33bQ/BJycVDsTfl) and [Dashboard API](https://hackmd.io/@bY7-jtvfTlqMODVrDR33bQ/SklYcNDsTzx).
