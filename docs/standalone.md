# Standalone use with a standard RDP client

To use securesessiond as a plain multi-user KRDP server with mstsc,
FreeRDP, Remmina etc. and ordinary Unix passwords instead of a token, set:

```toml
routing = "insecure-username"
```

The broker then also accepts connections that carry the standard RDP client `Cookie: mstshash=<user>`. It routes them by that username (a `DOMAIN\` prefix is dropped) and passes the connection request through untouched.

KRDP then checks the password against PAM `login` as usual. Token logins keep working if a key file
exists; without one, tokens are refused.

**Read this before turning it on.** The username in the cookie is not authenticated. Anyone who can
reach the port can **begin (but not complete) a session for any user** with uid >= `min_uid` without knowing the password.
They don't get to see that session, but it is real: Plasma starts as that user and runs their autostart
entries and user units. They can also use up all `max_sessions` slots. Only expose the port on a trusted
network or behind a VPN/firewall. The daemon logs a warning at startup, and each connection made this
way is logged as `username, unauthenticated`.

```sh
xfreerdp /v:host /u:alice /p:'her unix password' /gfx
```
