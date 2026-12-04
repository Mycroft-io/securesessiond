# Tokens

How a backend mints tokens. For running without tokens, see [standalone.md](standalone.md).

```
<linux user>.<expiry unix secs>.<nonce>.<base64url(hmac-sha256(key, "<user>.<expiry>.<nonce>"))>
```

The key is per server (`/etc/securesessiond/key`), so a token minted for one org's VM is useless on
another's. Tokens must expire within 5 minutes. Minting in an example backend:

```python
import base64, hashlib, hmac, secrets, time

def mint(key: bytes, linux_user: str, ttl: int = 60) -> str:
    payload = f"{linux_user}.{int(time.time()) + ttl}.{secrets.token_urlsafe(12)}"
    sig = hmac.new(key, payload.encode(), hashlib.sha256).digest()
    return payload + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
```

## Health status

The broker answers `GET /status` on `status_listen` (default `127.0.0.1:3390`) with JSON:

```json
{"version":"0.1.0","os":"Fedora Linux 45.20261202.0 (Kinoite)","uptime_secs":25,"cpus":4,
 "cpu_percent":0.0,"load":[0.7,0.17,0.06],"mem_total_bytes":8304361472,
 "mem_available_bytes":6241005568,"disk_total_bytes":41348476928,
 "disk_free_bytes":26079199232,"sessions":1}
```

`cpu_percent` is the busy share of all CPUs over a quarter second, the disk figures are for `/var`
(where homes live) and `sessions` counts running desktops.

Requests need `Authorization: Bearer <token>`, where the token is another subkey of the main key:
`hex(hmac-sha256(key, "status"))[:32]`, which `securesessiond subkey status` prints. It's plain HTTP,
so keep it on loopback behind whatever terminates TLS.