<p align="center">
  <img src="docs/securesessiond/securesessiond-banner.svg" alt="securesessiond: Rust daemon for remote, headless, multi-user KDE Plasma desktops" width="100%">
</p>

# Mycroft securesessiond

A multi-user RDP front end for [KRDP](https://invent.kde.org/plasma/krdp). It listens on port 3389,
starts a headless Plasma session for each user on demand, and forwards the connection to that
session's `krdpserver`.

## How it works

The broker reads the routing info that is sent before TLS. It starts or reuses the user's session
through PAM and `pam_systemd`, then forwards the connection without decrypting it. KRDP handles TLS
and the login.

## Routing modes

**`token`** (default): every connection must carry a short-lived token, HMAC-signed with
`/etc/securesessiond/key`, as the RDP routing token. The same token is the password, which
`securesessiond-auth` checks through `pam_exec`. This routing mode is designed to be paired with services like Apache Guacamole. `securesessiond mint USER` creates a token.

**`insecure-username`**: routes any RDP client by the username it sends, then krdp checks the Unix
password. **The username itself is not authenticated:** anyone who can reach the port can begin a session
for any user (but not complete the login) and use up all session slots. Use it only on a trusted network or behind a VPN.

```toml
# /etc/securesessiond/config.toml
routing = "insecure-username"
```

See `contrib/config.toml` for all options and [docs/standalone.md](docs/standalone.md) for setup.

## Requirements

- Plasma 6 with KRDP
- systemd and PAM
- a `securesessiond` PAM service with `pam_systemd`
- user-unit drop-ins that start KWin with `$SECURESESSIOND_KWIN_ARGS` and `krdpserver` on
  `127.0.0.1:$SECURESESSIOND_RDP_PORT`

## Building

```sh
cargo build --release
```

## Trying it locally

Runs a bare KWin and KRDP as your own user, on a private D-Bus, so it can't touch your real
session. The daemon itself runs without root. KRDP checks the RDP password against the PAM `login`
service, so a one-time setup with `sudo` adds a `pam_exec` line that lets it accept tokens:

```sh
cargo build
head -c 32 /dev/urandom | base64 > contrib/dev/key

# one-time pam setup.
sudo install -D -m 755 target/debug/securesessiond /usr/local/libexec/securesessiond-auth
sudo install -d -m 700 -o $USER /run/securesessiond-dev
sudo sed -i '1a auth sufficient pam_exec.so quiet expose_authtok /usr/local/libexec/securesessiond-auth --socket /run/securesessiond-dev/auth.sock' /etc/pam.d/login

./target/debug/securesessiond --config contrib/dev/config.toml &
TOK=$(./target/debug/securesessiond mint $USER --config contrib/dev/config.toml)
xfreerdp /v:127.0.0.1 /u:$USER /p:$TOK /load-balance-info:$TOK /cert:ignore /gfx
```

`/run` is cleared on reboot, so repeat the `install -d` line after one. To undo the setup:

```sh
sudo sed -i '/securesessiond-auth/d' /etc/pam.d/login
sudo rm -rf /usr/local/libexec/securesessiond-auth /run/securesessiond-dev
```

## Docs

- [Architecture](docs/architecture.md): connection flow, sessions
- [Standalone non-token use](docs/standalone.md)
- [Tokens](docs/tokens.md)

## License

securesessiond is licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-or-later`).
