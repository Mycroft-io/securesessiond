# Architecture

```
guacd/rdp──> securesessiond :3389
                                │ 1. read the token sent before tls, verify it
                                │ 2. start (or reuse) the user's session
                                │ 3. splice the tcp stream through
                                ▼
                                user's krdpserver 127.0.0.1:339xx (inside their headless plasma)
                                │ 4. rdp login -> pam "login" -> pam_exec
                                ▼
                                securesessiond-auth ──unix socket──> securesessiond: is this the ticket?
```

1. A backend mints a short-lived token for the Linux user and RDP client.
2. The broker reads the token before anything else on the connection. It's plaintext and comes before
   TLS, so the broker never terminates TLS. It checks the HMAC, the expiry and that the nonce hasn't
   been used. The token can arrive two ways:
   - as the routing token of the X.224 connection request (`load-balance-info` in Guacamole,
     `/load-balance-info:` in FreeRDP). The broker strips it before passing the request on.
   - as a [preconnection PDU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeps/)
     (`/pcb:` in FreeRDP).
3. If the user has no session yet, the broker spawns a `securesessiond worker`. Like gdm's session
   worker, it opens a PAM session with service `securesessiond`. `pam_systemd` registers a seatless
   remote logind session and starts `user@.service`. Then the worker drops privileges and runs
   `startplasma-wayland` through a `/bin/sh` login shell, so `/etc/profile`, `profile.d` and
   `~/.profile` apply as they do under sddm (flatpak apps need `profile.d/flatpak.sh`). Two user-unit drop-ins react to variables the worker sets:
   - `plasma-kwin_wayland.service` gets `--virtual --width W --height H --no-lockscreen`
   - `app-org.kde.krdpserver.service` runs `krdpserver --plasma` on `127.0.0.1:$SECURESESSIOND_RDP_PORT`
     with a throwaway cert. `--plasma` talks to KWin's screencast and EIS interfaces directly, so no
     portal is involved.

   Neither drop-in does anything when those variables are unset, so ordinary local logins behave as before.
4. The worker reports `ready` once a socket owned by that user's uid is listening on the port.
   The broker checks the owner again before every splice, so another user can't squat the port.
5. KRDP negotiates plain TLS, takes the password from the client info PDU inside it, and checks it
   against the `login` PAM service; that name is hardcoded in krdp.
   One `pam_exec` line runs `securesessiond-auth`, which asks the broker over a unix socket
   whether the password is the pending ticket for that user. The broker checks
   `SO_PEERCRED`, so only the target user's own krdpserver can redeem it, and each
   ticket works once.

Disconnecting leaves the session running for the next connection. The session ends when Plasma
exits (logout) or when the broker stops; workers watch their stdin and clean up after themselves.
