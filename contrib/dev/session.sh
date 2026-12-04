#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Mycroft Technologies Inc.

# dev stand-in for startplasma-wayland, for running the daemon as a normal user.
# bare headless kwin + krdpserver on a private bus, so it can't touch your real session.
# no plasma shell, open apps with WAYLAND_DISPLAY=securesession-$SECURESESSIOND_RDP_PORT.
dir=$(dirname "$(readlink -f "$0")")

if [ "$1" = krdp ]; then
    export XDG_CONFIG_DIRS="$dir/xdg:/etc/xdg"
    tls="$XDG_RUNTIME_DIR/securesession-tls-$SECURESESSIOND_RDP_PORT"
    mkdir -p -m 700 "$tls"
    openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=securesession \
        -keyout "$tls/tls.key" -out "$tls/tls.crt" 2>/dev/null
    exec krdpserver --plasma --address 127.0.0.1 --port "$SECURESESSIOND_RDP_PORT" \
        --certificate "$tls/tls.crt" --certificate-key "$tls/tls.key"
fi

unset DISPLAY WAYLAND_DISPLAY
export QT_QPA_PLATFORM=wayland
exec dbus-run-session -- kwin_wayland $SECURESESSIOND_KWIN_ARGS \
    --socket "securesession-$SECURESESSIOND_RDP_PORT" "$dir/krdp.sh"
