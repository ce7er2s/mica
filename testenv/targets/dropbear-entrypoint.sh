#!/bin/sh
# Minimal dropbear entrypoint emulating old/BMC equipment:
# key-only root login, no SFTP subsystem, no tar binary.
set -eu

RUNTIME_DIR="${RUNTIME_DIR:-/runtime}"

if [ ! -f "$RUNTIME_DIR/READY" ]; then
    echo "dropbear-entrypoint: runtime fixtures missing in $RUNTIME_DIR" >&2
    exit 1
fi

mkdir -p /root/.ssh /etc/dropbear /run
cat "$RUNTIME_DIR/keys/id_ed25519.pub" > /root/.ssh/authorized_keys
chmod 700 /root/.ssh
chmod 600 /root/.ssh/authorized_keys
chown root:root /root/.ssh /root/.ssh/authorized_keys

grep -qx '/bin/ash' /etc/shells 2>/dev/null || echo '/bin/ash' >> /etc/shells
grep -qx '/bin/sh' /etc/shells 2>/dev/null || echo '/bin/sh' >> /etc/shells

if [ ! -f /etc/dropbear/dropbear_ed25519_host_key ]; then
    dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key >/dev/null
    chmod 600 /etc/dropbear/dropbear_ed25519_host_key
fi

exec /usr/sbin/dropbear -F -E -s -p 22 -P /run/dropbear.pid -r /etc/dropbear/dropbear_ed25519_host_key
