#!/bin/sh
# Shared sshd entrypoint for the mica-mcp test targets.
# Reads test-only host keys / passwords / authorized_keys from /runtime and
# starts OpenSSH with a deterministic configuration.
set -eu

ROLE="${TARGET_ROLE:?TARGET_ROLE is required}"
FAMILY="${TARGET_FAMILY:-debian}"
RUNTIME_DIR="${RUNTIME_DIR:-/runtime}"
HOSTKEY_NAME="${HOSTKEY_NAME:-$ROLE}"
PASSWORD_AUTH="${SSHD_PASSWORD_AUTH:-yes}"
TARGET_USERS="${TARGET_USERS:-}"
AUTHORIZED_USERS="${AUTHORIZED_USERS:-}"

if [ ! -f "$RUNTIME_DIR/READY" ]; then
    echo "target-entrypoint: runtime fixtures missing in $RUNTIME_DIR" >&2
    exit 1
fi

HOSTKEY_SRC="$RUNTIME_DIR/hostkeys/${HOSTKEY_NAME}_ed25519_key"
if [ ! -f "$HOSTKEY_SRC" ]; then
    echo "target-entrypoint: missing host key $HOSTKEY_SRC" >&2
    exit 1
fi

mkdir -p /run/sshd /etc/ssh
cp "$HOSTKEY_SRC" /etc/ssh/ssh_host_ed25519_key
chmod 600 /etc/ssh/ssh_host_ed25519_key
rm -f /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key.pub

create_user() {
    u="$1"
    if id "$u" >/dev/null 2>&1; then
        return
    fi
    case "$FAMILY" in
        alpine)
            adduser -D -s /bin/sh "$u"
            ;;
        debian|rocky)
            useradd -m -s /bin/bash "$u"
            ;;
        *)
            echo "target-entrypoint: unknown family $FAMILY" >&2
            exit 1
            ;;
    esac
}

set_user_password() {
    u="$1"
    file="$2"
    pw=$(cat "$RUNTIME_DIR/passwords/$file")
    printf '%s:%s\n' "$u" "$pw" | chpasswd
}

for u in $TARGET_USERS; do
    create_user "$u"
done

if [ "$ROLE" = "bastion" ]; then
    set_user_password jump jump_pw
else
    set_user_password root root_pw
    for spec in \
        keyuser:keyuser_pw \
        pwuser:pwuser_pw \
        vaultuser:vaultuser_pw \
        ttyuser:ttyuser_pw \
        plainuser:plainuser_pw \
        nopass:nopass_pw; do
        u=${spec%%:*}
        file=${spec#*:}
        if id "$u" >/dev/null 2>&1; then
            set_user_password "$u" "$file"
        fi
    done
fi

if [ -n "$AUTHORIZED_USERS" ]; then
    key=$(cat "$RUNTIME_DIR/keys/id_ed25519.pub")
    for u in $AUTHORIZED_USERS; do
        home=$(awk -F: -v u="$u" '$1 == u {print $6}' /etc/passwd)
        if [ -z "$home" ]; then
            echo "target-entrypoint: no home directory for $u" >&2
            exit 1
        fi
        mkdir -p "$home/.ssh"
        chmod 700 "$home/.ssh"
        printf '%s\n' "$key" > "$home/.ssh/authorized_keys"
        chmod 600 "$home/.ssh/authorized_keys"
        chown "$u" "$home/.ssh" "$home/.ssh/authorized_keys"
        chmod go-w "$home"
    done
fi

if [ "$ROLE" != "bastion" ] && [ -d /etc/sudoers.d ]; then
    cat > /etc/sudoers.d/testenv <<'EOF'
keyuser ALL=(ALL:ALL) ALL
pwuser ALL=(ALL:ALL) ALL
vaultuser ALL=(ALL:ALL) ALL
ttyuser ALL=(ALL:ALL) ALL
nopass ALL=(ALL:ALL) NOPASSWD: ALL
Defaults:keyuser !tty_tickets
Defaults:ttyuser requiretty
EOF
    chmod 440 /etc/sudoers.d/testenv
fi

cat > /etc/ssh/sshd_config <<EOF
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/sshd.pid
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication ${PASSWORD_AUTH}
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowTcpForwarding yes
PermitTunnel no
PrintMotd no
UseDNS no
Subsystem sftp internal-sftp
LogLevel INFO
EOF
if [ "$FAMILY" != "alpine" ]; then
    echo "PrintLastLog no" >> /etc/ssh/sshd_config
    echo "UsePAM no" >> /etc/ssh/sshd_config
fi

sshd -t -f /etc/ssh/sshd_config
exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
