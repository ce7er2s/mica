#!/bin/sh
# Generate test-only SSH keys, passwords, known_hosts, auth fixtures and ssh config
# for the mica-mcp test environment. Runs once in the compose `init` service.
set -eu

RUNTIME_DIR="${RUNTIME_DIR:-/runtime}"

if [ -f "$RUNTIME_DIR/READY" ] && [ "${FORCE_REGENERATE:-0}" != "1" ]; then
    echo "gen-runtime: fixtures already present in $RUNTIME_DIR"
    chmod 0777 "$RUNTIME_DIR" "$RUNTIME_DIR/keys" "$RUNTIME_DIR/hostkeys" "$RUNTIME_DIR/passwords" 2>/dev/null || true
    exit 0
fi

rm -rf "$RUNTIME_DIR/keys" "$RUNTIME_DIR/hostkeys" "$RUNTIME_DIR/passwords"
rm -f "$RUNTIME_DIR/ssh_config" "$RUNTIME_DIR/known_hosts" "$RUNTIME_DIR/known_hosts_mismatch" \
      "$RUNTIME_DIR/auth.yaml" "$RUNTIME_DIR/auth-config.yaml" "$RUNTIME_DIR/vault_secrets.json" \
      "$RUNTIME_DIR/vault_token" "$RUNTIME_DIR/env.sh" "$RUNTIME_DIR/READY"

mkdir -p "$RUNTIME_DIR/keys" "$RUNTIME_DIR/hostkeys" "$RUNTIME_DIR/passwords"

genpass() {
    head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

newpass() {
    name="$1"
    value=$(genpass)
    printf '%s\n' "$value" > "$RUNTIME_DIR/passwords/$name"
    chmod 600 "$RUNTIME_DIR/passwords/$name"
    printf '%s' "$value"
}

keyuser_pw=$(newpass keyuser_pw)
pwuser_pw=$(newpass pwuser_pw)
vaultuser_pw=$(newpass vaultuser_pw)
ttyuser_pw=$(newpass ttyuser_pw)
plainuser_pw=$(newpass plainuser_pw)
nopass_pw=$(newpass nopass_pw)
root_pw=$(newpass root_pw)
jump_pw=$(newpass jump_pw)
ghost_pw=$(newpass ghost_pw)
wrong_sudo=$(newpass wrong_sudo)
vault_token=$(genpass)
printf '%s\n' "$vault_token" > "$RUNTIME_DIR/vault_token"
chmod 600 "$RUNTIME_DIR/vault_token"

ssh-keygen -q -t ed25519 -N '' -C "mica-testenv-client" -f "$RUNTIME_DIR/keys/id_ed25519"
chmod 600 "$RUNTIME_DIR/keys/id_ed25519"
chmod 644 "$RUNTIME_DIR/keys/id_ed25519.pub"

for role in alpine debian rocky bastion; do
    ssh-keygen -q -t ed25519 -N '' -C "mica-testenv-$role" -f "$RUNTIME_DIR/hostkeys/${role}_ed25519_key"
    chmod 600 "$RUNTIME_DIR/hostkeys/${role}_ed25519_key"
    chmod 644 "$RUNTIME_DIR/hostkeys/${role}_ed25519_key.pub"
done
ssh-keygen -q -t ed25519 -N '' -C "mica-testenv-wrong" -f "$RUNTIME_DIR/hostkeys/wrong_ed25519_key"
chmod 600 "$RUNTIME_DIR/hostkeys/wrong_ed25519_key"
chmod 644 "$RUNTIME_DIR/hostkeys/wrong_ed25519_key.pub"

pubkey() {
    awk '{print $1 " " $2}' "$1.pub"
}

{
    printf 'alpine-target %s\n' "$(pubkey "$RUNTIME_DIR/hostkeys/alpine_ed25519_key")"
    printf 'debian-target %s\n' "$(pubkey "$RUNTIME_DIR/hostkeys/debian_ed25519_key")"
    printf 'rocky-target %s\n' "$(pubkey "$RUNTIME_DIR/hostkeys/rocky_ed25519_key")"
    printf 'bastion %s\n' "$(pubkey "$RUNTIME_DIR/hostkeys/bastion_ed25519_key")"
} > "$RUNTIME_DIR/known_hosts"
chmod 644 "$RUNTIME_DIR/known_hosts"

printf 'alpine-target %s\n' "$(pubkey "$RUNTIME_DIR/hostkeys/wrong_ed25519_key")" > "$RUNTIME_DIR/known_hosts_mismatch"
chmod 644 "$RUNTIME_DIR/known_hosts_mismatch"

cat > "$RUNTIME_DIR/auth.yaml" <<EOF
lab-debian:
  credentials:
    - user: keyuser
      private_key_path: /runtime/keys/id_ed25519
      sudo_password: "${keyuser_pw}"
lab-alpine:
  credentials:
    - user: keyuser
      password: "${keyuser_pw}"
      sudo_password: "${keyuser_pw}"
lab-static:
  credentials:
    - user: ghost
      password: "${ghost_pw}"
    - user: pwuser
      password: "${pwuser_pw}"
      sudo_password: "${pwuser_pw}"
lab-badsudo:
  credentials:
    - user: ghost
      password: "${ghost_pw}"
    - user: pwuser
      password: "${pwuser_pw}"
      sudo_password: "${wrong_sudo}"
lab-nopass:
  credentials:
    - user: nopass
      private_key_path: /runtime/keys/id_ed25519
      sudo_password: "${nopass_pw}"
lab-tty:
  credentials:
    - user: ttyuser
      private_key_path: /runtime/keys/id_ed25519
      sudo_password: "${ttyuser_pw}"
EOF
chmod 600 "$RUNTIME_DIR/auth.yaml"

cat > "$RUNTIME_DIR/vault_secrets.json" <<EOF
{
  "ssh/lab-vault": {
    "credentials": [
      {"user": "ghost", "password": "${ghost_pw}"},
      {"user": "vaultuser", "password": "${vaultuser_pw}", "sudo_password": "${vaultuser_pw}"}
    ]
  }
}
EOF
chmod 600 "$RUNTIME_DIR/vault_secrets.json"

cp /usr/local/share/testenv/ssh_config "$RUNTIME_DIR/ssh_config"
chmod 644 "$RUNTIME_DIR/ssh_config"

cp /usr/local/share/testenv/auth-config.yaml "$RUNTIME_DIR/auth-config.yaml"
chmod 644 "$RUNTIME_DIR/auth-config.yaml"

cat > "$RUNTIME_DIR/env.sh" <<EOF
export MICA_AUTH_CONFIG=/runtime/auth-config.yaml
export MICA_SSH_CONFIG=/runtime/ssh_config
EOF
chmod 600 "$RUNTIME_DIR/env.sh"

printf 'ready\n' > "$RUNTIME_DIR/READY"
chmod 644 "$RUNTIME_DIR/READY"
chmod 0777 "$RUNTIME_DIR" "$RUNTIME_DIR/keys" "$RUNTIME_DIR/hostkeys" "$RUNTIME_DIR/passwords"

echo "gen-runtime: generated test-only fixtures in $RUNTIME_DIR"
