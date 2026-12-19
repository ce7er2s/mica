# Authentication and sudo credentials

## Credential model

Authentication and sudo are separate concerns. A session can log in with a key
and still have a sudo password for that login user.

```
Credential
  user            string
  ssh_auth        publickey { key_path | key_data } | password
  source          ssh_config | vault | static
  sudo_password   optional secret for this user
```

`sudo_password` lives only in server memory for the session lifetime. It may be
the same value as the SSH password when password auth is used, or it may come
from a separate Vault or static field when SSH uses a key. Secrets never appear
in tool responses, logs, or process argv. Passwords are passed via pipe, fd or
stdin. Static key data can be written to a `0600` temp file in the private
runtime directory and removed after use.

## Providers and order

The intended chain starts with `ssh_config`, which is faithful OpenSSH
behavior: config `User`, `IdentityFile`, `IdentitiesOnly`, ssh-agent,
`ProxyJump`, `known_hosts`, `keyboard-interactive` and so on. The system `ssh`
binary does the work.

Next is an optional `vault` provider, a thin HashiCorp Vault KV v2 lookup. It
is skipped silently when not configured or unavailable. Last is an optional
`static` provider backed by a local file for lab stands and hardcoded
credentials.

The exact fallback policy is still in `open-questions.md`. The proposed default
is to try the faithful `ssh_config` attempt first and fall back to Vault or
static after failure, or earlier when explicitly requested through
`preferred_auth` or per-target policy. Vault and static candidates may specify
a different `user`, which allows retries across OS images with different
default accounts.

## Vault provider

Only Vault KV v2 is used, with no hard dependency on a heavy SDK. A small HTTP
client is enough. Configuration comes from `VAULT_ADDR` and a token from the
environment or Vault Agent, plus an optional `VAULT_NAMESPACE`. If the address
or token is missing, or Vault is unreachable, the provider is skipped.

The path convention is `VAULT_SSH_PREFIX/<alias>`, where `VAULT_SSH_PREFIX`
defaults to `secret/ssh`. Accepted secret shapes are flexible:

```json
{
  "credentials": [
    { "user": "admin", "password": "s3cr3t", "sudo_password": "s3cr3t" },
    { "user": "root", "password": "another" }
  ]
}
```

A single credential object without the `credentials` list is also accepted.
Supported fields per entry are `user` or `login` (required), `password` for
password auth and default sudo password, `private_key` for PEM or OpenSSH
private key data, and `sudo_password` to override the password for sudo.

KV v2 means the HTTP API path contains `/data/data/...` and the client must
unwrap `data.data`. No assumption is made about "peer auth" beyond using
whatever token or agent the user already has in the environment. Specific
Vault auth methods are still an open question.

## Static provider

The static file is `~/.remote_mcp/auth.yaml` with mode `0600` and the same
credential shapes as Vault. A missing file is fine. It is the last fallback for
isolated lab stands.

## OpenSSH password fallback with askpass

Vault and static password credentials cannot be fed to normal `ssh` through
stdin. OpenSSH askpass is used instead. The server sets
`SSH_ASKPASS=<path to this binary in askpass mode>` and
`SSH_ASKPASS_REQUIRE=force`. The latter requires OpenSSH 8.4 or newer, which is
documented as a requirement.

The password is passed to the helper through a private temporary file in the
runtime directory with mode `0600`; the environment carries only the file path.
The secret is not in argv and not in an environment value, and the file is
removed after the authentication attempt. The askpass helper answers only
password prompts. If OpenSSH asks a host-key confirmation question, the helper
exits non-zero, so an unknown host key with `StrictHostKeyChecking=ask` fails
instead of being accepted automatically.

Key-only attempts run with `BatchMode=yes`, so ssh fails fast instead of waiting
for a human terminal. Host key checking itself remains governed by native
config options, including lab stands configured with
`StrictHostKeyChecking no` and `UserKnownHostsFile /dev/null`.

## Sudo handling

`handle_sudo: true` is accepted by `ssh_exec` and `ssh_shell_write`.

### Exec: deterministic sudo -S

For a non-root session with `handle_sudo=true`, the server first probes cached
credentials with a separate quick exec of `sudo -n true`.

If the probe succeeds, it runs `sudo -n -- sh -c <quoted command>` and does not
send any password to stdin. Otherwise, if `sudo_password` is available, it runs
`sudo -S -p '' -- sh -c <quoted command>`, writes `sudo_password + "\n"` to
stdin and closes stdin.

The probe matters because a valid sudo timestamp makes `sudo -S` skip reading
the password line, and that line would leak into the command's own stdin.

The current rules are: `handle_sudo=true` with non-empty command stdin is
rejected in the MVP with `unsupported_argument_combination`; a missing
`sudo_password` fails with `sudo_credentials_unavailable` before running; a
wrong password or refusal gives `sudo_auth_failed`; a sudoers `requiretty`
policy gives `sudo_requires_tty` and a PTY fallback is future work. A root
session skips the sudo wrapper and runs the command directly. Sudo resets the
environment by default, which is expected.

### Shell: armed prompt interception

In the interactive PTY shell, sudo prints a prompt into the terminal and reads
the password from `/dev/tty`. The server can intercept it.

`ssh_shell_write(shell_id, data, handle_sudo=true)` sends input and arms a
one-shot interceptor for the next sudo password prompt. A background reader for
the shell checks output for the prompt. When armed and matched, it writes
`sudo_password + "\n"` to the PTY, disarms, and records an event
`sudo_password_injected`. Sudo disables echo, so the password is not echoed into
terminal output.

If the prompt appears again after an injected password, the interceptor does
not loop. It disarms and records `sudo_auth_failed` so the caller sees the
failure instead of locking the account. If there is no `sudo_password`, the
write is not armed and no password is sent; a read result may include a warning
event.

Prompt recognition prefers a unique `SUDO_PROMPT` marker initialized in the
shell environment when a shell is opened with sudo support. That makes normal
`sudo` print an exact sentinel. The fallback is matching common sudo prompt
patterns such as `[sudo] password for ...:` and `Password:`.

The interceptor never auto-answers generic password prompts when not armed or
when the prompt does not look like sudo. This avoids leaking the sudo password
to `ssh`, `passwd` or custom prompts. Only the sudo password is injected; OTP
and multi-question prompts are not supported. Wrong-password retries and custom
prompts via `sudo -p` are best-effort in shell mode; `ssh_exec` with
`handle_sudo=true` is the robust path.
