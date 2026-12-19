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

## Provider composition and dependency injection

Credential lookup is split into three implementations of a small interface:

```go
type Provider interface {
    Name() string
    Candidates(ctx context.Context, alias string) []Credential
}
```

- `SSHConfigProvider` (`ssh_config`) emits the single faithful OpenSSH
  candidate. It adds no credential overrides and leaves config, keys, agent
  and proxy behavior to `ssh`.
- `VaultProvider` (`vault`) performs a KV v2 lookup. All settings are injected
  through `VaultConfig`: address, token, KV v2 mount/path prefix and HTTP
  client.
- `StaticProvider` (`static`) reads plaintext credentials from an injected
  YAML file path. A missing file yields no candidates.

`auth.Chain` holds an ordered slice of injected providers and concatenates
`Candidates` in that order. It has no implicit providers. `session.Manager`
receives an `*auth.Chain` in `ManagerConfig.AuthChain`; it does not read
`VAULT_*`, `MICA_AUTH_FILE`, config files or any other auth environment
variables, and it does not decide provider order.

The composition root is `cmd/mica-mcp/main.go` (`buildAuthChain`). It loads the
runtime provider config (or builds the default config when no file exists),
constructs the ordered providers and injects the chain into `session.Manager`.
Unit tests inject fake providers, `httptest` Vault servers, temporary YAML
fixtures and temporary runtime config files directly into the chain.

## Runtime provider configuration

Provider composition is configurable at runtime without rebuilding the binary.
An auth config file lists providers in application order:

```yaml
providers:
  - type: ssh_config
  - type: vault
    addr: http://127.0.0.1:8200
    token_file: ~/.vault-token
    prefix: secret/ssh
    http_timeout: 5s
  - type: static
    file: ~/.remote_mcp/auth.yaml
```

The same structure can be written as JSON. Config parsing is strict: unknown
top-level fields, unknown provider fields, unknown provider types and invalid
per-provider settings fail fast during startup with an error naming the
provider index and type. The order of the `providers` list is the provider
order; omit an entry to disable that provider.

Config file selection precedence:

1. `-auth-config <path>` CLI flag.
2. `MICA_AUTH_CONFIG` environment variable.
3. Default path `~/.remote_mcp/auth-config.yaml`.

The config is loaded at startup and reloaded for each new `ssh_connect`; edits
to providers, settings or order take effect for new sessions without rebuilding
or restarting the server. Existing sessions keep their credentials and
provider chain until they are disconnected. The session manager receives a
small loader callback from the composition root, so it still never reads env
or config files itself.

When the explicitly selected flag or environment path is missing or invalid,
startup fails. If the default path does not exist, the server uses the built-in
default chain (`ssh_config`, `vault` when `VAULT_ADDR` and a token are
configured, then `static`). A missing default config file is not an error; an
existing default config file with invalid content is.

Provider settings:

| Provider | Settings | Resolution / fallback |
| --- | --- | --- |
| `ssh_config` | none | Emits the faithful OpenSSH candidate. Any other setting is rejected. |
| `vault` | `addr` | Omitted value falls back to `VAULT_ADDR`. Required; must be an `http(s)` URL. |
| | `token` / `token_file` | Mutually exclusive. If neither is set, fall back to `VAULT_TOKEN`, then `~/.vault-token`. |
| | `prefix` | Omitted value falls back to `VAULT_SSH_PREFIX`, then `secret/ssh`. Must include a KV mount. |
| | `http_timeout` | Go duration string such as `5s`; default `5s`. Negative values are rejected. |
| `static` | `file` | Omitted value falls back to `MICA_AUTH_FILE`, then `~/.remote_mcp/auth.yaml`. Missing files yield no candidates. |

Explicit config values take precedence over environment fallbacks. `~/` paths
in `file` and `token_file` are expanded against the home directory. Vault
`token_file` read errors and empty token files fail startup for an explicitly
configured Vault provider.

## Providers and order

The built-in default chain (used when no runtime config file exists) starts
with `ssh_config`, which is faithful OpenSSH behavior: config `User`,
`IdentityFile`, `IdentitiesOnly`, ssh-agent, `ProxyJump`, `known_hosts`,
`keyboard-interactive` and so on. The system `ssh` binary does the work.

Next is an optional `vault` provider, a thin HashiCorp Vault KV v2 lookup. It
is included by default when `VAULT_ADDR` and a token are configured, and is
skipped silently when unavailable. Last is an optional `static` provider
backed by a local file for lab stands and hardcoded credentials. A runtime auth
config can reorder, disable or reconfigure any of these providers for the
session.

The exact fallback policy is still in `open-questions.md`. The proposed default
is to try the faithful `ssh_config` attempt first and fall back to Vault or
static after failure, or earlier when explicitly requested through
`preferred_auth` or per-target policy. Vault and static candidates may specify
a different `user`, which allows retries across OS images with different
default accounts.

## Configuration ownership

The composition root decides where configuration comes from; providers only
receive resolved settings from the runtime auth config or environment fallback.

- Native OpenSSH (`ssh_config`) uses `~/.ssh/config` (or the config passed via
  `--config`). `Host`, `User`, `IdentityFile`, `ProxyJump`, `known_hosts` and
  agent behavior stay in OpenSSH config. Native auth requires no entry in
  `~/.remote_mcp/auth.yaml`.
- Vault (`vault`) reads its resolved `addr`, `token`/`token_file`, `prefix` and
  `http_timeout` from the runtime auth config, with `VAULT_ADDR`,
  `VAULT_TOKEN`/`~/.vault-token` and `VAULT_SSH_PREFIX` as fallbacks when
  fields are omitted. Secrets live in Vault KV v2 at `<prefix>/<alias>`. The
  provider receives the resolved address, token, prefix and HTTP client through
  `VaultConfig`.
- Static (`static`) plaintext credentials are manually maintained in
  `~/.remote_mcp/auth.yaml` (mode `0600`) or a configured/`MICA_AUTH_FILE`
  path. The composition root resolves the path from the runtime auth config and
  passes it to `StaticProvider`.

If Vault is not configured or unreachable, its provider yields no candidates.
A missing static file likewise yields no candidates.

## Vault provider

Only Vault KV v2 is used, with no hard dependency on a heavy SDK. A small HTTP
client is enough. The provider is configured through injected `VaultConfig`
values (`Addr`, `Token`, `Prefix`, `HTTPClient`); it does not read
`VAULT_*` variables itself. `VAULT_NAMESPACE` is not implemented yet. If the
address or token is missing, or Vault is unreachable, the provider is skipped.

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

The static file is `~/.remote_mcp/auth.yaml` (or `MICA_AUTH_FILE`) with mode
`0600` and the same credential shapes as Vault. It is manually maintained and
passed to `StaticProvider` as an injected path. A missing file is fine. It is
the last fallback for isolated lab stands, and native `ssh_config` targets do
not need an entry here.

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

Prompt recognition matches common sudo prompt patterns such as
`[sudo] password for ...:` and `password for ...:`. A unique `SUDO_PROMPT`
marker could make this deterministic later; it is not required for the initial
implementation.

The interceptor never auto-answers generic password prompts when not armed or
when the prompt does not look like sudo. This avoids leaking the sudo password
to `ssh`, `passwd` or custom prompts. Only the sudo password is injected; OTP
and multi-question prompts are not supported. Wrong-password retries and custom
prompts via `sudo -p` are best-effort in shell mode; `ssh_exec` with
`handle_sudo=true` is the robust path.
