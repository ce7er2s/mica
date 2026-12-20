# Authentication and sudo credentials

## Credential model

Authentication and sudo are separate concerns. A session can log in with a key
and still have a sudo password for that login user.

```
Credential (resolved candidate)
  Name            configured credential definition name
  Type            ssh_config | vault | json | yaml | file | plaintext | privkey
  User            login user; empty for the native ssh_config candidate
  AuthMethod      ssh_config | publickey | password
  PrivateKey      optional inline key data
  PrivateKeyPath  optional key file path
  Password        optional password
  SudoPassword    optional secret for this user
```

The credential `Name` is the stable identity used by per-target `auth=` chains,
`preferred_auth`, error details and the session `auth_source` field. A
credential definition can resolve multiple candidates (for example password
and private key selectors both present, or a target chain listing the same
name more than once); candidates are attempted in order.

`sudo_password` lives only in server memory for the session lifetime. It may be
the same value as the SSH password when password auth is used, or it may come
from a separate Vault/source field or literal. Secrets never appear in tool
responses, logs, or process argv. Passwords are passed via pipe, fd or stdin.
Static key data can be written to a `0600` temp file in the private runtime
directory and removed after use.

## Runtime configuration format

The runtime auth config is YAML or JSON with strict field parsing (unknown
fields fail). It has four top-level sections and requires `version: 1`:

```yaml
version: 1

sources:
  vault-main:
    type: vault
    address: http://127.0.0.1:8200
    token_file: ~/.vault-token
    mount: secret              # default: secret
    version: v2                # default: v2; also v1
    http_timeout: 5s           # default: 5s
  static-files:
    type: yaml
    path: ~/.remote_mcp/auth.yaml

credentials:
  - name: native
    type: ssh_config

  - name: vault-admin
    type: vault
    source: vault-main
    path: ssh/{alias}
    username: .credentials[0].user
    password: .credentials[0].password
    sudo_password: .credentials[0].sudo_password

  - name: file-pass
    type: file
    username: deploy
    path: ~/.remote_mcp/deploy.pass
    sudo_password_path: ~/.remote_mcp/deploy.sudo

  - name: plain-pass
    type: plaintext
    username: lab
    password: lab-secret
    sudo_password: lab-secret

  - name: key
    type: privkey
    username: deploy
    private_key_path: ~/.ssh/id_ed25519

default:
  - native
  - vault-admin
```

### Sources

Sources are shared named definitions. Multiple credentials referencing the same
source use one resolved connection/client or one parsed JSON/YAML document;
Vault requests for the same source and path within one `ssh_connect` resolution
are cached.

| Source type | Fields | Resolution |
| --- | --- | --- |
| `vault` | `address` (required, `http(s)` URL), `token` or `token_file` (mutually exclusive, one required; `~/` expanded in `token_file`), `mount` (default `secret`, single path segment), `version` (`v2` default or `v1`), `http_timeout` (Go duration, default `5s`, negative rejected) | Vault HTTP API only. KV v2 uses `GET /v1/<mount>/data/<path>` and applies selectors to response `data.data`; KV v1 uses `GET /v1/<mount>/<path>` and applies selectors to response `data`. No raw URL mode. |
| `json` | `path` (required; `~/` expanded) | File parsed as JSON and converted to a jq input value. A missing or invalid file yields no candidates. |
| `yaml` | `path` (required; `~/` expanded) | File parsed as YAML, normalized to JSON-compatible values. A missing or invalid file yields no candidates. |

### Credentials

`credentials` is an ordered list of named definitions. Names must be non-empty,
unique, and free of whitespace, commas and `=`. Unknown credential types,
duplicate names, missing source references, wrong source types and fields not
accepted by the credential type fail config load.

The initial config validation also compiles every jq selector, so syntax errors
fail fast at startup or on reload.

| Credential type | Fields | Behavior |
| --- | --- | --- |
| `ssh_config` | none | Emits the faithful OpenSSH candidate. Any other setting is rejected. The system `ssh` resolves User, IdentityFile, agent, ProxyJump and so on. |
| `vault` | `source` (must reference a `vault` source), `path` (required, supports `{alias}` template), selectors: `username` (required), `password` and/or `private_key` (at least one), `sudo_password` (optional) | Selector values are jq expressions applied to the unwrapped KV payload. A selector is either a shorthand string (using the credential `path`) or an object `{path, selector}` to read from a split/different secret path. |
| `json` / `yaml` | `source` (must reference a source of the same type), selectors: `username` (required), `password` and/or `private_key` (at least one), `sudo_password` (optional) | Selectors are jq expressions over the parsed file content converted to JSON. A selector is a shorthand string or an object `{source, selector}` to move an individual field to another `json`/`yaml` source. |
| `file` | `username` (literal, required), `path` (raw password file, required), `sudo_password_path` (optional) | Password file content is used verbatim after trimming trailing CR/LF only. No formatting or parsing is applied. A missing/empty password file yields no candidate; a missing/empty sudo file means no sudo password. |
| `plaintext` | `username` (literal, required), `password` (literal, required), `sudo_password` (literal, optional) | Literal values are kept exactly as written. |
| `privkey` | `username` (literal, required), `private_key_path` or `private_key` (mutually exclusive, one required; `~/` expanded in path), `sudo_password` (literal, optional) | Emits a public-key candidate with the path or inline key data. |

For `vault`, `json` and `yaml` credentials:

- Selectors are evaluated with pure-Go `gojq`; no `jq` binary is invoked.
  Nested and array expressions such as `.username`, `.credentials[0].username`
  and `.["lab-1"].config.password` are supported.
- Each selector uses the first result of its expression. A missing result,
  `null`, empty string or non-string value fails extraction.
- Required selector extraction failure skips that candidate, not the whole
  chain: other credentials, or another secret field in the same definition, may
  still produce a candidate.
- `sudo_password` is optional. A missing/null/invalid sudo selector means "no
  sudo password", not an invalid candidate.
- Definitions are explicit pairs; there are no cartesian products across
  multiple usernames/passwords. If both `password` and `private_key` selectors
  extract successfully, the credential emits a public-key candidate followed
  by a password candidate.
- Selector object keys are strict: Vault allows `path` and `selector`;
  `json`/`yaml` allow `source` and `selector`; other keys or applying `path`
  to file selectors / `source` to Vault selectors are rejected.

### Default chain and target override

`default` is an ordered list of credential names used for targets whose
`# @mcp allow` directive has no `auth=` setting. Unknown names in `default`
fail config load. Explicit `default: []` means no default candidates. If the
`default` key is omitted, all credentials in definition order are used.

Every `auth=` name is resolved when connecting. Unknown names produce a clear
connect-time `invalid_argument` error naming the target and unknown credential;
the manager never silently falls back to the default chain or remaining names.

## Provider composition and dependency injection

Credential resolution is split into providers built from the config:

- the `ssh_config` provider emits the faithful OpenSSH candidate;
- shared Vault sources implement a thin HTTP KV v1/v2 lookup;
- shared JSON/YAML sources parse a local file once per loaded config;
- file/plaintext/privkey providers emit literal candidates.

`auth.Registry` maps credential names to providers and resolves an ordered
chain (default or per-target override) into candidates. The composition root
is `cmd/mica-mcp/main.go` (`buildAuthRegistry`). It loads the runtime auth
config and injects the registry into `session.Manager` via
`ManagerConfig.AuthRegistry`, plus a loader callback in
`ManagerConfig.AuthRegistryLoader`. `session.Manager` does not read
`VAULT_*`, `MICA_AUTH_*`, config files or any other auth environment
variables, and it does not decide credential order.

The config is loaded at startup and reloaded for each new `ssh_connect`; edits
to sources, credentials, selectors, default chain or settings take effect for
new sessions without rebuilding or restarting the server. Existing sessions
keep their credentials and sudo secret until they are disconnected.

Config file selection precedence:

1. `-auth-config <path>` CLI flag.
2. `MICA_AUTH_CONFIG` environment variable.
3. Default path `~/.remote_mcp/auth-config.yaml`.

When the explicitly selected flag or environment path is missing or invalid,
startup fails. If the default path does not exist, the server uses the built-in
no-config fallback: faithful `ssh_config`, then legacy env-based Vault when
`VAULT_ADDR` and a token are configured, then the legacy static YAML map file
from `MICA_AUTH_FILE` or `~/.remote_mcp/auth.yaml`. A missing default config
file is not an error; an existing default config file with invalid content is.

### Unit testing seams

Unit tests inject fake `httptest` Vault servers, temporary JSON/YAML/file
fixtures, temporary runtime config files and custom `ConfigEnv.HTTPClient`
directly. `auth.ParseConfig`, `auth.BuildRegistry`, `auth.LoadRegistryFromFile`
and `auth.DefaultRegistry` are the main constructors; providers never discover
config or environment themselves.

## Native OpenSSH and askpass

The built-in `ssh_config` candidate leaves config, keys, agent and proxy
behavior to `ssh`. Native targets need only `~/.ssh/config` and no credential
entry if they use the default chain containing `ssh_config`.

Password credentials cannot be fed to normal `ssh` through stdin. OpenSSH
askpass is used instead. The server sets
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

## Retry and preferred_auth

The manager tries resolved candidates in order. Each failed candidate records
`source` (credential name), optional `user`, error code and message in the
`auth_failed` details. Re-listing the same credential name in a target chain or
default chain deliberately repeats that attempt. Multiple candidates from
different users support retries across OS images with different default
accounts; when a session succeeds, sudo resolution still scans the whole
resolved chain for a matching username's `sudo_password` (or password fallback)
so a native `ssh_config` login can use sudo credentials supplied by another
credential in the chain.

`preferred_auth` on `ssh_connect` reorders matching candidates to the front. A
value matches a credential name or a credential type. If no resolved
candidate matches, the call fails with `invalid_argument` rather than silently
ignoring the preference.

## Vault notes

Only Vault KV v2/v1 HTTP API reads are implemented, with no heavy SDK
dependency. The source is configured through injected values (`address`,
`token`/`token_file`, `mount`, `version`, `http_timeout`, and an injected
`http.Client`); it never reads `VAULT_*` variables itself. `VAULT_NAMESPACE` is
not implemented.

The path is credential-defined, commonly `ssh/{alias}`, with `{alias}`
replaced by the target alias at resolution time and each path segment URL
escaped. Field objects `{path, selector}` can read login and secret material
from different paths. Missing paths, HTTP failures, invalid JSON or missing
selectors simply yield no candidate for that credential so later credentials
can still succeed.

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
