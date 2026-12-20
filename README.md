# mica

MCP server for working with SSH targets declared in `~/.ssh/config`. It keeps
stateful sessions over OpenSSH ControlMaster, exposes non-interactive `exec`,
interactive PTY shells, file transfer and sudo handling, and uses layered
credential providers (native OpenSSH, Vault KV, static file/literal/key
sources).

## MCP tools

- `ssh_list_targets` — list SSH targets exposed from `~/.ssh/config` with
  allowlist metadata and effective connection info.
- `ssh_connect` — connect to an exposed target and return a `session_id` for
  exec and file operations.
- `ssh_disconnect` — close a session, its SSH transport and child resources.
- `ssh_session_info` — show session state, cwd, capabilities and shell handles.
- `ssh_exec` — run a non-interactive command over a session exec channel,
  preserving cwd and exported environment across calls.
- `ssh_upload` — upload a file to a session target, choosing SFTP or shell
  stream automatically.
- `ssh_download` — download a file from a session target, choosing SFTP or
  shell stream automatically.
- `ssh_shell_open` — open an interactive PTY shell channel under a session and
  return a separate `shell_id`.
- `ssh_shell_write` — write raw input to an interactive shell channel.
- `ssh_shell_read` — read buffered terminal output from a shell channel.
- `ssh_shell_resize` — resize the PTY of a shell channel.
- `ssh_shell_close` — close a shell channel; the parent session stays alive.
- `ssh_list_sessions` — list active sessions for debugging.

## Auth credential providers

Credentials are configured in the `-auth-config` file (`MICA_AUTH_CONFIG` or
`~/.remote_mcp/auth-config.yaml`), which defines `sources`, `credentials`, and
an ordered `default` chain. A target's `# @mcp allow` directive can override
that chain with `auth=name1,name2`.

Supported credential types:

- `ssh_config` — faithful OpenSSH candidate; the system `ssh` resolves user,
  identity files, agent and proxy settings.
- `vault` — read credentials from a Vault KV v1 or v2 secret via a `vault`
  source.
- `json` — extract credentials from a JSON file source with jq selectors.
- `yaml` — extract credentials from a YAML file source with jq selectors.
- `file` — read the password (and optional sudo password) verbatim from local
  files.
- `plaintext` — use literal username/password/sudo password values from the
  config.
- `privkey` — use a local private key path or inline key data with a literal
  username.

See [design/auth.md](design/auth.md) for the full config format and behavior.

## Quickstart

```sh
make build        # build bin/mica-mcp
make run          # run the server locally
make test         # go test ./...
make vet          # go vet ./...
```

After `make build`, `bin/mica-mcp --version` prints the build version.
