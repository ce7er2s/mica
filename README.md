# mica

MCP server for working with SSH targets declared in `~/.ssh/config`. It keeps
stateful sessions over OpenSSH ControlMaster, exposes non-interactive `exec`,
interactive PTY shells, file transfer and sudo handling, and uses layered
credential providers (native OpenSSH, Vault KV v2, static passwords).

## MCP tools

- `ssh_list_targets`
- `ssh_connect`
- `ssh_disconnect`
- `ssh_session_info`
- `ssh_exec`
- `ssh_upload`
- `ssh_download`
- `ssh_shell_open`
- `ssh_shell_write`
- `ssh_shell_read`
- `ssh_shell_resize`
- `ssh_shell_close`
- `ssh_list_sessions`
