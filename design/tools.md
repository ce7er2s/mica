# Tool API (paper stage)

JSON field names use snake_case. Tool results are serialized as JSON in MCP
`TextContent`. On failure the result has MCP `isError: true` and this body:

```json
{
  "error": {
    "code": "session_not_found",
    "message": "Session not found or already expired",
    "details": {}
  }
}
```

Success results contain the documented fields directly, without a wrapper.

Both handles are opaque UUID strings:

```
SessionId = string
ShellId   = string
```

A `ShellId` is rejected where a `SessionId` is expected and vice versa.

## ssh_list_targets

Lists allowed targets from `~/.ssh/config` under the default-deny allowlist.

Arguments:

```
{
  "tag": string | null      // optional exact tag filter
}
```

Result:

```json
{
  "targets": [
    {
      "alias": "lab-bmc-1",
      "description": "BMC for lab stand 1",
      "tags": ["lab", "bmc"],
      "hostname": "10.0.0.51",
      "user": "root",
      "port": 22,
      "proxy_via": null,
      "host_key_verification": "disabled",
      "transfer_mode": "stream",
      "auth_chain": [],
      "warnings": ["host_key_verification_disabled"]
    }
  ]
}
```

## ssh_connect

Creates a session with SSH transport, exec context and file operations.

Arguments:

```
{
  "alias": string,
  "preferred_auth": string | null
}
```

`preferred_auth` is an optional credential name or credential type from the
runtime auth config. Matching candidates are moved to the front of the
attempt order; if no candidate for the target matches, the call fails with
`invalid_argument` instead of silently ignoring the preference.

Result:

```json
{
  "session_id": "8d0f0c1e-...",
  "alias": "lab-app-1",
  "user": "deploy",
  "auth_source": "ssh_config",
  "host_key_verification": "enabled",
  "warnings": []
}
```

Errors: `target_not_found`, `target_not_allowed`, `auth_no_candidates`,
`auth_failed`, `host_key_verification_failed`, `connection_failed`.

## ssh_disconnect

Closes a session, its transport and all child shell channels and transfers.

Arguments:

```
{ "session_id": SessionId }
```

Result:

```json
{ "closed": true, "closed_shells": 1 }
```

## ssh_session_info

Arguments:

```
{ "session_id": SessionId }
```

Result:

```json
{
  "session_id": "8d0f0c1e-...",
  "alias": "lab-app-1",
  "user": "deploy",
  "auth_source": "ssh_config",
  "is_root": false,
  "cwd": "/home/deploy",
  "alive": true,
  "created_at": "2025-01-01T00:00:00Z",
  "last_activity_at": "2025-01-01T00:00:10Z",
  "idle_ttl_sec": 600,
  "host_key_verification": "enabled",
  "warnings": [],
  "shells": [
    {
      "shell_id": "0a63a3f1-...",
      "cols": 80,
      "rows": 24,
      "closed": false
    }
  ],
  "capabilities": {
    "sftp": true,
    "tar": true,
    "gzip": true,
    "zstd": false
  }
}
```

`cwd` is null until the first exec resolves it. `is_root` may be null if it has
not been detected yet.

## ssh_exec

Runs one command in a new exec channel without a PTY. The session `cwd` is
preserved between calls.

Arguments:

```json
{
  "session_id": "8d0f0c1e-...",
  "command": "systemctl status nginx",
  "cwd": null,
  "env": null,
  "stdin": null,
  "stdin_base64": null,
  "timeout_sec": 30,
  "handle_sudo": false,
  "max_output_bytes": 1048576
}
```

`cwd` is an optional per-call starting directory. The default is the session
`cwd`, or login home if unset. The final directory is stored back into the
session. `env` is a string map merged into the session environment before the
command runs, so those variables persist for later exec calls; use shell syntax
like `FOO=bar command` for a one-command override. `stdin` as UTF-8 text and
`stdin_base64` as bytes are mutually exclusive. `handle_sudo=true` with
non-empty stdin is rejected in the MVP. `max_output_bytes` applies to stdout
and stderr separately.

Result:

```json
{
  "exit_code": 0,
  "stdout": "active (running)\n",
  "stderr": "",
  "stdout_truncated": false,
  "stderr_truncated": false,
  "cwd": "/home/deploy",
  "state_persisted": true,
  "timed_out": false,
  "duration_ms": 42,
  "sudo_mode": "none"
}
```

`exit_code` is null when the command was killed or timed out. `timed_out=true`
returns partial output and the session stays alive. `state_persisted` is false
when cwd/env metadata could not be captured (for example the command used
`exec` or killed the wrapper); the previous context is kept. `sudo_mode` is one
of `none`, `cached` or `password`.

Errors: `session_not_found`, `session_expired`, `session_dead`,
`sudo_credentials_unavailable`, `sudo_auth_failed`, `sudo_requires_tty`,
`unsupported_argument_combination`, `exec_failed`.

## Shell tools

A shell is a dedicated raw PTY channel under a session. Normal automation uses
`ssh_exec`; shell is for genuinely interactive programs. State such as cwd,
environment and jobs lives in the remote shell process, not in session
metadata.

### ssh_shell_open

Arguments:

```json
{ "session_id": "8d0f0c1e-...", "cols": 80, "rows": 24 }
```

Result:

```json
{ "shell_id": "0a63a3f1-...", "cols": 80, "rows": 24 }
```

### ssh_shell_write

Arguments:

```json
{
  "shell_id": "0a63a3f1-...",
  "data": "ls -la\n",
  "handle_sudo": false
}
```

`handle_sudo=true` arms a one-shot sudo-prompt interceptor for the session
user's password. See `auth.md`.

Result:

```json
{ "written_bytes": 7, "sudo_armed": false }
```

### ssh_shell_read

Arguments:

```json
{
  "shell_id": "0a63a3f1-...",
  "timeout_ms": 1000,
  "max_bytes": 65536
}
```

Waits up to `timeout_ms` for new output; a timeout is not an error.

Result:

```json
{
  "data": "total 8\n...",
  "closed": false,
  "events": []
}
```

Possible events:

```json
{ "type": "sudo_password_injected" }
{ "type": "sudo_auth_failed", "message": "password rejected or prompt repeated" }
{ "type": "sudo_credentials_unavailable" }
```

`data` is raw terminal output decoded as UTF-8 with replacement on invalid
bytes. ANSI sequences and echo are preserved. `exit_status` may be included
when `closed=true` if OpenSSH provides it.

### ssh_shell_resize

Arguments:

```json
{ "shell_id": "0a63a3f1-...", "cols": 120, "rows": 40 }
```

Result:

```json
{ "ok": true }
```

### ssh_shell_close

Arguments:

```json
{ "shell_id": "0a63a3f1-...", "force": false }
```

Result:

```json
{ "closed": true }
```

Shell errors: `shell_not_found`, `shell_closed`, `session_not_found`,
`session_expired`, `session_dead`.

## ssh_upload

Uploads one or more files, or a directory archive, to a target.

Arguments, exactly one data source:

```json
{
  "session_id": "8d0f0c1e-...",
  "remote_path": "/tmp/app.tar.zst",
  "local_path": null,
  "content": null,
  "content_base64": null,
  "mode": "0644",
  "transfer": "auto",
  "compression": "auto"
}
```

`local_path` is preferred for real files and builds. It accepts a path or a
shell-style wildcard pattern; wildcard expansion and cp-like destination
semantics are described in `files.md`. If it selects a directory or multiple
files, the server archives the selection into a tar stream. `content` and `content_base64` are for small inline payloads and do not
accept wildcards.

`transfer` is `auto`, `sftp` or `stream` and overrides the target directive.
`compression` applies to tar archives and is `auto` (default), `none`, `gzip`
or `zstd`. Explicit compression that is unavailable on either side fails with
`compression_unavailable`.

Result:

```json
{
  "remote_path": "/tmp/app.tar.zst",
  "bytes": 421337,
  "matched_count": 3,
  "transfer": "stream",
  "archive": {
    "format": "tar",
    "compression": "zstd"
  }
}
```

`archive` is null for a regular single-file transfer. `matched_count` is the
number of selected local paths.

## ssh_download

Downloads one or more files, or a directory archive, from a target.

Arguments:

```json
{
  "session_id": "8d0f0c1e-...",
  "remote_path": "/etc/nginx/*.conf",
  "local_path": "/tmp/nginx-conf",
  "transfer": "auto",
  "compression": "auto"
}
```

`remote_path` accepts a path or a shell-style wildcard pattern. It may select a
directory. `local_path` is the local destination and is required for
directories or multiple matches.

With `local_path` the server writes locally using temp plus rename and returns
metadata only. Without `local_path` it returns `content_base64` only for a
single regular file below the inline limit; larger files or multi-file results
fail with `inline_content_too_large`. Directory and multi-file downloads use a
remote tar stream and the same `compression` strategies as upload.

Result for a single file:

```json
{
  "remote_path": "/etc/nginx/nginx.conf",
  "bytes": 1234,
  "matched_count": 1,
  "transfer": "sftp",
  "local_path": "/tmp/nginx.conf",
  "content_base64": null,
  "archive": null
}
```

For an archive transfer, `archive` is `{ "format": "tar", "compression": "..." }`.

Errors: `path_invalid`, `no_files_matched`, `destination_not_directory`,
`tar_unavailable`, `compression_unavailable`, `local_io_error`,
`transfer_failed`, `inline_content_too_large`, `session_not_found`,
`session_dead`.

## Optional or later tools

`ssh_list_sessions` could give a debug view of active sessions for the current
client: `{ "sessions": [{ "session_id", "alias", "user", "cwd", "created_at",
"last_activity_at", "shell_count" }] }`.

`ssh_read_file` and `ssh_write_file` could be thin inline helpers if download
and upload prove awkward for harnesses without local file tools.

`ssh_shell_expect` is intentionally not planned. Prompt parsing is not a
supported contract.

## Error codes

```
target_not_found                  alias not in allowed config catalog
target_not_allowed                alias exists but has no @mcp allow
auth_no_candidates                no credential candidates available
auth_failed                       all auth attempts failed
host_key_verification_failed      unknown/mismatch or prompt refused
connection_failed                 network or ssh connection error
session_not_found                 unknown session id
session_expired                   session passed idle or absolute TTL
session_dead                      transport dropped or broken
shell_not_found                   unknown shell id
shell_closed                      shell channel already closed
exec_timeout                      reserved; normal case uses timed_out flag
sudo_credentials_unavailable      handle_sudo requested but no password stored
sudo_auth_failed                  sudo password rejected
sudo_requires_tty                 sudo policy demands a terminal
unsupported_argument_combination  e.g. handle_sudo with non-empty stdin
invalid_argument                  malformed argument or environment name
path_invalid                      empty or unsafe remote/local path
no_files_matched                  wildcard pattern matched no source files
destination_not_directory         multi-file or directory source needs dir dest
tar_unavailable                   tar missing where archive transfer requires it
compression_unavailable           requested compressor missing on one side
local_io_error                    local filesystem error
transfer_failed                   SFTP or stream transfer failed
inline_content_too_large          inline payload or file exceeds limit
internal_error                    unexpected server error
```

`exec_failed` may be used for failures before or after command execution that
do not fit a more specific code.
