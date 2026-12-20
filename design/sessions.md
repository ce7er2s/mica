# Sessions, exec and shell

## Handles

There are two distinct handle types, deliberately not interchangeable:

```
session_id : UUID  — one SSH transport + exec context + file operations
shell_id   : UUID  — one dedicated interactive PTY channel under a session
```

`ssh_exec`, `ssh_upload`, `ssh_download`, `ssh_session_info` and
`ssh_disconnect` take a `session_id`. `ssh_shell_write`, `ssh_shell_read`,
`ssh_shell_resize` and `ssh_shell_close` take a `shell_id`. Passing a shell id
to an exec or file tool, or the other way around, is a validation error with an
explicit detail.

The reason for separate ids is that `ssh_exec` keeps a server-side logical
`cwd` in session metadata, while a PTY shell keeps all its state (cwd, exported
variables, running processes) inside the remote shell process. One shared uuid
would make it unclear which state or channel a call refers to.

## Session

The server keeps these fields per session:

```
Session
  id                UUID
  alias             allowed target alias
  ssh_transport     OpenSSH ControlMaster socket and process
  user              effective login user
  auth_source       ssh_config | vault | static
  sudo_password     optional bytes, never logged or returned
  is_root           bool, optional or lazy
  cwd               absolute path or null (login shell default)
  created_at
  last_activity_at
  idle_ttl_sec      default 600
  env               exported environment snapshot (map)
  capabilities      sftp/tar/gzip/zstd and tool-availability cache
  shells            map of shell_id to ShellChannel
  lock              serializes exec context mutations
```

Initial `cwd` is null, meaning the remote login home. The first exec wrapper
resolves and stores the absolute `cwd`. `ssh_exec` with an explicit `cwd`
overrides the starting directory for that call, and the final directory is
stored back. A relative `cwd` resolves against the current session `cwd`; `~`
and `~/...` expand against the remote home directory.

The server owns and reliably maintains both `cwd` and exported environment
across exec calls in the same `session_id`. This is server-side session state,
not a hidden persistent shell. Aliases and shell functions are not preserved;
only working directory and exported environment are.

The `env` argument of `ssh_exec` merges variables into the session environment
before the command runs, so they persist for subsequent exec calls. To change
only one command, use shell syntax such as `FOO=bar command`; to remove a
variable, run `unset FOO` or pass the change explicitly.

## Exec

Each call opens a one-shot exec channel as a new `ssh -S <control> ...` process
over the session transport. There is no PTY.

The remote wrapper contract is roughly:

```sh
cd -- <quoted cwd> || exit 99
<optional env assignments>
<user command>
rc=$?
printf '\n%s\n' "<per-call random cwd marker>: $PWD"
exit $rc
```

Standard output and standard error stay separate, and the exit code comes from
the ssh process. The cwd marker line is generated per call, stripped from
stdout and used to update session `cwd`. If the marker is missing, for example
because the command replaced the shell, died or timed out, `cwd` stays
unchanged.

The user command is executed inside the same POSIX `sh` wrapper via `eval`, not
in a child subshell. That way `cd`, `export` and `unset` inside the command do
change the wrapper's state. The command text is shell-quoted safely, so
multiline commands and arbitrary quoting work.

After the command finishes, the wrapper emits a per-call random framed metadata
trailer containing the final working directory and a snapshot of exported
environment (`env -0` when supported, otherwise a shell-quoted `export -p`
fallback). The server strips the trailer from stdout, parses it, and updates
session `cwd` and `env`. Volatile variables such as `PWD`, `OLDPWD`, `SHLVL`,
`_` and `SSH_*` are not stored; cwd is kept separately.

If the trailer is missing, for example because the command used `exec` or
killed the wrapper shell, the previous `cwd` and `env` are kept and the result
has `state_persisted: false`. Otherwise the context update and the command
exit code are returned together.

`stdin` may be text or base64 bytes fed to the channel. It is not supported
together with `handle_sudo` in the MVP and returns an explicit error.

On `timeout_sec` expiry, or when the request context is canceled, the local
ssh process group is killed. Subprocess stdio is owned by the server through
explicit pipes and reader goroutines rather than relying on `os/exec`'s
internal copy goroutines; the parent read ends are closed to unblock the
readers, and the call waits only for the local process to exit, not for remote
pipe EOF (a multiplexed ControlMaster can hold inherited pipe descriptors open
until the remote channel ends). On timeout the call returns partial output with
`timed_out: true` and `exit_code: null`; on cancellation it returns the context
error. The session transport stays alive and healthy. Remote stream commands
and `sftp` use the same explicit-pipe cancellation path.

Output is limited per stream, one mebibyte each by default. Excess output is
dropped and flagged with `stdout_truncated` or `stderr_truncated`.

Exec calls on one session are serialized with the session lock so the shared
`cwd` cannot race. Shell channels are independent of the exec lock.

## Shell

`ssh_shell_open(session_id, cols, rows)` creates a dedicated PTY channel on the
same transport. It is implemented as a long-lived `ssh -tt ...` wrapped in a
local PTY so window-size changes can be forwarded.

Shell IO is raw terminal bytes: ANSI codes, echo and control characters are
preserved. There is no prompt parsing or sentinel injection.

The server runs a background reader per shell so the remote PTY never blocks on
a full buffer. `ssh_shell_read` returns buffered output plus anything newly
arrived within `timeout_ms`.

Shell state, including cwd, environment and jobs, lives only in the remote
shell process. It is not reflected in the session exec context, and the exec
context does not affect the shell.

Shell activity from writes, reads and arriving output extends the session idle
TTL. `ssh_shell_close` closes the PTY channel and leaves the session alive.
`ssh_disconnect(session_id)` cascades and closes all shell channels.

`handle_sudo` on shell writes is described in `auth.md`. It arms a one-shot
prompt interceptor and is not a general password responder.

## Lifecycle and limits

The idle TTL is 600 seconds by default. Every exec, file or shell activity
touches the session. An optional absolute TTL is off by default. Resource
limits such as maximum live sessions can be added as a safety guard, but the
primary deployment is one stdio server per agent.

Cleanup closes shell channels, kills process groups, closes the ControlMaster
with `ssh -O exit` and removes the control socket.

If the transport dies because of a network drop or remote reboot, the next
operation returns `session_dead` and the agent must reconnect. There is no
silent reconnect in the MVP.

Expired or removed handles return `session_expired` or `session_not_found`.
