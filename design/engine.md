# Engine: Go server and system OpenSSH

## Runtime shape

Single Go binary, no CGO, no Python runtime. The MVP MCP transport is stdio,
with JSON-RPC over stdin and stdout. Logs go only to stderr because stdout is
reserved for protocol traffic. On stdin EOF or a signal the server closes all
shells and disposes sessions.

A unix-socket daemon and multi-client mode are out of scope. The primary
scenario is one server process per agent over stdio.

Proposed package layout:

```
cmd/remote-mcp/            entrypoint, stdio MCP server, askpass subcommand
internal/sshconfig/        raw ~/.ssh/config parser, @mcp directives, Include
internal/targets/          allowed target catalog, ssh -G profiles
internal/auth/             credential chain, vault client, static file, askpass
internal/session/          session manager, handles, TTL, locks, capabilities
internal/sshrunner/        ControlMaster, exec, shell/PTY, stream channels
internal/transfer/         SFTP, shell-stream, tar archives, compression
internal/mcpapi/           tool definitions and response/error mapping
internal/audit/            structured audit logging without secrets
```

## OpenSSH ControlMaster per session

Each `session_id` has one long-lived master connection reused by all channels:

```
ssh -M -S <control_socket> -N <alias>
```

Exact flags will be tuned during implementation. The master process is owned and
supervised by the Go server. The control socket lives in a private runtime
directory, either `$XDG_RUNTIME_DIR/remote-mcp/<session_id>.sock` or fallback
`~/.local/run/remote-mcp/` with mode `0700`. Do not add `ControlPersist` here:
with `-N` it makes OpenSSH fork the master into the background and exit, so the
server loses supervision of the foreground master process.

Exec and file operations run `ssh -S <sock> <alias> ...`, opening a new channel
over the existing authenticated transport. A shell is a long-lived
`ssh -tt -S <sock> <alias>` attached to a local PTY. Disposal closes child
processes and channels, runs `ssh -S <sock> -O exit <alias>`, and removes the
socket and any temp files.

The server must not pass CLI `-o` options that override config host-key policy
or connection parameters. Only automation and multiplexing options are added.

## Exec implementation

For each `ssh_exec`, spawn `ssh -S <sock> <alias> -- <remote wrapper>` with
pipes for stdin, stdout and stderr. The wrapper runs `cd <cwd>`, optional env,
the user command through POSIX `sh -c`, captures the exit code and prints a
per-call random cwd marker line.

Stdout and stderr are read with size limits in separate goroutines. On timeout
the context is cancelled, the process group is killed via `Setpgid` and
`kill(-pgid, ...)`, and the call returns partial output with `timed_out=true`.
Stderr is classified into stable error codes; full stderr may be logged locally.

## Shell implementation

`ssh -tt` needs a local terminal-like attachment for realistic terminal
semantics and window-size forwarding. The server creates a local PTY using
`creack/pty` or `x/sys/unix` openpty, then runs
`ssh -tt -S <sock> <alias>` with stdin, stdout and stderr on the PTY slave. Go
reads and writes the PTY master as raw bytes. ssh puts the local tty into raw
mode, so the remote PTY line discipline is what the agent sees.

Resizing uses `TIOCSWINSZ` on the local PTY master; ssh handles SIGWINCH and
forwards the window-change to the remote PTY. A background reader goroutine
buffers PTY output up to a limit and runs the optional armed sudo-prompt
interceptor. There is no local shell involvement.

If the local PTY proves problematic, the fallback is plain `ssh -tt` with a
fixed 80x24 size and no resize, but that is not the target design.

## File transfers

SFTP uses the system `sftp` client reusing the control connection if available
through `-o ControlPath=...`; this support must be verified in a prototype. If
it is unavailable, stream mode is used.

Stream mode runs `ssh -S <sock> <alias> -- sh -c <quoted command>` with raw
binary pipes, reusing the exec runner with larger limits and streaming IO.

Capability detection runs once per session with small exec probes such as
`command -v tar`, `command -v gzip` and `command -v zstd`, falling back to
`which` or `whereis` where needed, plus an SFTP availability check. Results are
cached in the session and used for archive compression strategy selection.

## Askpass helper

The same binary is invoked through `SSH_ASKPASS` with `REMOTE_MCP_ASKPASS=1`.
The parent sets `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, and passes the
password through a private `0600` temporary file in the runtime directory; the
environment carries only its path. The file is removed after the attempt.

The helper reads one password line, writes it to stdout and exits 0. For
non-password prompts such as host-key confirmation it writes nothing and exits
non-zero, so ssh aborts. It is used only for Vault or static password
candidates, not for key-only attempts.

## Credential provider wiring

`internal/auth` defines shared `vault`, `json` and `yaml` sources plus
credential providers for `ssh_config`, `vault`, `json`, `yaml`, `file`,
`plaintext` and `privkey`. Credentials are named definitions; an
`auth.Registry` resolves the target's `auth=` chain or the configured
`default` chain into candidates through an explicitly injected registry. The
session manager accepts the registry through `ManagerConfig.AuthRegistry` plus
an optional loader callback, and neither reads auth environment variables nor
hardcodes credential order or config paths.

The composition root is `cmd/mica-mcp/main.go`. It loads the runtime auth
config selected by `-auth-config`, `MICA_AUTH_CONFIG` or the default
`~/.remote_mcp/auth-config.yaml`, constructs the registry and injects it into
the session manager, with a loader for per-connect reload. When no config file
exists, the built-in fallback keeps native `ssh_config`, then legacy
env-based Vault when `VAULT_ADDR` and a token are configured, then the legacy
static YAML map file from `MICA_AUTH_FILE` or `~/.remote_mcp/auth.yaml`. Native
targets need only `~/.ssh/config`; Vault secrets stay in Vault KV v1/v2; JSON,
YAML, file, plaintext and private-key credentials are optional and local.

## Config parsing and effective config

The parser reads `~/.ssh/config`, follows `Include` files, and collects concrete
`Host` aliases plus `@mcp` directives inside their blocks. It does not evaluate
`Match` blocks for metadata; this fails closed.

For each allowed alias, `ssh -G <alias>` provides effective options. Profiles
are cached keyed by config file mtimes. `ssh -G` never connects; all connection
behavior remains OpenSSH's.

## Process and error handling

All subprocesses use `context` timeouts and process groups, and no child
processes are leaked. An error classifier maps common ssh and sftp stderr
patterns to stable codes such as `auth_failed`,
`host_key_verification_failed`, `connection_refused`, `sudo_auth_failed`,
`sudo_requires_tty` and `sftp_unavailable`. Raw stderr stays in local logs; tool
responses get concise messages and optional details.

Concurrency uses a per-session mutex for the exec context and file operations,
independent shell channels, a mutex-guarded session map and a goroutine for the
TTL cleaner.

