# cmd-remote-mcp — design notes

Status: design phase. The tool interfaces in `tools.md` are still on paper;
they will be translated to proto / JSON Schema after review.

## Goal

An MCP server that gives an agent controlled shell access to SSH targets
declared in `~/.ssh/config`.

The main product goal is to remove setup tax from the agent context. The agent
should not read `~/.ssh/config` to discover hosts, should not remember which
host is a BMC or an old dropbear or a lab stand whose host key changes every
day, and should not manually choose between `scp`, `sftp`, `cat` and `tar`.
It should get short predictable tool calls and actionable errors.

`~/.ssh/config` stays the source of truth for connection parameters and
OpenSSH quirks. A small comment-based directive layer marks which targets are
exposed to the agent and carries minimal metadata.

## Non-goals

Reimplementing SSH or `~/.ssh/config` semantics. The system OpenSSH client is
the SSH engine.

Sandboxing an agent that already has local shell access as the same Unix user.

Interactive terminal emulation or prompt parsing as the primary execution
path. A raw PTY shell exists, but normal automation goes through `ssh_exec`.

Multi-user server in the MVP. A unix-socket daemon, multi-client sessions
and peer-credential auth are also out of scope: the primary scenario is one
server process per agent over stdio.

## Architecture

```
Agent / MCP client
      |  MCP over stdio (JSON-RPC)
      v
Go MCP server
  target catalog      parse ~/.ssh/config + ssh -G -> compact profiles
  session manager     session_id / shell_id lifecycle, TTL, locks
  auth policy         ssh_config -> Vault KV v2 -> static; sudo creds
  file transfer       SFTP primary, shell-stream fallback
  OpenSSH engine      ControlMaster per session, exec/shell/stream
```

## Core concepts

A target is a concrete `Host` alias from `~/.ssh/config` explicitly marked
with `# @mcp allow`.

A `session_id` is an opaque UUID for one SSH transport plus an exec context
(`cwd`, optional per-call `env`) and file operations.

A `shell_id` is an opaque UUID for one dedicated PTY channel attached to a
`session_id`. Shell state lives in the remote process, not in server metadata.
`shell_id` and `session_id` are never interchangeable.

`handle_sudo` is a per-tool flag that allows the server to supply the
configured sudo password instead of leaving an interactive sudo prompt to the
agent.

## Decisions already taken

Language is Go, single binary; MCP over stdio for the MVP.

SSH engine is system OpenSSH via subprocess and ControlMaster. No Paramiko, no
in-process SSH library in the MVP.

Target exposure is default deny. Only concrete `Host` aliases marked with
`# @mcp allow` are listed and connectable.

Host key checking is configured with native OpenSSH options in `~/.ssh/config`.
The server never silently disables it and exposes the effective policy in the
target profile.

State uses explicit `session_id` handles with an idle TTL of 600 seconds by
default. A session preserves `cwd` and exported environment across exec calls;
the server owns and updates that context reliably.

Exec and shell are separate handles with separate tools. Exec uses one-shot
channels; shell uses a dedicated PTY channel.

Files use SFTP first and a binary-safe stream over the exec channel as
fallback. Directories and wildcard multi-file selections use tar streams with
compression strategy `auto | none | gzip | zstd`; `auto` probes both sides.
BMC-friendly single-file transfer uses `cat`.

Sudo has an optional `sudo_password` in the credential model. `handle_sudo`
works on `ssh_exec` deterministically and on `ssh_shell_write` through armed
prompt interception with one attempt.

Secrets never appear in tool responses, logs, or process argv.

## Documents

- `targets.md` — config directives, allowlist, target profiles, host keys.
- `sessions.md` — session and shell handles, exec wrapper, lifecycle.
- `auth.md` — credential sources, fallback chain, Vault, askpass, sudo.
- `files.md` — SFTP and shell-stream transfer details.
- `engine.md` — Go and OpenSSH ControlMaster implementation model.
- `tools.md` — paper-level tool interfaces, result shapes, errors.
- `agent-usage.md` — how the agent sees the server and whether a skill is needed.
- `security.md` — threat model and safety controls.
- `open-questions.md` — decisions still to confirm before proto or code.
