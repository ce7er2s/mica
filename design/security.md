# Security notes

## Threat model

The MVP is a local stdio process spawned by the agent or user. It runs with the
same Unix UID as the agent. An agent that already has local shell access can
call `ssh`, `sftp` and `cat` itself, so this MCP server does not create a
privilege boundary and is not a sandbox.

Its security value is hygiene and accident prevention: no accidental exposure
of non-target hosts such as workstations and git servers, credentials never
entering the model context or logs, host-key verification following intentional
OpenSSH config rather than being silently bypassed, sudo passwords supplied
only on explicit armed operations, and predictable bounded outputs and
timeouts.

## Controls

Target exposure is default deny. Only concrete `Host` aliases with `# @mcp
allow` are listed and connectable. An `allow` in wildcard blocks is ignored,
and `ssh_connect` validates the alias before spawning any process. Profiles
expose only minimal metadata, with no key paths or secrets.

Passwords, private keys and sudo passwords live only in server memory and never
appear in tool results, error messages, audit logs or process argv. Password
fallback uses askpass with an inherited file descriptor, sudo uses stdin, and
temp key files are `0600` in a private runtime directory and deleted
immediately. `sudo_password` is separate from SSH auth and may exist for
key-authenticated sessions. Password buffers are zeroized best-effort on
session close.

Host-key policy is configured with native OpenSSH options in `~/.ssh/config`.
The server must not override `StrictHostKeyChecking` or `UserKnownHostsFile`
through CLI `-o` options. The askpass helper refuses host-key confirmation
prompts, and non-interactive key-only ssh uses `BatchMode=yes`. Effective policy
is shown in the target profile, and disabling verification produces a warning.

Sudo passwords are used only when `handle_sudo=true`. Exec probes `sudo -n`
first so a cached timestamp does not cause the password line to leak into
command stdin; otherwise `sudo -S` gets one password line and stdin is closed.
Shell interception is armed per write, tries once, never loops, and never
intercepts generic password prompts. OTP and 2FA prompts are left to the
agent or human.

Output has per-stream limits and truncation flags so the model context is not
flooded. Exec and shell have timeouts and killed process groups. Sessions have
an idle TTL, optional max count, and bounded shell buffers. File transfers
stream instead of loading whole large files into memory.

Remote command output is untrusted text. The allowlist keeps the agent from
being redirected to arbitrary hosts, and tool responses do not execute
instructions from remote output. Agents should treat remote content as data,
especially text suggesting credential exfiltration.

An optional structured audit log can record operations: timestamp, alias,
session id, redacted command summary, duration, exit code and transfer mode. It
must never include passwords, private keys or raw stdin payloads.

## Explicitly not claimed

There is no protection against a malicious local process or agent with the
same UID. There is no protection against a compromised SSH target; it can log
everything that reaches it, including commands and uploaded files. There is no
authorization model for multiple different Unix users in the MVP. There is no
unix-socket or peer-credential layer: one stdio server process serves one agent.
