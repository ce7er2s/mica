# Open questions and next steps

Decisions to confirm before writing proto or code.

## Config directives

Confirm placement: `# @mcp ...` inside the `Host` block directly under `Host`,
default deny, concrete aliases only, and `allow` ignored in wildcard blocks.

Confirm fields: `allow`, `tags`, `desc`, `transfer`. Is any per-target policy
needed, such as read-only, shell disabled or max file size?

Confirm handling of `Include` and fail-closed `Match` behavior. Decide what
happens on parser errors or duplicate aliases across includes. The proposal is
to fail closed for that alias and log a warning.

## Auth policy and credentials

Confirm the default policy: faithful `ssh_config` first, Vault or static
fallback only after failure or when explicitly requested through
`preferred_auth`.

Can Vault and static candidates change `user`, as needed for different OS
images on lab stands? The proposal is yes: a candidate is a `(user, secret)`
pair, while the ssh_config candidate uses the config user.

Vault specifics: token from env or Vault Agent only? Any specific auth method
such as approle, certificate or kubernetes auth, or a namespace? Confirm KV v2
mount and path prefix via `VAULT_SSH_PREFIX`, default `secret/ssh`.

Is the `preferred_auth` tool argument wanted, or config-only policy, or both?

The askpass approach requires OpenSSH 8.4 or newer for
`SSH_ASKPASS_REQUIRE=force`. Confirm this is acceptable for the target host
environments.

Confirm the static auth file location `~/.remote_mcp/auth.yaml` with mode
`0600`.

## Sudo

Confirm rejecting `handle_sudo=true` with non-empty stdin in the MVP.

For shell mode, is setting a unique `SUDO_PROMPT` sentinel in the shell
environment at open acceptable? If not, only prompt regex remains, which is
less reliable across locales and custom prompts.

Confirm `handle_sudo` is per `ssh_shell_write` as a one-shot armed interceptor
rather than a permanent shell flag.

Is a `requiretty` fallback via PTY needed for exec, or is a clear error enough?

Confirm the retry policy: one attempt in shell, one `sudo -S` attempt with stdin
closed in exec.

Should `is_root` be detected lazily via `id -u` or a first probe, or omitted
until needed?

## Transport and lifecycle

Decided: stdio only, one server process per agent. Unix-socket and multi-client
mode are out of scope.

Confirm defaults: idle TTL 600 seconds, optional absolute TTL off, max output
1 MiB per stream, inline download limit 1 MiB, shell read default 1000 ms and
64 KiB.

Are max sessions and max shells per session needed in the MVP?

Should session capability probes run lazily on first upload or download, or on
connect? The proposal is lazy and cached.

## File transfer

Directory upload and download via tar stream are both in scope. Compression
strategies `auto | none | gzip | zstd` are confirmed; `auto` probes both sides
and explicit compression fails with `compression_unavailable` when missing.
Confirm the exact probe order and whether `command -v`/`which`/`whereis`
fallback is sufficient on target systems.

Review cp-like wildcard semantics in `files.md`: glob patterns, no match error,
destination directory rules, directory rename behavior, symlinks. Confirm
whether extension beyond `* ? []` is needed.

Decide the SFTP implementation detail, system `sftp` over ControlPath or
another path, after a small prototype.

Confirm the inline content size limit and the assumption that `local_path` is
local to the server, which runs on the agent's machine in stdio mode.

## Tool surface

Include the optional `ssh_list_sessions` in the MVP or omit it?

Are `ssh_read_file` and `ssh_write_file` helpers needed, or are download,
upload and the agent's local file tools enough?

Tool names and JSON field names in `tools.md` need review and freeze, then they
can be converted to proto or JSON Schema. MCP tool annotations such as
read-only and destructive hints can be added later.

## Persistent exec environment

Confirm the wrapper approach for preserving env: execute the command in the
same shell via `eval`, snapshot exported environment with `env -0` and fall back
to `export -p` on limited systems. Volatile variables such as `PWD`, `OLDPWD`,
`SHLVL`, `_` and `SSH_*` are filtered. Non-exported shell variables, aliases and
functions are not preserved.

## Engine and runtime details

Decide the exact OpenSSH master invocation and readiness check: socket appears,
`ssh -O check`, or waiting for the first command.

A prototype must verify SFTP over ControlPath support on target OpenSSH
versions.

Choose `creack/pty` or `x/sys/unix` directly for the local PTY wrapper.

Define error classifier patterns and their stable code mapping.

Decide audit log destination and format, for example stderr JSON lines or an
optional file.

Decide CLI flags and environment variables for runtime directory, config path
override, Vault prefix, TTLs and limits, useful for testing.

## Planned cleanup: remove legacy no-config auth fallback

The new strict config format is implemented (`sources` + `credentials` +
`default`, with `auth=` overrides in ssh_config). One compatibility shim
remains in `internal/auth/default.go` for the case where no auth config file
exists at all:

- `DefaultRegistry()` builds a chain of `ssh_config`, then legacy Vault
  (`VAULT_ADDR`, `VAULT_TOKEN` or `~/.vault-token`, `VAULT_SSH_PREFIX`) and the
  legacy YAML map file (`MICA_AUTH_FILE` or `~/.remote_mcp/auth.yaml`) with the
  old `credentials[]` / `user` / `login` / `private_key` shape;
- `legacyVaultProvider`, `legacyStaticProvider`,
  `legacyCredentialsFromSecret` and `resolveEnvVault` implement this fallback.

The old `providers:` config file format is already rejected; only the
no-config env fallback remains. Planned removal:

- migrate all remaining deployments/tests/testenv to explicit
  `sources`/`credentials`/`default` configs;
- delete the legacy providers and `VAULT_*`/`MICA_AUTH_FILE` auth fallbacks;
- decide no-config behavior explicitly (proposal: only the built-in native
  `ssh_config` credential, or fail startup requiring an auth config);
- remove obsolete legacy helper/tests/docs while keeping askpass, key files and
  sudo credential handling.

## Next steps

Review and freeze `tools.md` and these decisions. Then turn tool, request and
response types into proto or JSON Schema and internal Go interfaces.

Build the first vertical slice: config allowlist parser, OpenSSH ControlMaster
session, `ssh_exec` with cwd and sudo, then `ssh_list_targets`, `ssh_connect`
and `ssh_disconnect`.

Then add the shell handle and file transfers, including SFTP, stream fallback
and capabilities. After that add the auth chain with Vault KV v2, static file
and askpass, plus error classification and limits.
