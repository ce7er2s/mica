# mica-mcp test environment

Reproducible Docker Compose environment for exercising `mica-mcp` against
realistic SSH targets: multiple distros, auth methods, sudo policies, host-key
policies, and a `ProxyJump` topology.

All credentials are test-only, generated at runtime by the one-shot `init`
service into a Docker named volume (`mica-testenv_runtime-data`). No keys,
passwords or generated runtime files live in the repository.

## Quick start

From the repository root:

```sh
# Start everything and wait for healthchecks
make testenv-up
# or:
docker compose -f testenv/docker-compose.yml up -d --build --wait

# Run the MCP smoke suite inside the client container
make testenv-smoke
# or, if the stack is already up:
docker compose -f testenv/docker-compose.yml exec -T client \
  python3 /workspace/testenv/smoke/smoke.py

# Tear down containers, networks and the runtime volume (regenerates secrets next up)
make testenv-down
# or:
docker compose -f testenv/docker-compose.yml down -v --remove-orphans
```

`docker compose -f testenv/docker-compose.yml up -d --build` also works; the
`client` service waits for `init` to finish and all targets/vault to become
healthy before starting.

## Topology

```
                       client-net (bridge)
  +---------+        +-------------------------------+        +--------------+
  | client  |------->| alpine-target  (OpenSSH)      |        | vault-mock   |
  | mica-mcp|        | dropbear-target (dropbear)    |        | KV v2 mock   |
  | smoke   |        | bastion ----------------------+--+     +--------------+
  +---------+        +-------------------------------+  |
                                                        | target-net (internal bridge)
                                                        |  +----------------+
                                                        +->| debian-target  |
                                                        |  | OpenSSH        |
                                                        |  +----------------+
                                                        |  +----------------+
                                                        +->| rocky-target   |
                                                           | OpenSSH        |
                                                           +----------------+
```

`target-net` is an internal Docker network. `debian-target` and `rocky-target`
are only reachable from the `client` through `bastion` using `ProxyJump`.
`alpine-target`, `dropbear-target`, `bastion` and `vault-mock` share
`client-net` with `client`.

### Services

| Service | Image / base | Role |
| --- | --- | --- |
| `init` | `alpine:3.20.10` + `openssh-keygen` | One-shot generator for keys, host keys, known_hosts, passwords, `auth.yaml`, `auth-config.yaml`, Vault fixtures and `ssh_config`. Runs with `network_mode: none`, writes the named volume `runtime-data`. |
| `client` | `golang:1.27.5-bookworm` builder -> `node:24.13.0-bookworm-slim` + Pi harness (`@earendil-works/pi-coding-agent@1.10.0`), `openssh-client`, `tar`, `gzip`, `zstd`, `python3`, `ripgrep`, `git` | Builds and runs `mica-mcp` (`/usr/local/bin/mica-mcp`), the smoke client, and an interactive Pi agent with `mica` MCP configured. Mounts the repo read-only at `/workspace` and runtime fixtures read-only at `/runtime`. |
| `bastion` | `alpine:3.20.10` + `openssh-server` | Jump host on both networks; key-only user `jump`; TCP forwarding enabled. Not exposed to MCP (`no @mcp allow`). |
| `debian-target` | `debian:bookworm-20261218-slim` + `openssh-server`, `sudo`, `bash`, `tar`, `gzip`, `zstd` | Normal target behind `ProxyJump`; supports SFTP and `auto` archive compression picks `zstd`. |
| `rocky-target` | `rockylinux:9.9.20261112-minimal` + `openssh-server`, `sudo`, `tar`, `gzip` | Second normal distro behind `ProxyJump`; `tar` and `gzip` present, `zstd` deliberately absent so `auto` picks `gzip`. |
| `alpine-target` | `alpine:3.20.10` + `openssh-server`, `sudo` | Direct target with busybox tools; SFTP works; `tar`/`gzip` present, `zstd` absent; used for auth, sudo, shell and SFTP scenarios. |
| `dropbear-target` | `alpine:3.20.10` + `dropbear` | BMC-like limited target: root key auth, no SFTP subsystem, `/bin/tar` removed, no `zstd`. Used for stream fallback, `tar_unavailable`, `compression_unavailable`, forced `sftp` failure. |
| `vault-mock` | `python:3.12.16-slim-bookworm` | Tiny HTTP server implementing Vault KV v2 `GET /v1/<mount>/data/<path>` with `X-Vault-Token` validation and `GET /v1/sys/health`. |

Image tags are pinned (no `latest` tags). Host ports are not published; use
`docker compose ... exec` or `docker compose ... logs`.

## Targets and ssh config aliases

Generated `/runtime/ssh_config` on the client defines these concrete `Host`
aliases (plus `bastion` and non-allowed `hidden-target`, which are not listed):

| Alias | HostName | Path | User | Auth source exercised | Host key policy | `transfer` | Tags |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `lab-debian` | `debian-target` | via `bastion` (`ProxyJump`) | `keyuser` | `ssh_config` key | disabled (`no` + `/dev/null`) -> warning | `auto` | `lab,debian,proxy` |
| `rocky-strict` | `rocky-target` | via `bastion` | `keyuser` | `ssh_config` key | enabled (`StrictHostKeyChecking yes`, correct `known_hosts`) | `auto` | `rocky,proxy,strict` |
| `lab-alpine` | `alpine-target` | direct | `keyuser` | default chain `ssh_config,static-keyuser`; `preferred_auth=static-keyuser` password fallback | disabled -> warning | `auto` | `lab,alpine,direct` |
| `alpine-strict` | `alpine-target` | direct | `keyuser` | `ssh_config` key | enabled (correct `known_hosts`) | `auto` | `alpine,strict` |
| `lab-mismatch` | `alpine-target` | direct | `keyuser` | `ssh_config` key | enabled with wrong `known_hosts` -> mismatch fails | `auto` | `lab,hostkey` |
| `lab-static` | `alpine-target` | direct | `ghost` (then `pwuser`) | `auth=static-ghost,static` YAML selectors over `auth.yaml` + askpass | disabled -> warning | `auto` | `lab,static,auth` |
| `lab-vault` | `alpine-target` | direct | `ghost` (then `vaultuser`) | `auth=vault-ghost,vault` Vault KV v2 selectors + askpass | disabled -> warning | `auto` | `lab,vault,auth` |
| `lab-badsudo` | `alpine-target` | direct | `pwuser` via static auth | `auth=static-ghost,static-badsudo` YAML selectors, wrong `sudo_password` override | disabled -> warning | `auto` | `lab,sudo` |
| `lab-plain` | `alpine-target` | direct | `plainuser` | key, no sudo credentials | disabled -> warning | `auto` | `lab,sudo` |
| `lab-nopass` | `alpine-target` | direct | `nopass` | key, `NOPASSWD` sudo | disabled -> warning | `auto` | `lab,sudo` |
| `lab-tty` | `alpine-target` | direct | `ttyuser` | key, sudo `requiretty` | disabled -> warning | `auto` | `lab,sudo` |
| `lab-dropbear` | `dropbear-target` | direct | `root` | key | disabled -> warning | `stream` | `lab,bmc,dropbear` |
| `hidden-target` | `alpine-target` | direct | `keyuser` | not allowed (no `# @mcp allow`) | disabled | `auto` | hidden |
| `bastion` | `bastion` | direct | `jump` | key, jump host only | disabled | n/a | not exposed |

## Credentials and runtime fixtures

The `init` service generates everything into the named volume mounted at
`/runtime` in the containers (read-only for everyone except `init`):

- `/runtime/keys/id_ed25519{,.pub}` — client key authorized for key-auth users.
- `/runtime/hostkeys/{alpine,debian,rocky,bastion}_ed25519_key{,.pub}` — host
  keys copied into the sshd containers, plus `wrong_ed25519_key` used to build
  the mismatch fixture.
- `/runtime/known_hosts` — correct entries for `alpine-target`, `debian-target`,
  `rocky-target`, `bastion`.
- `/runtime/known_hosts_mismatch` — wrong key for `alpine-target`, used by
  `lab-mismatch`.
- `/runtime/passwords/*` — generated test-only passwords (random 32 hex chars).
- `/runtime/auth.yaml` — YAML credential fixture read by the `static-files`
  source in `/runtime/auth-config.yaml`.
- `/runtime/auth-config.yaml` — generated runtime auth config using the
  `version: 1` sources/credentials/default format (also copied into the client
  image at `/etc/mica/auth-config.yaml` for Pi).
- `/runtime/vault_secrets.json`, `/runtime/vault_token` — data and token served
  by `vault-mock`.
- `/runtime/ssh_config` — generated client ssh config (copied from
  `testenv/config/ssh_config`).
- `/runtime/env.sh` — shell exports for manual runs (`MICA_AUTH_CONFIG`,
  `MICA_SSH_CONFIG`).

The generator is idempotent: it skips work when `/runtime/READY` exists. To
regenerate keys/passwords, remove the volume with
`docker compose -f testenv/docker-compose.yml down -v` before bringing the
stack up again. `testenv/.runtime/` is ignored if someone ever runs the
generator on the host, but the compose stack uses the named volume.

Test-only user matrix on the OpenSSH targets (`alpine-target`,
`debian-target`, `rocky-target`; `bastion` only has `jump`):

| User | Password | Sudo | Purpose |
| --- | --- | --- | --- |
| `keyuser` | generated | password required (`!tty_tickets`) | Primary key-auth user; password also set so static password fallback and preferred_auth work. |
| `pwuser` | generated | password required | Password auth via static YAML; wrong-sudo override scenario. |
| `vaultuser` | generated | password required | Password auth via Vault KV v2 mock. |
| `plainuser` | generated (not used) | not configured | Tests `sudo_credentials_unavailable`. |
| `nopass` | generated (not used) | `NOPASSWD: ALL` | Tests cached/NOPASSWD probe path. `lab-nopass` has a configured `sudo_password` so the server reaches the probe instead of failing early. |
| `ttyuser` | generated | `requiretty` | Tests `sudo_requires_tty`. |
| `root` | generated | root | Used by `dropbear-target`. |

`ghost` is not a real account; it is the first candidate in static/Vault
credential lists to verify the credential chain retries across usernames before
succeeding as `pwuser`/`vaultuser`.

`vault-mock` implements KV v2 reads:

```sh
curl -H "X-Vault-Token: $(cat /runtime/vault_token)" \
  http://vault-mock:8200/v1/secret/data/ssh/lab-vault
```

(from inside the `client` container). Invalid/missing token returns HTTP 403;
unknown path returns 404.

## Running mica-mcp manually

The client image builds the repository's current binary into
`/usr/local/bin/mica-mcp`. `-runtime-dir` must point to a writable directory
(`/runtime` is read-only; use `/tmp/...`):

```sh
docker compose -f testenv/docker-compose.yml exec -T client sh -c \
  '. /runtime/env.sh && /usr/local/bin/mica-mcp \
     -config /runtime/ssh_config \
     -runtime-dir /tmp/mica-run \
     -ttl 600s \
     -max-output 1048576'
```

This speaks MCP over stdio. Use the smoke script or any MCP stdio client to
drive it. To inspect the generated fixtures:

```sh
docker compose -f testenv/docker-compose.yml exec -T client cat /runtime/ssh_config
docker compose -f testenv/docker-compose.yml exec -T client sh -c '. /runtime/env.sh && env | grep -E "MICA|VAULT"'
```

These are test-only secrets; do not reuse them outside this environment.

## Pi agent inside the client container

The `client` image includes the Pi harness and has a user-level MCP config at
`/root/.pi/agent/mcp.json` registering `mica-mcp` as the `mica` server:

```json
{
  "mcpServers": {
    "mica": {
      "command": "/usr/local/bin/mica-mcp",
      "args": [
        "-config", "/runtime/ssh_config",
        "-auth-config", "/etc/mica/auth-config.yaml",
        "-runtime-dir", "/tmp/mica-run"
      ],
      "exposure": "direct"
    }
  }
}
```

`/etc/mica/auth-config.yaml` uses the new `version: 1` format with shared
sources: Vault KV v2 at `http://vault-mock:8200` with `/runtime/vault_token`,
and the YAML fixture `/runtime/auth.yaml`; the `default` chain is
`ssh_config,static-keyuser` and per-target `auth=` chains select the other
named credentials.

Start the stack, verify the MCP connection, then enter Pi:

```sh
make testenv-up

# Connect check: should show mica connected with its tools
docker compose -f testenv/docker-compose.yml exec -T client pi mcp list

# Interactive agent (same as: docker compose ... exec -it client pi)
make testenv-pi
```

Inside Pi, `/mcp` shows the `mica` server and its tools. Try a prompt such as:

```text
Use the mica MCP tools: call ssh_list_targets, connect to lab-alpine, run
uname -a, then disconnect.
```

Model credentials are not baked into the image. Either pass a provider key to
the exec process, for example:

```sh
docker compose -f testenv/docker-compose.yml exec -it \
  -e OPENROUTER_API_KEY="$OPENROUTER_API_KEY" client pi
```

or run `pi` inside the container and use `/login`, or copy a host auth file into
the container for the lifetime of the container:

```sh
docker compose -f testenv/docker-compose.yml cp \
  ~/.pi/agent/auth.json client:/root/.pi/agent/auth.json
docker compose -f testenv/docker-compose.yml exec -it client pi
```

The client mounts the repository read-only at `/workspace`; use the MCP `mica`
tools for target operations and `/tmp` for any local scratch files.

## Smoke test coverage

`testenv/smoke/smoke.py` starts `mica-mcp` over stdio and runs 21 checks:

- `list_targets`, `list_targets_tag_filter`, `target_errors`: compact profiles,
  tags, descriptions, `transfer_mode`, host-key warnings, hidden/disallowed and
  unknown alias errors, invalid `preferred_auth`.
- `connect_key_direct`, `connect_proxyjump`, `connect_strict_hostkey`,
  `connect_static_password`, `connect_vault_password`,
  `preferred_auth_static`, `host_key_mismatch`, `list_sessions`,
  `disconnect_closes_shells`: key auth, `ProxyJump` via bastion, strict
  `known_hosts`, mismatch failure, static YAML and Vault KV v2 password
  fallbacks through askpass, multi-user candidate fallback, session listing,
  disconnect cleanup and shell cascade.
- `exec_state_and_io`, `exec_stdin_exit_timeout_truncation`,
  `exec_sudo_paths`: persistent `cwd` and exported env, explicit `env`,
  `cwd` override, text/base64 stdin, non-zero exit, timeout semantics, stdout
  and stderr truncation, invalid env key, sudo+stdin rejection, sudo password
  and cached paths, wrong sudo password, missing sudo credentials, NOPASSWD
  probe, root session, `requiretty`.
- `shell_io_resize_sudo_close`: two independent shells, write/read, independent
  shell cwd/env, `stty size` after resize, sudo prompt interception
  (`sudo_password_injected`) and wrong-password `sudo_auth_failed`, missing
  credentials event, shell close with session survival, shell/session id
  confusion rejection.
- `files_sftp_inline_rules`, `files_directory_compression`,
  `files_proxyjump_and_distro_compression`, `files_stream_fallback_bmc`:
  SFTP upload/download, inline content/base64/mode, forced stream, local and
  remote wildcards with cp-like destination rules and no-match errors,
  directory tar transfer with `auto|none|gzip|zstd`, `compression_unavailable`,
  Debian-via-ProxyJump zstd, Rocky gzip, dropbear stream fallback,
  `tar_unavailable`, forced `sftp` failure, BMC single-file transfer,
  capabilities cache, and the known multi-source directory archive gap.
- `session_ttl_expiry`: second short-lived `mica-mcp` (`-ttl 2s`) returns
  `session_expired` after idle expiry.

Exit code is non-zero on any failed check; output prints `PASS`/`FAIL` per
check plus a summary. Python stdlib only; no extra packages beyond the client
image.

## Application bugs and gaps found while validating real OpenSSH

These are reported separately from the test environment. Three were fixed with
minimal patches to make the real-OpenSSH path testable; review them as
application changes, not testenv-only changes.

1. **Fixed — master ssh exited immediately with `-N -o ControlPersist=600`.**
   `internal/session/manager.go` started the master as
   `ssh -M -S <sock> -N -o ControlPersist=600 <alias>`. With OpenSSH 9.2,
   `-N` plus `ControlPersist` causes the foreground `ssh` to fork the master
   into the background and exit 0 immediately. `waitReady` then sees
   `masterCmd` exit and every real connection fails with `connection_failed`
   (or is immediately dead). Reproduction:
   ```sh
   ssh -F /runtime/ssh_config -M -S /tmp/s -N -o ControlPersist=600 lab-alpine; echo $?
   # prints 0 immediately
   ssh -F /runtime/ssh_config -S /tmp/s -O check lab-alpine   # master actually running
   ```
   Fix applied: removed `-o ControlPersist=600`, keeping the master in the
   foreground for supervision. Note: this drops the ControlPersist crash-cleanup
   fallback mentioned in `design/engine.md`; disposal still uses
   `ssh -S ... -O exit` and socket removal.
2. **Fixed — `ssh -G` prints `stricthostkeychecking true/false`, not `yes/no`.**
   `internal/targets/catalog.go` only mapped `yes|ask` to `enabled`, so strict
   targets showed `host_key_verification: "unknown"` and no strict profile.
   Reproduction:
   ```sh
   ssh -G -F /runtime/ssh_config alpine-strict | grep stricthostkeychecking
   # stricthostkeychecking true
   ```
   Fix applied: accept `true` as `enabled` and `false` as `disabled`.
3. **Fixed — empty `warnings` serialized as `null` in tool results.**
   `nonNilStrings` in `internal/mcpapi/server.go` copied an empty non-nil slice
   into a nil slice (`append([]string(nil), empty...)`), so `ssh_connect` and
   `ssh_session_info` returned `"warnings": null` instead of `[]` for strict
   targets. Fix applied: allocate/copy preserving non-nil empty slices.
4. **Fixed — `ssh_exec` timeout did not bound wall-clock time under ControlMaster.**
   `ssh_exec` with `timeout_sec=1` set `timed_out=true` and returned
   `exit_code=null`, but with a real multiplexed master it returned only when
   the remote command finished. Reproduction:
   ```sh
   # with a session open:
   ssh_exec command="sleep 4" timeout_sec=1
   # observed before fix: ~4.0s wall clock, duration_ms ~4000, timed_out=true
   ```
   Cause: the local per-exec `ssh` client was killed, but the ControlMaster kept
   the inherited stdout/stderr pipe file descriptors open until the remote
   channel/process exited, so Go's `cmd.Wait()` blocked on pipe EOF. The fix
   makes exec, remote stream commands and `sftp` own explicit stdin/stdout/stderr
   pipes with reader goroutines. On timeout or cancellation the local process
   group is killed and the parent read ends are closed to unblock the readers,
   then the call waits only for the local process to exit instead of remote pipe
   EOF. The smoke check asserts the wall-clock bound with `sleep 4` and
   `timeout_sec=1`; unit tests exercise the same behavior deterministically with
   an orphan process holding the pipes open. The remote process is still killed
   only on a best-effort basis; explicit remote cancellation (for example a
   remote `timeout` wrapper) remains future work.
5. **Known gaps confirmed (unchanged):**
   - Multi-source directory archives are not implemented:
     `ssh_upload local_path=".../multi/*"` where one match is a directory
     returns `unsupported_argument_combination` (asserted in smoke). Same for
     directory download with multiple sources.
   - Shell sudo interception is prompt-pattern based; it works with the default
     `[sudo] password for ...` prompt, but custom prompts remain best-effort.
   - `requiretty` has no PTY fallback: `handle_sudo=true` returns
     `sudo_requires_tty` (validated with `lab-tty`).
   - `handle_sudo` checks for a stored `sudo_password` before probing `sudo -n`;
     a NOPASSWD user therefore needs a configured (unused) sudo password to
     reach the cached probe path. `lab-nopass` includes one for this reason.

## Teardown and cleanup

```sh
make testenv-down
# equivalent to:
docker compose -f testenv/docker-compose.yml down -v --remove-orphans
rm -rf testenv/.runtime   # only if you created a host-side runtime dir manually
```

`down -v` removes containers, networks and the `mica-testenv_runtime-data`
volume (including generated keys/passwords). `docker compose ... ps` should
show no remaining `mica-testenv-*` containers after teardown.
