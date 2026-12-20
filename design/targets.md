# Targets and ssh config directives

## Allowlist model

Default deny. A host is visible to the agent only if its `Host` block contains
an `@mcp allow` directive. Hosts without the marker, such as git servers,
personal machines or workstations, are neither listed nor connectable by alias.

Directives are comments with a dedicated namespace:

```sshconfig
Host lab-bmc-1
    # @mcp allow tags=lab,bmc desc="BMC for lab stand 1" transfer=stream auth=ssh_config
    HostName 10.0.0.51
    User root
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR

Host lab-app-1
    # @mcp allow tags=lab desc="App stand lab-1" auth=vault-cred,static-cred
    HostName 10.0.0.52
    User deploy
    ProxyJump bastion

Host git.company.internal
    HostName git.company.internal
    User git
```

`git.company.internal` has no directive, so it is not exposed.

Directives live inside the `Host` block, directly under the `Host` line. This
avoids ambiguity about which block a comment belongs to. Only comments starting
with `# @mcp` are parsed; all other comments are ignored.

`allow` is required for exposure. An `allow` inside `Host *` or any wildcard
pattern is ignored, so exposure must be explicit per concrete alias. When a
`Host a b` line lists concrete aliases, the directives apply to both. When a
`Host` line contains a pattern such as `*` or `?`, directives in that block are
not used to expose targets.

The parser follows `Include` directives when collecting aliases and metadata.
`Match` blocks are not evaluated for metadata collection. Hosts that exist only
inside `Match` blocks are not listed; this fails closed.

Directives in one `Host` block are merged. `allow` is a boolean flag. `tags`
lists are unioned. The last `transfer` wins and the last `desc` wins.

`ssh_connect` validates the alias against the allowed catalog. Unknown or
non-allowed aliases are rejected before spawning any ssh process.

## Directive fields

`allow` is required and exposes the target to the agent.

`tags=a,b` is optional and gives comma-separated labels for listing and
filtering.

`desc="..."` is optional and gives a short human-readable description.

`transfer=auto|sftp|stream` is optional and sets the file transfer preference.
The default is `auto`. `transfer=stream` exists for known BMC or old dropbear
targets to skip failed SFTP attempts. The transfer mode can also be overridden
per tool call.

`auth=<name1>,<name2>,...` is optional and selects an ordered credential chain
for that target. Names reference credential definitions from the runtime auth
config (`design/auth.md`). Order is significant: candidates are tried in the
listed order, and repeating a name deliberately repeats that attempt. When
`auth=` is omitted, targets use the configured `default` chain. `auth=` does
not affect allowlist visibility; a target still requires `allow`.

The ssh config parser does not read the auth config, so it stores the raw
ordered names in the target profile (`auth_chain`). Unknown names are reported
when connecting, not when listing targets: `ssh_connect` fails with a clear
`invalid_argument` error naming the target and unknown credential(s) and does
not silently fall back to the default chain.

## Host parameters stay native OpenSSH

The server does not duplicate SSH connection settings. `HostName`, `User`,
`Port`, `IdentityFile`, `IdentitiesOnly`, `ProxyJump`, `StrictHostKeyChecking`,
`UserKnownHostsFile`, `LogLevel`, legacy algorithm options for old dropbear and
similar settings remain in `~/.ssh/config` and are handled by the system `ssh`
binary.

The server must not pass command-line `-o` options that override user config
for host-key policy or connection parameters. The only extra options it uses
are transport, multiplexing and automation options such as
ControlMaster/ControlPath and non-interactive batch mode for key-only attempts.

Lab stands that are reimaged several times a day should express that with
native options, for example:

```sshconfig
Host lab-*
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR
```

This is visible in config, intentional, and works exactly like `ssh lab-foo`.
The server has no custom switch to skip host key checks.

## Effective target profile

`ssh_list_targets` should return compact cards, not the raw config. Profiles
are built from two sources: the raw config parser gives alias and `@mcp`
directives, and `ssh -G <alias>` gives effective `hostname`, `user`, `port`,
`proxyjump`, `stricthostkeychecking` and `userknownhostsfile`. `ssh -G` only
resolves config locally and never connects.

Effective host-key verification is mapped to a small enum. `enabled` covers
`StrictHostKeyChecking=yes|ask` with persistent known_hosts; `ask` will fail
non-interactively and surface as verification failure. `accept-new` accepts an
unknown key once and rejects a mismatch. `disabled` means
`StrictHostKeyChecking=no` and/or `UserKnownHostsFile=/dev/null`. `unknown`
means the parser could not determine it.

If verification is disabled, the profile includes a warning. Example card:

```json
{
  "alias": "lab-bmc-1",
  "description": "BMC for lab stand 1",
  "tags": ["lab", "bmc"],
  "auth_chain": ["ssh_config"],
  "hostname": "10.0.0.51",
  "user": "root",
  "port": 22,
  "proxy_via": null,
  "host_key_verification": "disabled",
  "transfer_mode": "stream",
  "warnings": ["host_key_verification_disabled"]
}
```

Identity file paths, secret values and resolved credential details are not
included; `auth_chain` contains only the ordered credential names declared in
ssh config (empty when the target uses the configured default chain). `user`,
`port` and `hostname` are display information from effective ssh config and do
not change how the connection is made. `ssh -G` output can be cached keyed by config file
mtime to avoid spawning a process per host on every listing.
