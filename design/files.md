# File transfer

The primary path is SFTP over the session transport. The fallback path is a
binary stream over a one-shot exec channel for BMC, old dropbear and systems
without the SFTP subsystem.

The target directive `# @mcp transfer=auto|sftp|stream` sets the default. A
per-call `transfer` argument overrides it. In `auto` mode the server tries
SFTP; if the subsystem is unavailable it marks the session as `sftp=false`,
falls back to stream, and remembers the result for the session.

## SFTP

Use the system `sftp` client through the session ControlMaster socket when
supported. Operations are serialized per session.

Uploads write to a temp file in the destination directory and rename it
atomically, then apply `chmod` if `mode` is provided. Downloads stream to a
local temp file and rename it. Huge files are never loaded into memory or into
the model context.

## Shell stream fallback

There is no PTY, so exec channel stdin and stdout are byte-transparent. Base64
is not required for binary data; raw bytes go over stdin and stdout. Base64 may
remain an optional encoding for small inline payloads in the tool API.

A single file upload looks roughly like this, with the file bytes written to
the exec channel stdin and the path safely single-quoted:

```sh
sh -c 'mkdir -p <parent> && cat > <tmp> && mv <tmp> <dest> && chmod <mode> <dest>'
```

Exit code and stderr identify failures. Atomicity comes from writing a temp file
in the same directory and renaming it.

A single file download runs `sh -c 'cat -- <path>'` and copies remote stdout
into a local temp file, then renames it. This is binary-safe.

## Archives and compression

Directories and multi-file selections are transferred as a tar stream. Upload
packs selected sources locally with `tar -cf -`, optionally compresses the
stream, and unpacks it remotely with `tar -xf - -C <dest>`. Download runs the
same pipeline in reverse: remote `tar -cf -` plus optional compression, local
decompression plus `tar -xf -`.

The compression strategy is a per-call argument with these values:

```
auto | none | gzip | zstd
```

`auto` is the default. It probes available tools on both sides and picks the
first available option in the order zstd, gzip, none. An explicit `gzip` or
`zstd` request is never silently downgraded: if the compressor is missing on
either side, the transfer fails with `compression_unavailable` and details of
which side/tool is missing. `none` disables compression.

Probing is done before the first archive transfer in a session and cached in
session capabilities. The probe checks the tar and compressor binaries on the
remote side, using `command -v` where the shell supports it and falling back to
`which` or `whereis` on limited systems. Local tool availability is checked by
the server itself. If an execution later fails because a cached tool is gone,
the probe can be repeated once.

Tar is not a POSIX utility; POSIX defines pax instead. In practice tar is
present on GNU/Linux, BSD and most busybox systems, but may be absent on
stripped BMC or old dropbear images. When tar is required and missing on the
relevant side, the transfer fails with `tar_unavailable`. Single-file `cat`
transfers remain available there.

## Source selection and cp-like semantics

File tools accept a path or a shell-style wildcard pattern (`*`, `?`, `[...]`).
Wildcards are expanded for selection, not passed literally to tar or cat. Local patterns are expanded locally by the server;
remote patterns are expanded on the target through a safe shell/listing step
before the transfer.

Semantics follow `cp`-style rules:

- If a pattern matches nothing, the call fails with `no_files_matched` rather
  than treating the pattern as a literal file name.
- A single regular file copied to a non-directory destination is copied or
  renamed to that destination path.
- If the destination is an existing directory or ends with `/`, each selected
  source is placed inside it using its basename.
- Multiple selected sources, or a selected directory, require a destination
  directory. If the destination is not a directory, the call fails with
  `destination_not_directory`. The server may create missing destination
  directories (`mkdir -p`) for convenience.
- A single selected directory copied to a non-directory destination is
  transferred as that destination path, similar to copying a directory under a
  new name.

The result reports `matched_count` so the agent can tell how many files were
selected by a pattern.

Multi-file transfers are not transactional, matching `scp`/`sftp` behavior:
sources are transferred sequentially, and if a later source fails, files that
were already transferred remain on the target. No rollback is attempted.
Deterministic validation that can be done locally (invalid arguments, missing
sources, unsupported directory in a multi-source selection) happens before the
first transfer so an input-validation error does not cause partial side
effects.

## Caveats and guards

Archive extraction is staged in a fresh sibling temporary directory and then
replaces the target directory, so a pre-existing symlink in the target cannot
redirect extracted files outside the destination. Local tar extraction uses
`--no-same-owner --no-same-permissions` to avoid preserving foreign ownership
and setuid/setgid bits from remote archives.

Remote paths support `~` / `~/...` expansion and relative paths resolve against
the session `cwd`. SFTP availability is probed separately from individual file
operations: a per-file SFTP error falls back to stream for that transfer without
marking SFTP unavailable for the whole session.

Uploads and downloads are streamed with size limits; giant buffers are not kept
in memory.

Sudo file writes are not supported in the MVP because one stdin cannot carry
both a sudo password and data. Root login or writable paths are used instead.

Small inline payloads are supported through `content` or `content_base64` for
generated text and snippets. For builds and real files, `local_path` is
preferred.

`ssh_download` with `local_path` writes the file locally and returns only
metadata. Without `local_path`, it returns `content_base64` only for a single
regular file below the small inline limit; larger files or multi-file results
fail with `inline_content_too_large`.

A failed SFTP attempt should be transparent: the result's `transfer` field
reports whether `sftp` or `stream` was actually used.
