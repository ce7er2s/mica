# How an agent discovers and uses the MCP server

MCP has no automatic "skill injection". The client connects to the server and
then asks it for its tool list via `tools/list`. Each tool comes with a name,
description and input schema; the client turns those into model-facing tool
definitions. The model can call the tools because they are part of the client's
tool configuration, not because of a separate skill file.

The MCP `initialize` result also contains an optional `instructions` field
that the server can supply. Clients may or may not forward this text to the
model, so it should be treated as a helpful hint, not a guaranteed contract.
Tool descriptions and input schemas are what the model sees most reliably.

For this server the recommended approach is:

- make tool names, descriptions and schemas self-explanatory;
- put a short usage note in the `initialize` instructions field;
- do not require a separate agent skill for basic use;
- if a harness supports skills and needs a workflow note, provide a short
  optional skill that mirrors the instructions instead of duplicating detailed
  server docs.

Proposed server instructions text (short; to be tuned):

```
Tools for SSH targets exposed from ~/.ssh/config. Start with ssh_list_targets.
ssh_connect returns session_id; pass it to ssh_exec and file tools. Exec keeps
cwd and exported environment inside the session. Use ssh_shell_open only for
interactive programs; it returns a separate shell_id used only by shell tools.
File transfer chooses SFTP or shell stream automatically. Use handle_sudo only
when a command needs sudo and credentials are available. Never put secrets in
tool arguments.
```

A separate skill is useful only for workflow conventions that are not obvious
from the tools, for example project-specific deploy steps. It is not required
to use MCP itself.

## Note for the design

`tools/list` descriptions should stay concise but complete enough that a model
can use the server without an extra skill. The design docs in this directory
are for implementers and are not meant to be pasted into the agent context.
