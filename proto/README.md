# Proto layout

These files describe the JSON-RPC tool interfaces from `design/tools.md` as
protobuf messages. MCP itself stays JSON-RPC over stdio; the JSON-RPC envelope
is owned by the MCP SDK. The `service` in `tools.proto` is an IDL for codegen
and method mapping, not a gRPC transport requirement.

The directory tree mirrors the proto package names:

```
proto/
  remote_mcp/
    v1/
      common.proto
      targets.proto
      sessions.proto
      exec.proto
      shell.proto
      files.proto
      tools.proto
```

Package `remote_mcp.v1` is the first version. Future packages should live in
their own versioned folders, for example `proto/remote_mcp/auth/v1/...` with
`package remote_mcp.auth.v1;`. Imports use paths relative to `proto/`, such as
`import "remote_mcp/v1/common.proto";`.

`go_package` currently points at `github.com/ce7er2s/mica/gen/remote_mcp/v1`; adjust it
when the Go module path is finalized. `buf.gen.yaml` is a starting point for
local `protoc-gen-go` generation; it writes to `../gen` with source-relative
paths.

## JSON-RPC mapping

The JSON tool names are the snake_case names in `design/tools.md`. RPC method
names in `tools.proto` are their PascalCase equivalents; for example
`ssh_exec` maps to `SshExec`.

Proto field names are already snake_case. When serializing with protojson for
JSON-RPC, use `UseProtoNames` (Go option) so JSON field names match
`design/tools.md` exactly. `google.protobuf.Timestamp` maps to RFC3339 strings,
maps map to JSON objects, and optional fields represent nullable/absent values.
The oneof in `SshUploadRequest` is the JSON choice of exactly one source.

A successful tool result is the corresponding response message serialized as
JSON. A failed tool result uses `ToolErrorResponse` as JSON with MCP
`isError: true`.
