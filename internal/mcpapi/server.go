package mcpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ce7er2s/mica/internal/session"
	"github.com/ce7er2s/mica/internal/targets"
	"github.com/ce7er2s/mica/internal/toolerr"
	"github.com/ce7er2s/mica/internal/version"
)

const serverInstructions = `Tools for SSH targets exposed from ~/.ssh/config. Start with ssh_list_targets.
ssh_connect returns session_id; pass it to ssh_exec and file tools. Exec keeps
cwd and exported environment inside the session. Use ssh_shell_open only for
interactive programs; it returns a separate shell_id used only by shell tools.
File transfer chooses SFTP or shell stream automatically. Use handle_sudo only
when a command needs sudo and credentials are available. Never put secrets in
tool arguments.`

type API struct {
	catalog *targets.Catalog
	manager *session.Manager
}

func New(catalog *targets.Catalog, manager *session.Manager) *mcp.Server {
	api := &API{catalog: catalog, manager: manager}
	server := mcp.NewServer(
		&mcp.Implementation{Name: "mica", Version: version.ResolvedVersion()},
		&mcp.ServerOptions{Instructions: serverInstructions},
	)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_list_targets",
		Description: "List SSH targets exposed from ~/.ssh/config with allowlist metadata and effective connection info.",
	}, api.listTargets)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_connect",
		Description: "Connect to an exposed target and return a session_id for exec and file operations.",
	}, api.connect)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_disconnect",
		Description: "Close a session, its SSH transport and child resources.",
	}, api.disconnect)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_session_info",
		Description: "Show session state, cwd, capabilities and shell handles.",
	}, api.sessionInfo)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_exec",
		Description: "Run a non-interactive command over a session exec channel. Preserves cwd and exported environment across calls.",
	}, api.exec)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_upload",
		Description: "Upload a file to a session target. Chooses SFTP or shell stream automatically.",
	}, api.upload)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_download",
		Description: "Download a file from a session target. Chooses SFTP or shell stream automatically.",
	}, api.download)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_shell_open",
		Description: "Open an interactive PTY shell channel under a session and return a separate shell_id.",
	}, api.shellOpen)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_shell_write",
		Description: "Write raw input to an interactive shell channel.",
	}, api.shellWrite)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_shell_read",
		Description: "Read buffered terminal output from a shell channel.",
	}, api.shellRead)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_shell_resize",
		Description: "Resize the PTY of a shell channel.",
	}, api.shellResize)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_shell_close",
		Description: "Close a shell channel; the parent session stays alive.",
	}, api.shellClose)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "ssh_list_sessions",
		Description: "List active sessions for debugging.",
	}, api.listSessions)

	return server
}

type SshListTargetsInput struct {
	Tag *string `json:"tag,omitempty" jsonschema:"optional exact tag filter"`
}

type SshListTargetsOutput struct {
	Targets []targets.Profile `json:"targets"`
}

func (a *API) listTargets(ctx context.Context, _ *mcp.CallToolRequest, in SshListTargetsInput) (*mcp.CallToolResult, any, error) {
	tag := ""
	if in.Tag != nil {
		tag = *in.Tag
	}
	profiles, err := a.catalog.List(ctx, tag)
	if err != nil {
		return errorResult(err)
	}
	if profiles == nil {
		profiles = []targets.Profile{}
	}
	return okResult(SshListTargetsOutput{Targets: profiles})
}

type SshConnectInput struct {
	Alias         string  `json:"alias" jsonschema:"target alias from ssh_list_targets"`
	PreferredAuth *string `json:"preferred_auth,omitempty" jsonschema:"optional preferred auth source: ssh_config, vault or static"`
}

type SshConnectOutput struct {
	SessionID           string   `json:"session_id"`
	Alias               string   `json:"alias"`
	User                string   `json:"user"`
	AuthSource          string   `json:"auth_source"`
	HostKeyVerification string   `json:"host_key_verification"`
	Warnings            []string `json:"warnings"`
}

func (a *API) connect(ctx context.Context, _ *mcp.CallToolRequest, in SshConnectInput) (*mcp.CallToolResult, any, error) {
	preferred := ""
	if in.PreferredAuth != nil && *in.PreferredAuth != "" {
		switch *in.PreferredAuth {
		case "ssh_config", "vault", "static":
			preferred = *in.PreferredAuth
		default:
			return errorResult(toolerr.Newf("invalid_argument", "unknown preferred_auth %q", *in.PreferredAuth))
		}
	}
	profile, err := a.catalog.Lookup(ctx, in.Alias)
	if err != nil {
		return errorResult(err)
	}
	s, err := a.manager.Connect(ctx, profile, session.ConnectOptions{PreferredAuth: preferred})
	if err != nil {
		return errorResult(err)
	}
	return okResult(SshConnectOutput{
		SessionID:           s.ID(),
		Alias:               s.Alias(),
		User:                s.User(),
		AuthSource:          s.AuthSource(),
		HostKeyVerification: profile.HostKeyVerification,
		Warnings:            nonNilStrings(profile.Warnings),
	})
}

type SessionIDInput struct {
	SessionID string `json:"session_id" jsonschema:"opaque session UUID"`
}

type SshDisconnectOutput struct {
	Closed       bool   `json:"closed"`
	ClosedShells uint32 `json:"closed_shells"`
}

func (a *API) disconnect(_ context.Context, _ *mcp.CallToolRequest, in SessionIDInput) (*mcp.CallToolResult, any, error) {
	if in.SessionID == "" {
		return errorResult(toolerr.New("session_not_found", "session_id is required"))
	}
	n, err := a.manager.Disconnect(in.SessionID)
	if err != nil {
		return errorResult(err)
	}
	return okResult(SshDisconnectOutput{Closed: true, ClosedShells: uint32(n)})
}

type SshSessionInfoOutput struct {
	SessionID           string               `json:"session_id"`
	Alias               string               `json:"alias"`
	User                string               `json:"user"`
	AuthSource          string               `json:"auth_source"`
	IsRoot              *bool                `json:"is_root"`
	Cwd                 *string              `json:"cwd"`
	Alive               bool                 `json:"alive"`
	CreatedAt           time.Time            `json:"created_at"`
	LastActivityAt      time.Time            `json:"last_activity_at"`
	IdleTTLSec          uint32               `json:"idle_ttl_sec"`
	HostKeyVerification string               `json:"host_key_verification"`
	Warnings            []string             `json:"warnings"`
	Shells              []session.ShellInfo  `json:"shells"`
	Capabilities        session.Capabilities `json:"capabilities"`
}

func (a *API) sessionInfo(_ context.Context, _ *mcp.CallToolRequest, in SessionIDInput) (*mcp.CallToolResult, any, error) {
	s, err := a.manager.Get(in.SessionID)
	if err != nil {
		return errorResult(err)
	}
	p := s.Profile()
	shells := s.ShellInfos()
	if shells == nil {
		shells = []session.ShellInfo{}
	}
	return okResult(SshSessionInfoOutput{
		SessionID:           s.ID(),
		Alias:               s.Alias(),
		User:                s.User(),
		AuthSource:          s.AuthSource(),
		IsRoot:              s.IsRoot(),
		Cwd:                 s.Cwd(),
		Alive:               s.Alive(),
		CreatedAt:           s.CreatedAt(),
		LastActivityAt:      s.LastActivityAt(),
		IdleTTLSec:          uint32(a.manager.IdleTTL().Seconds()),
		HostKeyVerification: p.HostKeyVerification,
		Warnings:            nonNilStrings(p.Warnings),
		Shells:              shells,
		Capabilities:        s.Capabilities(),
	})
}

type SshExecInput struct {
	SessionID      string            `json:"session_id" jsonschema:"opaque session UUID"`
	Command        string            `json:"command" jsonschema:"shell command to execute"`
	Cwd            *string           `json:"cwd,omitempty" jsonschema:"optional starting directory"`
	Env            map[string]string `json:"env,omitempty" jsonschema:"environment variables to merge into the session"`
	Stdin          *string           `json:"stdin,omitempty" jsonschema:"UTF-8 text for command stdin"`
	StdinBase64    *string           `json:"stdin_base64,omitempty" jsonschema:"base64 bytes for command stdin"`
	TimeoutSec     *uint32           `json:"timeout_sec,omitempty" jsonschema:"command timeout in seconds, default 30"`
	HandleSudo     *bool             `json:"handle_sudo,omitempty" jsonschema:"use stored sudo password if needed"`
	MaxOutputBytes *uint64           `json:"max_output_bytes,omitempty" jsonschema:"per-stream output limit in bytes"`
}

func (a *API) exec(ctx context.Context, _ *mcp.CallToolRequest, in SshExecInput) (*mcp.CallToolResult, any, error) {
	if in.Stdin != nil && in.StdinBase64 != nil {
		return errorResult(toolerr.New("unsupported_argument_combination", "stdin and stdin_base64 are mutually exclusive"))
	}
	var stdin []byte
	if in.Stdin != nil {
		stdin = []byte(*in.Stdin)
	} else if in.StdinBase64 != nil {
		decoded, err := base64.StdEncoding.DecodeString(*in.StdinBase64)
		if err != nil {
			return errorResult(toolerr.Newf("invalid_argument", "invalid stdin_base64: %v", err))
		}
		stdin = decoded
	}
	handleSudo := in.HandleSudo != nil && *in.HandleSudo
	if handleSudo && len(stdin) > 0 {
		return errorResult(toolerr.New("unsupported_argument_combination", "handle_sudo with non-empty stdin is not supported"))
	}
	var timeout time.Duration
	if in.TimeoutSec != nil && *in.TimeoutSec > 0 {
		timeout = time.Duration(*in.TimeoutSec) * time.Second
	}
	maxOutput := 0
	if in.MaxOutputBytes != nil && *in.MaxOutputBytes > 0 {
		const maxInt = int(^uint(0) >> 1)
		if *in.MaxOutputBytes > uint64(maxInt) {
			maxOutput = maxInt
		} else {
			maxOutput = int(*in.MaxOutputBytes)
		}
	}
	s, err := a.manager.Get(in.SessionID)
	if err != nil {
		return errorResult(err)
	}
	res, err := s.Exec(ctx, session.ExecRequest{
		Command:        in.Command,
		Cwd:            in.Cwd,
		Env:            in.Env,
		Stdin:          stdin,
		Timeout:        timeout,
		HandleSudo:     handleSudo,
		MaxOutputBytes: maxOutput,
	})
	if err != nil {
		return errorResult(err)
	}
	return okResult(res)
}

type SshUploadInput struct {
	SessionID     string  `json:"session_id" jsonschema:"opaque session UUID"`
	RemotePath    string  `json:"remote_path" jsonschema:"remote destination path"`
	LocalPath     *string `json:"local_path,omitempty" jsonschema:"local source file path"`
	Content       *string `json:"content,omitempty" jsonschema:"inline UTF-8 content"`
	ContentBase64 *string `json:"content_base64,omitempty" jsonschema:"inline base64 content"`
	Mode          *string `json:"mode,omitempty" jsonschema:"optional octal mode, e.g. 0644"`
	Transfer      *string `json:"transfer,omitempty" jsonschema:"auto, sftp or stream"`
	Compression   *string `json:"compression,omitempty" jsonschema:"auto, none, gzip or zstd"`
}

func (a *API) upload(ctx context.Context, _ *mcp.CallToolRequest, in SshUploadInput) (*mcp.CallToolResult, any, error) {
	s, err := a.manager.Get(in.SessionID)
	if err != nil {
		return errorResult(err)
	}
	res, err := s.Upload(ctx, session.UploadRequest{
		RemotePath:    in.RemotePath,
		LocalPath:     in.LocalPath,
		Content:       in.Content,
		ContentBase64: in.ContentBase64,
		Mode:          in.Mode,
		Transfer:      in.Transfer,
		Compression:   in.Compression,
	})
	if err != nil {
		return errorResult(err)
	}
	return okResult(res)
}

type SshDownloadInput struct {
	SessionID   string  `json:"session_id" jsonschema:"opaque session UUID"`
	RemotePath  string  `json:"remote_path" jsonschema:"remote source path"`
	LocalPath   *string `json:"local_path,omitempty" jsonschema:"local destination path"`
	Transfer    *string `json:"transfer,omitempty" jsonschema:"auto, sftp or stream"`
	Compression *string `json:"compression,omitempty" jsonschema:"auto, none, gzip or zstd"`
}

func (a *API) download(ctx context.Context, _ *mcp.CallToolRequest, in SshDownloadInput) (*mcp.CallToolResult, any, error) {
	s, err := a.manager.Get(in.SessionID)
	if err != nil {
		return errorResult(err)
	}
	res, err := s.Download(ctx, session.DownloadRequest{
		RemotePath:  in.RemotePath,
		LocalPath:   in.LocalPath,
		Transfer:    in.Transfer,
		Compression: in.Compression,
	})
	if err != nil {
		return errorResult(err)
	}
	return okResult(res)
}

type SshShellOpenInput struct {
	SessionID string  `json:"session_id" jsonschema:"opaque session UUID"`
	Cols      *uint32 `json:"cols,omitempty" jsonschema:"terminal columns, default 80"`
	Rows      *uint32 `json:"rows,omitempty" jsonschema:"terminal rows, default 24"`
}

type SshShellOpenOutput struct {
	ShellID string `json:"shell_id"`
	Cols    uint32 `json:"cols"`
	Rows    uint32 `json:"rows"`
}

func (a *API) shellOpen(ctx context.Context, _ *mcp.CallToolRequest, in SshShellOpenInput) (*mcp.CallToolResult, any, error) {
	s, err := a.manager.Get(in.SessionID)
	if err != nil {
		return errorResult(err)
	}
	var cols, rows uint32
	if in.Cols != nil {
		cols = *in.Cols
	}
	if in.Rows != nil {
		rows = *in.Rows
	}
	sh, err := s.OpenShell(ctx, cols, rows)
	if err != nil {
		return errorResult(err)
	}
	info := sh.Info()
	return okResult(SshShellOpenOutput{ShellID: info.ShellID, Cols: info.Cols, Rows: info.Rows})
}

type SshShellWriteInput struct {
	ShellID    string `json:"shell_id" jsonschema:"opaque shell UUID"`
	Data       string `json:"data" jsonschema:"bytes to write to the shell PTY"`
	HandleSudo *bool  `json:"handle_sudo,omitempty" jsonschema:"arm sudo prompt interception"`
}

type SshShellWriteOutput struct {
	WrittenBytes uint32 `json:"written_bytes"`
	SudoArmed    bool   `json:"sudo_armed"`
}

func (a *API) shellWrite(_ context.Context, _ *mcp.CallToolRequest, in SshShellWriteInput) (*mcp.CallToolResult, any, error) {
	_, sh, err := a.manager.GetShell(in.ShellID)
	if err != nil {
		return errorResult(err)
	}
	handleSudo := in.HandleSudo != nil && *in.HandleSudo
	n, armed, err := sh.Write(in.Data, handleSudo)
	if err != nil {
		return errorResult(err)
	}
	return okResult(SshShellWriteOutput{WrittenBytes: n, SudoArmed: armed})
}

type SshShellReadInput struct {
	ShellID   string  `json:"shell_id" jsonschema:"opaque shell UUID"`
	TimeoutMS *uint32 `json:"timeout_ms,omitempty" jsonschema:"read wait in milliseconds, default 1000"`
	MaxBytes  *uint32 `json:"max_bytes,omitempty" jsonschema:"maximum bytes to return, default 65536"`
}

type SshShellReadOutput struct {
	Data       string               `json:"data"`
	Closed     bool                 `json:"closed"`
	Events     []session.ShellEvent `json:"events"`
	ExitStatus *int32               `json:"exit_status,omitempty"`
}

func (a *API) shellRead(ctx context.Context, _ *mcp.CallToolRequest, in SshShellReadInput) (*mcp.CallToolResult, any, error) {
	_, sh, err := a.manager.GetShell(in.ShellID)
	if err != nil {
		return errorResult(err)
	}
	timeout := time.Second
	if in.TimeoutMS != nil {
		timeout = time.Duration(*in.TimeoutMS) * time.Millisecond
	}
	maxBytes := 64 * 1024
	if in.MaxBytes != nil && *in.MaxBytes > 0 {
		maxBytes = int(*in.MaxBytes)
	}
	data, closed, events, status, err := sh.Read(ctx, timeout, maxBytes)
	if err != nil {
		return errorResult(err)
	}
	if events == nil {
		events = []session.ShellEvent{}
	}
	return okResult(SshShellReadOutput{Data: data, Closed: closed, Events: events, ExitStatus: status})
}

type SshShellResizeInput struct {
	ShellID string `json:"shell_id" jsonschema:"opaque shell UUID"`
	Cols    uint32 `json:"cols" jsonschema:"terminal columns"`
	Rows    uint32 `json:"rows" jsonschema:"terminal rows"`
}

type SshShellResizeOutput struct {
	OK bool `json:"ok"`
}

func (a *API) shellResize(_ context.Context, _ *mcp.CallToolRequest, in SshShellResizeInput) (*mcp.CallToolResult, any, error) {
	_, sh, err := a.manager.GetShell(in.ShellID)
	if err != nil {
		return errorResult(err)
	}
	if err := sh.Resize(in.Cols, in.Rows); err != nil {
		return errorResult(err)
	}
	return okResult(SshShellResizeOutput{OK: true})
}

type SshShellCloseInput struct {
	ShellID string `json:"shell_id" jsonschema:"opaque shell UUID"`
	Force   *bool  `json:"force,omitempty" jsonschema:"force kill instead of polite close"`
}

type SshShellCloseOutput struct {
	Closed bool `json:"closed"`
}

func (a *API) shellClose(_ context.Context, _ *mcp.CallToolRequest, in SshShellCloseInput) (*mcp.CallToolResult, any, error) {
	_, sh, err := a.manager.GetShell(in.ShellID)
	if err != nil {
		return errorResult(err)
	}
	force := in.Force != nil && *in.Force
	if err := sh.Close(force); err != nil {
		return errorResult(err)
	}
	return okResult(SshShellCloseOutput{Closed: true})
}

type SshListSessionsInput struct{}

type SshListSessionsOutput struct {
	Sessions []session.SessionSummary `json:"sessions"`
}

func (a *API) listSessions(_ context.Context, _ *mcp.CallToolRequest, _ SshListSessionsInput) (*mcp.CallToolResult, any, error) {
	list := a.manager.List()
	if list == nil {
		list = []session.SessionSummary{}
	}
	return okResult(SshListSessionsOutput{Sessions: list})
}

func okResult(v any) (*mcp.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return errorResult(toolerr.Newf("internal_error", "marshal result: %v", err))
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
	}, nil, nil
}

type errorEnvelope struct {
	Error *toolerr.Error `json:"error"`
}

func errorResult(err error) (*mcp.CallToolResult, any, error) {
	te, ok := toolerr.As(err)
	if !ok || te == nil {
		te = toolerr.New("internal_error", err.Error())
	}
	if te.Details == nil {
		te.Details = map[string]any{}
	}
	b, _ := json.Marshal(errorEnvelope{Error: te})
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
	}, nil, nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
