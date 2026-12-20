package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func emptyEnv(dir string) ConfigEnv {
	return ConfigEnv{HomeDir: dir, Getenv: func(string) string { return "" }}
}

func TestParseConfigValidYAMLAndJSON(t *testing.T) {
	yamlConfig := `version: 1
sources:
  vault-main:
    type: vault
    address: http://127.0.0.1:8200
    token_file: /tmp/token
    mount: custommount
    version: v1
    http_timeout: 2s
  files-json:
    type: json
    path: /tmp/creds.json
  files-yaml:
    type: yaml
    path: /tmp/creds.yaml
credentials:
  - name: native
    type: ssh_config
  - name: vault-cred
    type: vault
    source: vault-main
    path: ssh/{alias}
    username:
      path: ssh/{alias}/login
      selector: .user
    password: .password
    sudo_password: .sudo
  - name: json-cred
    type: json
    source: files-json
    username: .credentials[0].username
    private_key:
      source: files-yaml
      selector: .alt.key
  - name: file-cred
    type: file
    username: alice
    path: /tmp/pw
    sudo_password_path: /tmp/sudo
  - name: plain-cred
    type: plaintext
    username: alice
    password: pw
    sudo_password: sudo
  - name: key-cred
    type: privkey
    username: alice
    private_key_path: /tmp/id_ed25519
default:
  - vault-cred
  - native
`
	cfg, err := ParseConfig([]byte(yamlConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != 1 || len(cfg.Sources) != 3 || len(cfg.Credentials) != 6 {
		t.Fatalf("unexpected config: %#v", cfg)
	}
	if cfg.Sources["vault-main"].Version != "v1" || cfg.Sources["vault-main"].Mount != "custommount" || cfg.Sources["vault-main"].HTTPTimeout.Duration.Seconds() != 2 {
		t.Fatalf("unexpected vault source: %#v", cfg.Sources["vault-main"])
	}
	vaultCred := cfg.Credentials[1]
	if vaultCred.Username.Expression != ".user" || vaultCred.Username.Path != "ssh/{alias}/login" || vaultCred.Password.Expression != ".password" {
		t.Fatalf("unexpected vault selectors: %#v", vaultCred)
	}
	jsonCred := cfg.Credentials[2]
	if jsonCred.PrivateKey.Source != "files-yaml" || jsonCred.PrivateKey.Expression != ".alt.key" {
		t.Fatalf("unexpected json field override: %#v", jsonCred)
	}
	if len(cfg.Default) != 2 || cfg.Default[0] != "vault-cred" {
		t.Fatalf("unexpected default: %#v", cfg.Default)
	}

	jsonConfig := `{
  "version": 1,
  "sources": {"f": {"type": "json", "path": "/tmp/data.json"}},
  "credentials": [
    {"name": "native", "type": "ssh_config"},
    {"name": "j", "type": "json", "source": "f", "username": ".user", "password": ".pass"}
  ],
  "default": ["native", "j"]
}`
	cfgJSON, err := ParseConfig([]byte(jsonConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfgJSON.Version != 1 || len(cfgJSON.Credentials) != 2 || cfgJSON.Credentials[1].Username.Expression != ".user" {
		t.Fatalf("unexpected JSON config: %#v", cfgJSON)
	}
	if cfgJSON.Sources["f"].Type != "json" || cfgJSON.Sources["f"].Path != "/tmp/data.json" {
		t.Fatalf("unexpected JSON source: %#v", cfgJSON.Sources["f"])
	}
}

func TestParseConfigStrictValidation(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		wantErr string
	}{
		{
			name:    "missing version",
			config:  "credentials:\n  - name: native\n    type: ssh_config\n",
			wantErr: "version must be 1",
		},
		{
			name:    "wrong version",
			config:  "version: 2\ncredentials:\n  - name: native\n    type: ssh_config\n",
			wantErr: "version must be 1",
		},
		{
			name:    "old providers format",
			config:  "providers:\n  - type: ssh_config\n",
			wantErr: "field providers not found",
		},
		{
			name:    "unknown top-level field",
			config:  "version: 1\ncredentials:\n  - name: native\n    type: ssh_config\nbogus: 1\n",
			wantErr: "field bogus not found",
		},
		{
			name:    "empty credentials",
			config:  "version: 1\ncredentials: []\n",
			wantErr: "credentials must not be empty",
		},
		{
			name:    "missing credential name",
			config:  "version: 1\ncredentials:\n  - type: ssh_config\n",
			wantErr: "credential name is required",
		},
		{
			name:    "invalid credential name",
			config:  "version: 1\ncredentials:\n  - name: a,b\n    type: ssh_config\n",
			wantErr: "must not contain whitespace, commas or '='",
		},
		{
			name:    "duplicate credential names",
			config:  "version: 1\ncredentials:\n  - name: dup\n    type: ssh_config\n  - name: dup\n    type: ssh_config\n",
			wantErr: `duplicate credential name "dup"`,
		},
		{
			name:    "unknown credential type",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: bogus\n",
			wantErr: `unknown credential type "bogus"`,
		},
		{
			name:    "missing credential type",
			config:  "version: 1\ncredentials:\n  - name: c\n",
			wantErr: "type is required",
		},
		{
			name:    "ssh_config rejects settings",
			config:  "version: 1\ncredentials:\n  - name: native\n    type: ssh_config\n    path: /tmp/x\n",
			wantErr: "does not accept path",
		},
		{
			name:    "unknown credential field",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: plaintext\n    username: u\n    password: p\n    prefix: x\n",
			wantErr: "field prefix not found",
		},
		{
			name:    "unknown source type",
			config:  "version: 1\nsources:\n  s:\n    type: bogus\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: `unknown source type "bogus"`,
		},
		{
			name:    "source missing type",
			config:  "version: 1\nsources:\n  s:\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "source \"s\": type is required",
		},
		{
			name:    "source invalid name",
			config:  "version: 1\nsources:\n  \"bad name\":\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "must not contain whitespace, commas or '='",
		},
		{
			name:    "vault missing address",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    token: tok\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "address is required",
		},
		{
			name:    "vault invalid address",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: ftp://x\n    token: tok\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "must be an http(s) URL",
		},
		{
			name:    "vault token and token_file",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    token_file: /tmp/t\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "token and token_file are mutually exclusive",
		},
		{
			name:    "vault missing token",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "token or token_file is required",
		},
		{
			name:    "vault invalid version",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    version: v3\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "version must be v1 or v2",
		},
		{
			name:    "vault invalid mount",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    mount: a/b\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "must be a single path segment",
		},
		{
			name:    "vault empty explicit mount",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    mount: /\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "mount must not be empty",
		},
		{
			name:    "vault negative timeout",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    http_timeout: -1s\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "http_timeout must be positive",
		},
		{
			name:    "vault invalid duration",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    http_timeout: nope\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: `invalid duration "nope"`,
		},
		{
			name:    "vault source rejects path",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "does not accept path",
		},
		{
			name:    "json source rejects address",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\n    address: http://x\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "does not accept address",
		},
		{
			name:    "json source missing path",
			config:  "version: 1\nsources:\n  s:\n    type: json\ncredentials:\n  - name: c\n    type: ssh_config\n",
			wantErr: "path is required",
		},
		{
			name:    "vault credential missing source",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\ncredentials:\n  - name: c\n    type: vault\n    path: p\n    username: .u\n    password: .p\n",
			wantErr: "source is required",
		},
		{
			name:    "vault credential unknown source",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: vault\n    source: missing\n    path: p\n    username: .u\n    password: .p\n",
			wantErr: `source "missing" is not defined`,
		},
		{
			name:    "vault credential wrong source type",
			config:  "version: 1\nsources:\n  f:\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: vault\n    source: f\n    path: p\n    username: .u\n    password: .p\n",
			wantErr: `has type "json", want "vault"`,
		},
		{
			name:    "vault credential missing path",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\ncredentials:\n  - name: c\n    type: vault\n    source: s\n    username: .u\n    password: .p\n",
			wantErr: "path is required",
		},
		{
			name:    "vault credential missing username",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\ncredentials:\n  - name: c\n    type: vault\n    source: s\n    path: p\n    password: .p\n",
			wantErr: "username selector is required",
		},
		{
			name:    "vault credential missing secret",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\ncredentials:\n  - name: c\n    type: vault\n    source: s\n    path: p\n    username: .u\n",
			wantErr: "password or private_key selector is required",
		},
		{
			name:    "vault credential rejects source selector",
			config:  "version: 1\nsources:\n  s:\n    type: vault\n    address: http://x\n    token: t\ncredentials:\n  - name: c\n    type: vault\n    source: s\n    path: p\n    username:\n      source: other\n      selector: .u\n    password: .p\n",
			wantErr: "username selector does not accept source",
		},
		{
			name:    "json credential source mismatch",
			config:  "version: 1\nsources:\n  s:\n    type: yaml\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username: .u\n    password: .p\n",
			wantErr: `has type "yaml", want "json"`,
		},
		{
			name:    "json credential rejects path selector",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username:\n      path: /tmp/x\n      selector: .u\n    password: .p\n",
			wantErr: "username selector does not accept path",
		},
		{
			name:    "json credential field source unknown",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username: .u\n    password:\n      source: missing\n      selector: .p\n",
			wantErr: `references unknown source "missing"`,
		},
		{
			name:    "json credential field source wrong type",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\n  v:\n    type: vault\n    address: http://x\n    token: t\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username: .u\n    password:\n      source: v\n      selector: .p\n",
			wantErr: `has type "vault", want json or yaml`,
		},
		{
			name:    "invalid jq selector",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username: \".foo[\"\n    password: .p\n",
			wantErr: "invalid selector",
		},
		{
			name:    "selector object unknown key",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username:\n      bogus: x\n      selector: .u\n    password: .p\n",
			wantErr: `unknown selector field "bogus"`,
		},
		{
			name:    "selector object missing selector",
			config:  "version: 1\nsources:\n  s:\n    type: json\n    path: /tmp/x\ncredentials:\n  - name: c\n    type: json\n    source: s\n    username:\n      source: s\n    password: .p\n",
			wantErr: `requires a non-empty "selector"`,
		},
		{
			name:    "file credential missing username",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: file\n    path: /tmp/pw\n",
			wantErr: "username is required",
		},
		{
			name:    "file credential missing path",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: file\n    username: alice\n",
			wantErr: "path is required",
		},
		{
			name:    "file credential rejects password",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: file\n    username: alice\n    path: /tmp/pw\n    password: x\n",
			wantErr: "does not accept password",
		},
		{
			name:    "file credential rejects selector object",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: file\n    username:\n      selector: .u\n    path: /tmp/pw\n",
			wantErr: "username must be a literal string",
		},
		{
			name:    "plaintext missing password",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: plaintext\n    username: alice\n",
			wantErr: "password is required",
		},
		{
			name:    "plaintext missing username",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: plaintext\n    password: pw\n",
			wantErr: "username is required",
		},
		{
			name:    "plaintext rejects selector object",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: plaintext\n    username: alice\n    password:\n      selector: .p\n",
			wantErr: "password must be a literal string",
		},
		{
			name:    "privkey missing key",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: privkey\n    username: alice\n",
			wantErr: "private_key or private_key_path is required",
		},
		{
			name:    "privkey both key forms",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: privkey\n    username: alice\n    private_key_path: /tmp/k\n    private_key: KEY\n",
			wantErr: "private_key and private_key_path are mutually exclusive",
		},
		{
			name:    "privkey missing username",
			config:  "version: 1\ncredentials:\n  - name: c\n    type: privkey\n    private_key_path: /tmp/k\n",
			wantErr: "username is required",
		},
		{
			name:    "default unknown credential",
			config:  "version: 1\ncredentials:\n  - name: native\n    type: ssh_config\ndefault:\n  - missing\n",
			wantErr: `default references unknown credential "missing"`,
		},
		{
			name:    "malformed yaml",
			config:  "version: 1\ncredentials:\n  - name: [\n",
			wantErr: "parse auth config",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.config))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseConfigDuplicateSourceKey(t *testing.T) {
	config := `version: 1
sources:
  s:
    type: json
    path: /tmp/a.json
  s:
    type: json
    path: /tmp/b.json
credentials:
  - name: native
    type: ssh_config
`
	if _, err := ParseConfig([]byte(config)); err == nil {
		t.Fatal("expected duplicate source key error")
	}
}

func TestBuildRegistryDefaultChainAndOmittedDefault(t *testing.T) {
	dir := t.TempDir()
	config := `version: 1
credentials:
  - name: native
    type: ssh_config
  - name: plain
    type: plaintext
    username: alice
    password: pw
`
	cfg, err := ParseConfig([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := BuildRegistry(cfg, emptyEnv(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(registry.CredentialNames(), ","); got != "native,plain" {
		t.Fatalf("credential names = %q", got)
	}
	if got := strings.Join(registry.DefaultChain(), ","); got != "native,plain" {
		t.Fatalf("default chain = %q", got)
	}

	configExplicitEmpty := `version: 1
credentials:
  - name: native
    type: ssh_config
default: []
`
	cfgEmpty, err := ParseConfig([]byte(configExplicitEmpty))
	if err != nil {
		t.Fatal(err)
	}
	registryEmpty, err := BuildRegistry(cfgEmpty, emptyEnv(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := registryEmpty.DefaultChain(); len(got) != 0 {
		t.Fatalf("expected empty explicit default, got %#v", got)
	}
}

func TestBuildRegistryDefaultChainOrderAndOverride(t *testing.T) {
	dir := t.TempDir()
	config := `version: 1
credentials:
  - name: a
    type: plaintext
    username: user-a
    password: pw-a
  - name: b
    type: plaintext
    username: user-b
    password: pw-b
  - name: c
    type: plaintext
    username: user-c
    password: pw-c
default:
  - b
  - a
`
	cfg, err := ParseConfig([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := BuildRegistry(cfg, emptyEnv(dir))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := registry.Candidates(t.Context(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 2 || creds[0].Name != "b" || creds[1].Name != "a" {
		t.Fatalf("default candidates = %#v", creds)
	}
	override, err := registry.Candidates(t.Context(), "host", []string{"c", "a"})
	if err != nil {
		t.Fatal(err)
	}
	if len(override) != 2 || override[0].Name != "c" || override[1].Name != "a" {
		t.Fatalf("override candidates = %#v", override)
	}
	repeated, err := registry.Candidates(t.Context(), "host", []string{"a", "a", "c"})
	if err != nil {
		t.Fatal(err)
	}
	if len(repeated) != 3 || repeated[0].Name != "a" || repeated[1].Name != "a" || repeated[2].Name != "c" {
		t.Fatalf("repeated candidates = %#v", repeated)
	}
	_, err = registry.Candidates(t.Context(), "host", []string{"a", "bogus", "missing"})
	var unknown *UnknownCredentialError
	if !errors.As(err, &unknown) {
		t.Fatalf("expected UnknownCredentialError, got %v", err)
	}
	if len(unknown.Names) != 2 || unknown.Names[0] != "bogus" || unknown.Names[1] != "missing" {
		t.Fatalf("unknown names = %#v", unknown.Names)
	}
	if !strings.Contains(err.Error(), `"bogus"`) || !strings.Contains(err.Error(), `"missing"`) {
		t.Fatalf("unexpected unknown error: %v", err)
	}
}

func TestBuildRegistrySourceTokenFileErrors(t *testing.T) {
	dir := t.TempDir()
	cfg, err := ParseConfig([]byte(`version: 1
sources:
  s:
    type: vault
    address: http://127.0.0.1:8200
    token_file: ` + filepath.Join(dir, "missing-token") + `
credentials:
  - name: c
    type: vault
    source: s
    path: ssh/{alias}
    username: .u
    password: .p
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildRegistry(cfg, emptyEnv(dir)); err == nil || !strings.Contains(err.Error(), "read token_file") {
		t.Fatalf("unexpected error: %v", err)
	}

	emptyToken := writeTempFile(t, dir, "empty-token", "\n")
	cfg2, err := ParseConfig([]byte(`version: 1
sources:
  s:
    type: vault
    address: http://127.0.0.1:8200
    token_file: ` + emptyToken + `
credentials:
  - name: c
    type: vault
    source: s
    path: ssh/{alias}
    username: .u
    password: .p
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildRegistry(cfg2, emptyEnv(dir)); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadConfigFileMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := LoadConfigFile(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
}
