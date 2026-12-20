package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSelectorExtraction(t *testing.T) {
	payload := map[string]any{
		"username": "alice",
		"nested": map[string]any{
			"user": "bob",
		},
		"credentials": []any{
			map[string]any{"username": "first"},
			map[string]any{"username": "second", "password": "pw"},
		},
		"count": 42,
		"flag":  true,
		"empty": "",
		"null":  nil,
		"list":  []any{"a", "b"},
	}
	cases := []struct {
		expr string
		want string
		ok   bool
	}{
		{".username", "alice", true},
		{".nested.user", "bob", true},
		{".credentials[0].username", "first", true},
		{".credentials[1].password", "pw", true},
		{".missing", "", false},
		{".missing.deep", "", false},
		{".null", "", false},
		{".empty", "", false},
		{".count", "", false},
		{".flag", "", false},
		{".credentials", "", false},
		{".list[1]", "b", true},
	}
	for _, tc := range cases {
		sel, err := compileSelector(tc.expr)
		if err != nil {
			t.Fatalf("compile %q: %v", tc.expr, err)
		}
		got, ok := sel.evalString(payload)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("selector %q = (%q, %v), want (%q, %v)", tc.expr, got, ok, tc.want, tc.ok)
		}
	}
	if _, err := compileSelector(".foo["); err == nil {
		t.Fatal("expected invalid selector error")
	}
	if _, err := compileSelector(""); err == nil {
		t.Fatal("expected empty selector error")
	}
}

func buildRegistryFromConfig(t *testing.T, dir, configYAML string, extraEnv ...func(*ConfigEnv)) *Registry {
	t.Helper()
	cfg, err := ParseConfig([]byte(configYAML))
	if err != nil {
		t.Fatal(err)
	}
	env := ConfigEnv{HomeDir: dir, Getenv: func(string) string { return "" }}
	for _, fn := range extraEnv {
		fn(&env)
	}
	registry, err := BuildRegistry(cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func TestVaultProviderV2PathSelectorsAndDefaults(t *testing.T) {
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		if r.URL.Path != "/v1/secret/data/ssh/lab-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"credentials":[{"user":"vaultuser","password":"vp","sudo_password":"vsp"}]}}}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  vault-main:
    type: vault
    address: `+srv.URL+`
    token: tok
credentials:
  - name: vault-cred
    type: vault
    source: vault-main
    path: ssh/{alias}
    username: .credentials[0].user
    password: .credentials[0].password
    sudo_password: .credentials[0].sudo_password
`, func(env *ConfigEnv) { env.HTTPClient = srv.Client() })

	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 {
		t.Fatalf("expected 1 candidate, got %#v", creds)
	}
	cred := creds[0]
	if cred.Name != "vault-cred" || cred.Type != CredentialTypeVault || cred.User != "vaultuser" ||
		cred.AuthMethod != AuthMethodPassword || cred.Password != "vp" || cred.SudoPassword != "vsp" {
		t.Fatalf("unexpected candidate: %#v", cred)
	}
	if gotPath != "/v1/secret/data/ssh/lab-1" || gotToken != "tok" {
		t.Fatalf("request path=%q token=%q", gotPath, gotToken)
	}
}

func TestVaultProviderV1PathAndSelectors(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.URL.Path != "/v1/secret/ssh/lab-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"username":"v1user","password":"v1pw"}}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  vault-main:
    type: vault
    address: `+srv.URL+`
    token: tok
    mount: secret
    version: v1
credentials:
  - name: vault-v1
    type: vault
    source: vault-main
    path: ssh/{alias}
    username: .username
    password: .password
`, func(env *ConfigEnv) { env.HTTPClient = srv.Client() })

	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].User != "v1user" || creds[0].Password != "v1pw" || creds[0].SudoPassword != "" {
		t.Fatalf("unexpected v1 candidates: %#v", creds)
	}
	if gotPath != "/v1/secret/ssh/lab-1" {
		t.Fatalf("v1 path = %q", gotPath)
	}
}

func TestVaultProviderFieldPathOverridesAndPrivateKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/secret/data/ssh/lab-1/login":
			_, _ = io.WriteString(w, `{"data":{"data":{"user":"splituser"}}}`)
		case "/v1/secret/data/ssh/lab-1/key":
			_, _ = io.WriteString(w, `{"data":{"data":{"material":"KEYDATA"}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  vault-main:
    type: vault
    address: `+srv.URL+`
    token: tok
credentials:
  - name: split
    type: vault
    source: vault-main
    path: ssh/{alias}
    username:
      path: ssh/{alias}/login
      selector: .user
    private_key:
      path: ssh/{alias}/key
      selector: .material
`, func(env *ConfigEnv) { env.HTTPClient = srv.Client() })

	creds, err := registry.Candidates(context.Background(), "lab-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].User != "splituser" || creds[0].AuthMethod != AuthMethodPublicKey || creds[0].PrivateKey != "KEYDATA" {
		t.Fatalf("unexpected split candidates: %#v", creds)
	}
}

func TestVaultProviderSkipsMissingAndNonStringRequiredSelectors(t *testing.T) {
	payload := `{"data":{"data":{"good_user":"vaultuser","good_pw":"vp","bad_pw":123,"empty":""}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  s:
    type: vault
    address: `+srv.URL+`
    token: tok
credentials:
  - name: missing-user
    type: vault
    source: s
    path: ssh/{alias}
    username: .missing
    password: .good_pw
  - name: non-string-password
    type: vault
    source: s
    path: ssh/{alias}
    username: .good_user
    password: .bad_pw
  - name: empty-password
    type: vault
    source: s
    path: ssh/{alias}
    username: .good_user
    password: .empty
  - name: no-sudo-missing
    type: vault
    source: s
    path: ssh/{alias}
    username: .good_user
    password: .good_pw
    sudo_password: .missing_sudo
  - name: no-sudo-null
    type: vault
    source: s
    path: ssh/{alias}
    username: .good_user
    password: .good_pw
    sudo_password: .null_sudo
`, func(env *ConfigEnv) { env.HTTPClient = srv.Client() })
	payload = `{"data":{"data":{"good_user":"vaultuser","good_pw":"vp","bad_pw":123,"empty":"","null_sudo":null}}}`

	for _, name := range []string{"missing-user", "non-string-password", "empty-password"} {
		creds, err := registry.Candidates(context.Background(), "lab-1", []string{name})
		if err != nil {
			t.Fatal(err)
		}
		if len(creds) != 0 {
			t.Fatalf("credential %s should produce no candidates, got %#v", name, creds)
		}
	}
	for _, name := range []string{"no-sudo-missing", "no-sudo-null"} {
		creds, err := registry.Candidates(context.Background(), "lab-1", []string{name})
		if err != nil {
			t.Fatal(err)
		}
		if len(creds) != 1 || creds[0].User != "vaultuser" || creds[0].Password != "vp" || creds[0].SudoPassword != "" {
			t.Fatalf("credential %s should produce candidate without sudo, got %#v", name, creds)
		}
	}
}

func TestVaultProviderSharedSourceCachesPathRequest(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/v1/secret/data/ssh/lab-1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"data":{"credentials":[{"user":"ghost","password":"gp"},{"user":"vaultuser","password":"vp","sudo_password":"vsp"}]}}}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  shared:
    type: vault
    address: `+srv.URL+`
    token: tok
credentials:
  - name: vault-ghost
    type: vault
    source: shared
    path: ssh/{alias}
    username: .credentials[0].user
    password: .credentials[0].password
  - name: vault-main
    type: vault
    source: shared
    path: ssh/{alias}
    username: .credentials[1].user
    password: .credentials[1].password
    sudo_password: .credentials[1].sudo_password
`, func(env *ConfigEnv) { env.HTTPClient = srv.Client() })

	creds, err := registry.Candidates(context.Background(), "lab-1", []string{"vault-ghost", "vault-main"})
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 2 || creds[0].User != "ghost" || creds[1].User != "vaultuser" || creds[1].SudoPassword != "vsp" {
		t.Fatalf("unexpected shared candidates: %#v", creds)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("expected 1 shared vault request, got %d", got)
	}
}

func TestVaultProviderHTTPFailureYieldsNoCandidates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  s:
    type: vault
    address: `+srv.URL+`
    token: tok
credentials:
  - name: v
    type: vault
    source: s
    path: ssh/{alias}
    username: .u
    password: .p
`, func(env *ConfigEnv) { env.HTTPClient = srv.Client() })
	creds, err := registry.Candidates(context.Background(), "missing", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 0 {
		t.Fatalf("expected no candidates, got %#v", creds)
	}
}

func TestJSONAndYAMLProviderSelectorsAndSourceOverride(t *testing.T) {
	dir := t.TempDir()
	jsonPath := writeTempFile(t, dir, "creds.json", `{
  "credentials": [
    {"username": "jsonuser", "password": "jsonpw", "sudo_password": "jsudos"}
  ]
}`)
	yamlPath := writeTempFile(t, dir, "creds.yaml", `alt:
  key: YAMLKEY
  list:
    - username: yamluser
      password: yamlpw
      sudo_password: yamlsudo
`)
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  json-file:
    type: json
    path: `+jsonPath+`
  yaml-file:
    type: yaml
    path: `+yamlPath+`
credentials:
  - name: json-pw
    type: json
    source: json-file
    username: .credentials[0].username
    password: .credentials[0].password
    sudo_password: .credentials[0].sudo_password
  - name: json-key-override
    type: json
    source: json-file
    username: .credentials[0].username
    private_key:
      source: yaml-file
      selector: .alt.key
  - name: yaml-pw
    type: yaml
    source: yaml-file
    username: .alt.list[0].username
    password: .alt.list[0].password
    sudo_password: .alt.list[0].sudo_password
`)
	creds, err := registry.Candidates(context.Background(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", creds)
	}
	if creds[0].Name != "json-pw" || creds[0].User != "jsonuser" || creds[0].Password != "jsonpw" || creds[0].SudoPassword != "jsudos" {
		t.Fatalf("unexpected json password candidate: %#v", creds[0])
	}
	if creds[1].Name != "json-key-override" || creds[1].User != "jsonuser" || creds[1].AuthMethod != AuthMethodPublicKey || creds[1].PrivateKey != "YAMLKEY" {
		t.Fatalf("unexpected json key override candidate: %#v", creds[1])
	}
	if creds[2].Name != "yaml-pw" || creds[2].User != "yamluser" || creds[2].Password != "yamlpw" || creds[2].SudoPassword != "yamlsudo" {
		t.Fatalf("unexpected yaml candidate: %#v", creds[2])
	}
}

func TestJSONAndYAMLProviderMissingAndNonStringSkip(t *testing.T) {
	dir := t.TempDir()
	jsonPath := writeTempFile(t, dir, "creds.json", `{"user":"ok","pw":7,"empty":""}`)
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  f:
    type: json
    path: `+jsonPath+`
credentials:
  - name: nonstring
    type: json
    source: f
    username: .user
    password: .pw
  - name: missing
    type: json
    source: f
    username: .missing
    password: .user
  - name: empty-pw
    type: json
    source: f
    username: .user
    password: .empty
`)
	for _, name := range []string{"nonstring", "missing", "empty-pw"} {
		creds, err := registry.Candidates(context.Background(), "host", []string{name})
		if err != nil {
			t.Fatal(err)
		}
		if len(creds) != 0 {
			t.Fatalf("credential %s should be skipped, got %#v", name, creds)
		}
	}
}

func TestFilePlaintextAndPrivkeyCredentials(t *testing.T) {
	dir := t.TempDir()
	pwPath := writeTempFile(t, dir, "password", "line1\nline2\r\n\r\n")
	sudoPath := writeTempFile(t, dir, "sudo", "sudo-secret\n")
	missingPath := filepath.Join(dir, "missing")

	registry := buildRegistryFromConfig(t, dir, `version: 1
credentials:
  - name: file-cred
    type: file
    username: fileuser
    path: `+pwPath+`
    sudo_password_path: `+sudoPath+`
  - name: file-no-sudo
    type: file
    username: fileuser
    path: `+pwPath+`
    sudo_password_path: `+missingPath+`
  - name: file-missing
    type: file
    username: fileuser
    path: `+missingPath+`
  - name: plain-cred
    type: plaintext
    username: plainuser
    password: "p w"
    sudo_password: "s p"
  - name: key-path
    type: privkey
    username: keyuser
    private_key_path: ~/id_ed25519
    sudo_password: keysudo
  - name: key-inline
    type: privkey
    username: inlineuser
    private_key: KEYDATA
`)

	byName := func(chain []string) []Credential {
		creds, err := registry.Candidates(context.Background(), "host", chain)
		if err != nil {
			t.Fatal(err)
		}
		return creds
	}

	fileCreds := byName([]string{"file-cred"})
	if len(fileCreds) != 1 || fileCreds[0].User != "fileuser" || fileCreds[0].Password != "line1\nline2" || fileCreds[0].SudoPassword != "sudo-secret" {
		t.Fatalf("unexpected file candidate: %#v", fileCreds)
	}
	noSudo := byName([]string{"file-no-sudo"})
	if len(noSudo) != 1 || noSudo[0].Password != "line1\nline2" || noSudo[0].SudoPassword != "" {
		t.Fatalf("unexpected file no-sudo candidate: %#v", noSudo)
	}
	if got := byName([]string{"file-missing"}); len(got) != 0 {
		t.Fatalf("missing file should yield no candidate, got %#v", got)
	}
	plain := byName([]string{"plain-cred"})
	if len(plain) != 1 || plain[0].User != "plainuser" || plain[0].Password != "p w" || plain[0].SudoPassword != "s p" {
		t.Fatalf("unexpected plaintext candidate: %#v", plain)
	}
	keyPath := byName([]string{"key-path"})
	wantPath := filepath.Join(dir, "id_ed25519")
	if len(keyPath) != 1 || keyPath[0].User != "keyuser" || keyPath[0].AuthMethod != AuthMethodPublicKey ||
		keyPath[0].PrivateKeyPath != wantPath || keyPath[0].SudoPassword != "keysudo" {
		t.Fatalf("unexpected privkey path candidate: %#v", keyPath)
	}
	keyInline := byName([]string{"key-inline"})
	if len(keyInline) != 1 || keyInline[0].User != "inlineuser" || keyInline[0].PrivateKey != "KEYDATA" || keyInline[0].PrivateKeyPath != "" {
		t.Fatalf("unexpected privkey inline candidate: %#v", keyInline)
	}
}

func TestSharedFileSourceLoadedOnce(t *testing.T) {
	dir := t.TempDir()
	jsonPath := writeTempFile(t, dir, "creds.json", `{"a":{"user":"u1","pw":"p1"},"b":{"user":"u2","pw":"p2"}}`)
	cfg, err := ParseConfig([]byte(`version: 1
sources:
  shared:
    type: json
    path: ` + jsonPath + `
credentials:
  - name: one
    type: json
    source: shared
    username: .a.user
    password: .a.pw
  - name: two
    type: json
    source: shared
    username: .b.user
    password: .b.pw
`))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := BuildRegistry(cfg, emptyEnv(dir))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := registry.Candidates(context.Background(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 2 || creds[0].User != "u1" || creds[1].User != "u2" {
		t.Fatalf("unexpected shared file candidates: %#v", creds)
	}
	// The shared source caches its parsed document on the fileSource instance.
	src := registry.providers["one"].(*selectCredentialProvider).baseFile
	if got := registry.providers["two"].(*selectCredentialProvider).baseFile; got != src {
		t.Fatal("credentials using the same source must share one file source instance")
	}
}

func TestFileCredentialTrimsOnlyTrailingCRLF(t *testing.T) {
	dir := t.TempDir()
	pwPath := writeTempFile(t, dir, "pw", "  spaced secret  \r\n")
	registry := buildRegistryFromConfig(t, dir, `version: 1
credentials:
  - name: f
    type: file
    username: u
    path: `+pwPath+`
`)
	creds, err := registry.Candidates(context.Background(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Password != "  spaced secret  " {
		t.Fatalf("file content should preserve inner/leading/trailing spaces, got %#v", creds)
	}
	if _, err := os.Stat(pwPath); err != nil {
		t.Fatal(err)
	}
}

func TestVaultProviderTimeoutDefaultsFromSource(t *testing.T) {
	dir := t.TempDir()
	cfg, err := ParseConfig([]byte(`version: 1
sources:
  s:
    type: vault
    address: http://127.0.0.1:8200
    token: tok
    http_timeout: 2s
credentials:
  - name: v
    type: vault
    source: s
    path: p
    username: .u
    password: .p
`))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := BuildRegistry(cfg, emptyEnv(dir))
	if err != nil {
		t.Fatal(err)
	}
	src := registry.providers["v"].(*selectCredentialProvider).vault
	if src.client.Timeout != 2*time.Second {
		t.Fatalf("vault timeout = %s, want 2s", src.client.Timeout)
	}
	if src.mount != "secret" || src.version != "v2" {
		t.Fatalf("unexpected vault defaults mount=%q version=%q", src.mount, src.version)
	}
	if strings.TrimSpace(src.addr) == "" {
		t.Fatal("missing address")
	}
}

func TestJSONSelectorPreservesExactStringValue(t *testing.T) {
	dir := t.TempDir()
	jsonPath := writeTempFile(t, dir, "creds.json", `{"username":"u","password":" secret\n"}`)
	registry := buildRegistryFromConfig(t, dir, `version: 1
sources:
  f:
    type: json
    path: `+jsonPath+`
credentials:
  - name: exact
    type: json
    source: f
    username: .username
    password: .password
`)
	creds, err := registry.Candidates(context.Background(), "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Password != " secret\n" {
		t.Fatalf("JSON string value must be preserved exactly, got %#v", creds)
	}
}
