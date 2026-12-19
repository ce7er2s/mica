package auth

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialsFromSecret(t *testing.T) {
	got := credentialsFromSecret(map[string]any{
		"credentials": []any{
			map[string]any{"user": "admin", "password": "pw", "sudo_password": "spw"},
			map[string]any{"login": "root", "private_key": "KEYDATA"},
			map[string]any{"user": "empty"},
		},
	}, "vault")
	if len(got) != 2 {
		t.Fatalf("expected 2 credentials, got %#v", got)
	}
	if got[0].User != "admin" || got[0].AuthMethod != AuthMethodPassword || got[0].Password != "pw" || got[0].SudoPassword != "spw" {
		t.Fatalf("unexpected first cred: %#v", got[0])
	}
	if got[1].User != "root" || got[1].AuthMethod != AuthMethodPublicKey || got[1].PrivateKey != "KEYDATA" {
		t.Fatalf("unexpected second cred: %#v", got[1])
	}

	single := credentialsFromSecret(map[string]any{"login": "solo", "password": "x"}, SourceStatic)
	if len(single) != 1 || single[0].User != "solo" || single[0].Source != SourceStatic {
		t.Fatalf("unexpected single cred: %#v", single)
	}
}

type fakeProvider struct {
	name       string
	candidates []Credential
	calls      *[]string
}

func (p fakeProvider) Name() string { return p.name }

func (p fakeProvider) Candidates(_ context.Context, alias string) []Credential {
	if p.calls != nil {
		*p.calls = append(*p.calls, alias)
	}
	out := make([]Credential, len(p.candidates))
	copy(out, p.candidates)
	return out
}

func TestChainUsesInjectedProviderOrder(t *testing.T) {
	var calls []string
	first := fakeProvider{
		name:  "first",
		calls: &calls,
		candidates: []Credential{
			{User: "one", AuthMethod: AuthMethodPassword, Password: "p1"},
		},
	}
	second := fakeProvider{
		name:  "second",
		calls: &calls,
		candidates: []Credential{
			{Source: "explicit", User: "two", AuthMethod: AuthMethodPublicKey, PrivateKey: "KEY"},
			{User: "three", AuthMethod: AuthMethodPassword, Password: "p3"},
		},
	}
	chain := NewChain(first, nil, second)

	providers := chain.Providers()
	if len(providers) != 2 || providers[0].Name() != "first" || providers[1].Name() != "second" {
		t.Fatalf("unexpected providers: %#v", providers)
	}
	got := chain.Candidates(context.Background(), "lab-1")
	if len(got) != 3 {
		t.Fatalf("expected 3 candidates, got %#v", got)
	}
	if got[0].Source != "first" || got[0].User != "one" {
		t.Fatalf("unexpected first candidate: %#v", got[0])
	}
	if got[1].Source != "explicit" || got[1].User != "two" {
		t.Fatalf("explicit source should be preserved: %#v", got[1])
	}
	if got[2].Source != "second" || got[2].User != "three" {
		t.Fatalf("unexpected last candidate: %#v", got[2])
	}
	if len(calls) != 2 || calls[0] != "lab-1" || calls[1] != "lab-1" {
		t.Fatalf("unexpected provider calls: %#v", calls)
	}
}

func TestNilChainCandidates(t *testing.T) {
	var chain *Chain
	if got := chain.Candidates(context.Background(), "lab-1"); got != nil {
		t.Fatalf("expected nil candidates, got %#v", got)
	}
	if got := NewChain().Candidates(context.Background(), "lab-1"); got != nil {
		t.Fatalf("expected nil candidates for empty chain, got %#v", got)
	}
}

func TestAskpassMain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pw")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(AskpassFileEnv, path)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	code := AskpassMain([]string{"mica-mcp", "user@host's password:"})
	_ = w.Close()
	os.Stdout = old
	if code != 0 {
		t.Fatalf("askpass code = %d", code)
	}
	out, _ := io.ReadAll(r)
	_ = r.Close()
	if string(out) != "secret\n" {
		t.Fatalf("askpass output = %q", out)
	}

	if code := AskpassMain([]string{"mica-mcp", "Are you sure you want to continue connecting (yes/no)?"}); code == 0 {
		t.Fatal("askpass must reject host key prompt")
	}
	if code := AskpassMain([]string{"mica-mcp", "Passphrase for key:"}); code == 0 {
		t.Fatal("askpass must reject passphrase prompt")
	}
}
