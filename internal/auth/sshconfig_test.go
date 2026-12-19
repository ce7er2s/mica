package auth

import (
	"context"
	"testing"
)

func TestSSHConfigProviderCandidate(t *testing.T) {
	p := NewSSHConfigProvider()
	if p.Name() != SourceSSHConfig {
		t.Fatalf("unexpected provider name: %q", p.Name())
	}
	got := p.Candidates(context.Background(), "lab-1")
	if len(got) != 1 {
		t.Fatalf("expected one candidate, got %#v", got)
	}
	if got[0].Source != SourceSSHConfig || got[0].AuthMethod != AuthMethodSSHConfig || got[0].User != "" {
		t.Fatalf("unexpected native candidate: %#v", got[0])
	}
}
