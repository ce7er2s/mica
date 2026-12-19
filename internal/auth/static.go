package auth

import (
	"context"
	"os"

	"gopkg.in/yaml.v3"
)

// StaticProvider resolves plaintext candidates from an injected local YAML
// file. A missing or unreadable file produces no candidates.
type StaticProvider struct {
	path string
}

func NewStaticProvider(path string) *StaticProvider {
	return &StaticProvider{path: path}
}

func (*StaticProvider) Name() string { return SourceStatic }

func (p *StaticProvider) Candidates(_ context.Context, alias string) []Credential {
	if p == nil || p.path == "" {
		return nil
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	entry, ok := doc[alias]
	if !ok {
		return nil
	}
	switch v := entry.(type) {
	case map[string]any:
		return credentialsFromSecret(v, SourceStatic)
	case []any:
		return credentialsFromSecret(map[string]any{"credentials": v}, SourceStatic)
	default:
		return nil
	}
}
