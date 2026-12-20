package auth

import "context"

const (
	CredentialTypeSSHConfig = "ssh_config"
	CredentialTypeVault     = "vault"
	CredentialTypeJSON      = "json"
	CredentialTypeYAML      = "yaml"
	CredentialTypeFile      = "file"
	CredentialTypePlaintext = "plaintext"
	CredentialTypePrivKey   = "privkey"
)

const (
	AuthMethodSSHConfig = "ssh_config"
	AuthMethodPublicKey = "publickey"
	AuthMethodPassword  = "password"
)

// Credential is one authentication candidate resolved for a target. Name is
// the configured credential definition name and Type is the credential type.
type Credential struct {
	Name           string
	Type           string
	User           string
	AuthMethod     string
	PrivateKey     string
	PrivateKeyPath string
	Password       string
	SudoPassword   string
}

// Provider resolves authentication candidates for a target alias. Providers
// are composed by Registry in the configured order; they do not read config
// or environment variables themselves.
type Provider interface {
	Name() string
	Candidates(ctx context.Context, alias string) []Credential
}

type cachedProvider interface {
	resolveCandidates(ctx context.Context, alias string, cache *resolveCache) []Credential
}
