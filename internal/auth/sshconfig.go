package auth

import "context"

// SSHConfigProvider yields the faithful OpenSSH ssh_config candidate. It
// applies no credential overrides: the system ssh binary resolves User,
// IdentityFile, agent, ProxyJump and other options from config.
type SSHConfigProvider struct{}

func NewSSHConfigProvider() *SSHConfigProvider {
	return &SSHConfigProvider{}
}

func (*SSHConfigProvider) Name() string { return SourceSSHConfig }

func (*SSHConfigProvider) Candidates(context.Context, string) []Credential {
	return []Credential{{Source: SourceSSHConfig, AuthMethod: AuthMethodSSHConfig}}
}
