package targets

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ce7er2s/mica/internal/sshconfig"
	"github.com/ce7er2s/mica/internal/toolerr"
)

type Profile struct {
	Alias               string   `json:"alias"`
	Description         *string  `json:"description"`
	Tags                []string `json:"tags"`
	AuthChain           []string `json:"auth_chain"`
	Hostname            string   `json:"hostname"`
	User                string   `json:"user"`
	Port                uint32   `json:"port"`
	ProxyVia            *string  `json:"proxy_via"`
	HostKeyVerification string   `json:"host_key_verification"`
	TransferMode        string   `json:"transfer_mode"`
	Warnings            []string `json:"warnings"`
}

type Catalog struct {
	ConfigPath     string
	ExplicitConfig bool
	SSHBinary      string
}

func DefaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh", "config")
}

func NewCatalog(configPath string, explicit bool) *Catalog {
	if configPath == "" {
		configPath = DefaultConfigPath()
	}
	return &Catalog{
		ConfigPath:     configPath,
		ExplicitConfig: explicit,
		SSHBinary:      "ssh",
	}
}

func validAlias(alias string) bool {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return false
	}
	if strings.ContainsAny(alias, "/\\\x00\r\n\t ") || strings.Contains(alias, "..") {
		return false
	}
	return true
}

func (c *Catalog) List(ctx context.Context, tag string) ([]Profile, error) {
	parsed, err := sshconfig.ParseFile(c.ConfigPath)
	if err != nil {
		return nil, toolerr.Newf("internal_error", "failed to parse ssh config: %v", err)
	}
	aliases := make([]string, 0, len(parsed.Allowed))
	for alias := range parsed.Allowed {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)

	out := make([]Profile, 0, len(aliases))
	for _, alias := range aliases {
		if !validAlias(alias) {
			continue
		}
		d := parsed.Allowed[alias]
		if tag != "" && !hasTag(d.Tags, tag) {
			continue
		}
		profile, err := c.resolve(ctx, alias, d, parsed.Known)
		if err != nil {
			profile = Profile{
				Alias:               alias,
				Tags:                nonNil(d.Tags),
				AuthChain:           nonNil(d.Auth),
				Hostname:            alias,
				Port:                22,
				HostKeyVerification: "unknown",
				TransferMode:        transferOrDefault(d.Transfer),
				Warnings:            []string{"effective_config_failed", err.Error()},
			}
			if d.Desc != nil {
				v := *d.Desc
				profile.Description = &v
			}
		}
		if len(profile.Warnings) == 0 {
			profile.Warnings = []string{}
		}
		if profile.Tags == nil {
			profile.Tags = []string{}
		}
		if profile.AuthChain == nil {
			profile.AuthChain = []string{}
		}
		out = append(out, profile)
	}
	return out, nil
}

func (c *Catalog) Lookup(ctx context.Context, alias string) (Profile, error) {
	if !validAlias(alias) {
		return Profile{}, toolerr.New("target_not_found", "target alias is empty or invalid")
	}
	parsed, err := sshconfig.ParseFile(c.ConfigPath)
	if err != nil {
		return Profile{}, toolerr.Newf("internal_error", "failed to parse ssh config: %v", err)
	}
	if _, ok := parsed.Known[alias]; !ok {
		return Profile{}, toolerr.Newf("target_not_found", "target %q is not defined in ssh config", alias)
	}
	d, ok := parsed.Allowed[alias]
	if !ok {
		return Profile{}, toolerr.Newf("target_not_allowed", "target %q is not exposed to the agent", alias)
	}
	profile, err := c.resolve(ctx, alias, d, parsed.Known)
	if err != nil {
		return Profile{}, toolerr.Newf("internal_error", "failed to resolve ssh config for %q: %v", alias, err)
	}
	if len(profile.Warnings) == 0 {
		profile.Warnings = []string{}
	}
	if profile.Tags == nil {
		profile.Tags = []string{}
	}
	if profile.AuthChain == nil {
		profile.AuthChain = []string{}
	}
	return profile, nil
}

func (c *Catalog) resolve(ctx context.Context, alias string, d sshconfig.Directive, _ map[string]struct{}) (Profile, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	args := []string{}
	if c.ExplicitConfig && c.ConfigPath != "" {
		args = append(args, "-F", c.ConfigPath)
	}
	args = append(args, "-G", alias)
	cmd := exec.CommandContext(ctx, c.SSHBinary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return Profile{}, fmt.Errorf("ssh -G failed: %s", msg)
	}

	vals := map[string][]string{}
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		vals[key] = append(vals[key], strings.TrimSpace(val))
	}

	first := func(k string) string {
		v := vals[strings.ToLower(k)]
		if len(v) == 0 {
			return ""
		}
		return v[0]
	}

	hostname := first("hostname")
	if hostname == "" {
		hostname = alias
	}
	port := uint32(22)
	if p, err := strconv.ParseUint(first("port"), 10, 32); err == nil && p > 0 {
		port = uint32(p)
	}
	var proxyVia *string
	if pj := first("proxyjump"); pj != "" && !strings.EqualFold(pj, "none") {
		v := pj
		proxyVia = &v
	}

	strict := strings.ToLower(first("stricthostkeychecking"))
	knownHosts := strings.ToLower(strings.Join(vals["userknownhostsfile"], " "))
	verification := "unknown"
	switch strict {
	case "no", "false":
		verification = "disabled"
	case "accept-new":
		verification = "accept-new"
	case "yes", "true", "ask":
		verification = "enabled"
	}
	if strings.Contains(knownHosts, "/dev/null") || knownHosts == "none" {
		verification = "disabled"
	}
	warnings := []string{}
	if verification == "disabled" {
		warnings = append(warnings, "host_key_verification_disabled")
	}

	profile := Profile{
		Alias:               alias,
		Tags:                nonNil(d.Tags),
		AuthChain:           nonNil(d.Auth),
		Hostname:            hostname,
		User:                first("user"),
		Port:                port,
		ProxyVia:            proxyVia,
		HostKeyVerification: verification,
		TransferMode:        transferOrDefault(d.Transfer),
		Warnings:            warnings,
	}
	if d.Desc != nil {
		v := *d.Desc
		profile.Description = &v
	}
	return profile, nil
}

func transferOrDefault(v string) string {
	if v == "" {
		return "auto"
	}
	return v
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

func nonNil(in []string) []string {
	if in == nil {
		return []string{}
	}
	return append([]string(nil), in...)
}
