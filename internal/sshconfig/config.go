package sshconfig

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Directive struct {
	Allow    bool
	Tags     []string
	Desc     *string
	Transfer string
	Auth     []string
}

type Result struct {
	Allowed  map[string]Directive
	Known    map[string]struct{}
	Warnings []string
}

type block struct {
	aliases   []string
	concrete  bool
	directive Directive
}

type parser struct {
	rootDir     string
	visited     map[string]bool
	blocks      map[string][]Directive
	occurrences map[string]int
	known       map[string]struct{}
	warnings    []string
}

func ParseFile(path string) (Result, error) {
	p := &parser{
		visited:     make(map[string]bool),
		blocks:      make(map[string][]Directive),
		occurrences: make(map[string]int),
		known:       make(map[string]struct{}),
	}
	if path != "" {
		abs, err := filepath.Abs(path)
		if err == nil {
			p.rootDir = filepath.Dir(abs)
			path = abs
		}
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return Result{
				Allowed: map[string]Directive{},
				Known:   map[string]struct{}{},
			}, nil
		}
		return Result{}, err
	}
	if err := p.parseFile(path); err != nil {
		return Result{}, err
	}

	res := Result{
		Allowed:  make(map[string]Directive),
		Known:    p.known,
		Warnings: p.warnings,
	}
	aliases := make([]string, 0, len(p.blocks))
	for alias := range p.blocks {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		if p.occurrences[alias] > 1 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("duplicate host %q excluded from allowed targets", alias))
			continue
		}
		list := p.blocks[alias]
		if len(list) == 0 {
			continue
		}
		res.Allowed[alias] = list[len(list)-1]
	}
	return res, nil
}

func (p *parser) parseFile(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if p.visited[abs] {
		return nil
	}
	p.visited[abs] = true

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	var cur *block
	finalize := func() {
		if cur == nil {
			return
		}
		if cur.concrete {
			for _, alias := range cur.aliases {
				p.occurrences[alias]++
				p.known[alias] = struct{}{}
				if cur.directive.Allow {
					p.blocks[alias] = append(p.blocks[alias], copyDirective(cur.directive))
				}
			}
		}
		cur = nil
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if cur != nil && cur.concrete {
				comment := strings.TrimSpace(strings.TrimPrefix(line, "#"))
				if isMCPDirective(comment) {
					parseDirective(comment[len("@mcp"):], &cur.directive)
				}
			}
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		keyword := strings.ToLower(fields[0])
		switch keyword {
		case "host":
			finalize()
			aliases := fields[1:]
			if len(aliases) == 0 {
				continue
			}
			concrete := true
			for _, a := range aliases {
				if hasWildcard(a) {
					concrete = false
					break
				}
			}
			cur = &block{aliases: aliases, concrete: concrete}
		case "match":
			finalize()
		case "include":
			if err := p.parseInclude(fields[1:]); err != nil {
				p.warnings = append(p.warnings, fmt.Sprintf("include failed: %v", err))
			}
		}
	}
	if err := sc.Err(); err != nil {
		finalize()
		return err
	}
	finalize()
	return nil
}

func (p *parser) parseInclude(patterns []string) error {
	for _, pattern := range patterns {
		expanded := pattern
		if strings.HasPrefix(expanded, "~") {
			home, err := os.UserHomeDir()
			if err == nil {
				expanded = filepath.Join(home, strings.TrimPrefix(expanded, "~"))
			}
		}
		if !filepath.IsAbs(expanded) {
			expanded = filepath.Join(p.rootDir, expanded)
		}
		matches, err := filepath.Glob(expanded)
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if err := p.parseFile(m); err != nil {
				return err
			}
		}
	}
	return nil
}

func isMCPDirective(comment string) bool {
	if comment == "@mcp" {
		return true
	}
	return strings.HasPrefix(comment, "@mcp ") || strings.HasPrefix(comment, "@mcp\t")
}

func parseDirective(rest string, d *Directive) {
	for _, tok := range splitDirectiveArgs(rest) {
		if tok == "allow" {
			d.Allow = true
			continue
		}
		key, val, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "tags":
			for _, tag := range strings.Split(val, ",") {
				tag = strings.TrimSpace(tag)
				if tag != "" && !containsString(d.Tags, tag) {
					d.Tags = append(d.Tags, tag)
				}
			}
		case "desc":
			v := val
			d.Desc = &v
		case "transfer":
			switch strings.ToLower(val) {
			case "auto", "sftp", "stream":
				d.Transfer = strings.ToLower(val)
			}
		case "auth":
			var names []string
			for _, name := range strings.Split(val, ",") {
				name = strings.TrimSpace(name)
				if name != "" {
					names = append(names, name)
				}
			}
			d.Auth = names
		}
	}
}

func splitDirectiveArgs(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	escaped := false
	hasContent := false
	flush := func() {
		if hasContent {
			tokens = append(tokens, cur.String())
			cur.Reset()
			hasContent = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasContent = true
			continue
		}
		if quote != 0 {
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			hasContent = true
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			hasContent = true
		case '\\':
			escaped = true
			hasContent = true
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			cur.WriteByte(c)
			hasContent = true
		}
	}
	flush()
	return tokens
}

func hasWildcard(s string) bool {
	return strings.ContainsAny(s, "*?!")
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func copyDirective(d Directive) Directive {
	out := Directive{
		Allow:    d.Allow,
		Tags:     append([]string(nil), d.Tags...),
		Transfer: d.Transfer,
		Auth:     append([]string(nil), d.Auth...),
	}
	if d.Desc != nil {
		v := *d.Desc
		out.Desc = &v
	}
	return out
}
