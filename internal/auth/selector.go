package auth

import (
	"fmt"
	"strings"

	"github.com/itchyny/gojq"
	"gopkg.in/yaml.v3"
)

// SelectorField decodes either a shorthand string (a jq expression or a
// literal value depending on the credential type) or an object describing a
// split path/source plus selector.
type SelectorField struct {
	Expression string
	Path       string
	Source     string
	isObject   bool
}

func (s SelectorField) isSet() bool {
	return s.Expression != "" || s.Path != "" || s.Source != "" || s.isObject
}

func (s *SelectorField) UnmarshalYAML(node *yaml.Node) error {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			*s = SelectorField{}
			return nil
		}
		if node.Tag != "!!str" {
			return fmt.Errorf("selector must be a string or object")
		}
		s.Expression = node.Value
		s.Path = ""
		s.Source = ""
		s.isObject = false
		return nil
	case yaml.MappingNode:
		field := SelectorField{isObject: true}
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			valNode := node.Content[i+1]
			if keyNode.Kind != yaml.ScalarNode {
				return fmt.Errorf("selector field name must be a string")
			}
			key := keyNode.Value
			if valNode.Kind != yaml.ScalarNode || valNode.Tag == "!!null" {
				return fmt.Errorf("selector %s must be a string", key)
			}
			if valNode.Tag != "!!str" {
				return fmt.Errorf("selector %s must be a string", key)
			}
			val := valNode.Value
			switch key {
			case "selector":
				field.Expression = val
			case "path":
				field.Path = val
			case "source":
				field.Source = val
			default:
				return fmt.Errorf("unknown selector field %q (allowed: path, selector, source)", key)
			}
		}
		if strings.TrimSpace(field.Expression) == "" {
			return fmt.Errorf("selector object requires a non-empty \"selector\"")
		}
		*s = field
		return nil
	default:
		return fmt.Errorf("selector must be a string or object")
	}
}

type compiledSelector struct {
	expr       string
	path       string
	source     string
	file       *fileSource
	code       *gojq.Code
	isObject   bool
	fieldLabel string
}

func compileSelector(expr string) (compiledSelector, error) {
	if strings.TrimSpace(expr) == "" {
		return compiledSelector{}, fmt.Errorf("selector is empty")
	}
	query, err := gojq.Parse(expr)
	if err != nil {
		return compiledSelector{}, fmt.Errorf("invalid selector %q: %w", expr, err)
	}
	code, err := gojq.Compile(query)
	if err != nil {
		return compiledSelector{}, fmt.Errorf("compile selector %q: %w", expr, err)
	}
	return compiledSelector{expr: expr, code: code}, nil
}

func (s compiledSelector) configured() bool {
	return s.expr != ""
}

// evalString runs the jq selector and returns the first result if it is a
// non-empty string. Missing, null, empty and non-string values report false.
func (s compiledSelector) evalString(input any) (string, bool) {
	if s.code == nil {
		return "", false
	}
	iter := s.code.Run(input)
	for {
		v, ok := iter.Next()
		if !ok {
			return "", false
		}
		if _, isErr := v.(error); isErr {
			return "", false
		}
		str, ok := v.(string)
		if !ok || str == "" {
			return "", false
		}
		return str, true
	}
}
