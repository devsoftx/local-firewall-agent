package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
)

// Verdict is a Tier 1 verdict (SPEC section 8).
type Verdict string

// Verdicts.
const (
	Allow    Verdict = "allow"
	Alert    Verdict = "alert"
	Escalate Verdict = "escalate"
)

// Rule is one rule as written in YAML (SPEC section 8).
type Rule struct {
	ID       string
	Name     string
	Enabled  bool
	Priority int
	When     *yaml.Node // a mapping; see compile.go for what it may hold
	Verdict  Verdict
	Severity alert.Severity // alert and escalate only
	Tags     []string

	// SeedVersion is set in shipped seed files only (deploy/rules.d). It is
	// kept in the store's rules.seed_version column, not in the body.
	SeedVersion int
	// Version is the stored version (rule_versions); 0 for a rule read from
	// a file.
	Version int

	src  string // file name, for messages
	line int
}

// Where names the rule's origin for messages: "R-0101 (iot.yaml:12)".
func (r *Rule) Where() string {
	switch {
	case r.src != "" && r.line > 0:
		return fmt.Sprintf("%s (%s:%d)", r.ID, r.src, r.line)
	case r.src != "":
		return fmt.Sprintf("%s (%s)", r.ID, r.src)
	}
	return r.ID
}

// Limits on what a rule file may hold. They keep a hostile or broken file
// (rules come from the dashboard too) from costing much to parse or run.
const (
	maxFileBytes  = 1 << 20
	MaxRules      = 1000
	maxNameLen    = 200
	maxTags       = 16
	maxTagLen     = 32
	maxStringLen  = 255 // a string value; event strings are cut to this (D-016)
	maxListLen    = 1024
	maxSetNames   = 16
	maxAnyBranch  = 32
	maxDepth      = 8
	maxPriority   = 9999
	maxConditions = 64 // conditions per mapping
)

var (
	idPattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	tagPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
)

// ParseFile parses a rule file: a YAML sequence of rules, in one document.
// name is used in messages. Every problem found is reported.
func ParseFile(name string, data []byte) ([]Rule, error) {
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, maxFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: more than one YAML document; expected one list of rules", name)
	}
	root := &doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil, nil
		}
		root = root.Content[0]
	}
	if isNull(root) {
		return nil, nil
	}
	if err := noAliases(root, 0); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if root.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("%s:%d: expected a list of rules", name, root.Line)
	}
	if len(root.Content) > MaxRules {
		return nil, fmt.Errorf("%s: more than %d rules", name, MaxRules)
	}
	var out []Rule
	var errs []error
	for _, n := range root.Content {
		r, err := parseRule(name, n)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, r)
	}
	return out, errors.Join(errs...)
}

// ParseRule parses one rule, a YAML mapping: a stored rule body.
func ParseRule(name string, data []byte) (Rule, error) {
	if len(data) > maxFileBytes {
		return Rule{}, fmt.Errorf("%s: larger than %d bytes", name, maxFileBytes)
	}
	// A decoder, not yaml.Unmarshal: Unmarshal reads the first document and
	// ignores the rest, so a second rule could ride along unchecked.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", name, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Rule{}, fmt.Errorf("%s: more than one YAML document; expected one rule", name)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return Rule{}, fmt.Errorf("%s: expected one rule", name)
	}
	if err := noAliases(doc.Content[0], 0); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", name, err)
	}
	return parseRule(name, doc.Content[0])
}

// LoadFS reads every *.yaml file in dir of fsys, in name order.
func LoadFS(fsys fs.FS, dir string) ([]Rule, error) {
	names, err := fs.Glob(fsys, path.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var out []Rule
	var errs []error
	for _, n := range names {
		data, err := fs.ReadFile(fsys, n)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		rs, err := ParseFile(path.Base(n), data)
		if err != nil {
			errs = append(errs, err)
		}
		out = append(out, rs...)
	}
	return out, errors.Join(errs...)
}

func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" }

// noAliases refuses aliases (no expansion, so no "billion laughs") and
// nesting deeper than any valid rule needs.
func noAliases(n *yaml.Node, depth int) error {
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("line %d: YAML aliases are not allowed in rules", n.Line)
	}
	if depth > 4*maxDepth {
		return fmt.Errorf("line %d: nested too deeply", n.Line)
	}
	for _, c := range n.Content {
		if err := noAliases(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func parseRule(file string, n *yaml.Node) (Rule, error) {
	r := Rule{Enabled: true, src: file, line: n.Line}
	at := func(n *yaml.Node, format string, args ...any) error {
		id := r.ID
		if id == "" {
			id = "rule"
		}
		return fmt.Errorf("%s:%d: %s: %s", file, n.Line, id, fmt.Sprintf(format, args...))
	}
	if n.Kind != yaml.MappingNode {
		return r, fmt.Errorf("%s:%d: a rule must be a mapping", file, n.Line)
	}
	// The ID first, so every later message names the rule.
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "id" {
			r.ID = n.Content[i+1].Value
		}
	}
	var errs []error
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if seen[k.Value] {
			errs = append(errs, at(k, "%s is given twice", k.Value))
			continue
		}
		seen[k.Value] = true
		var err error
		switch k.Value {
		case "id":
			if v.Kind != yaml.ScalarNode || !idPattern.MatchString(v.Value) {
				err = at(v, "id must be a letter followed by up to 31 letters, digits, '-' or '_'")
			}
		case "name":
			err = scalarString(v, &r.Name)
		case "enabled":
			if v.ShortTag() != "!!bool" {
				err = errors.New("enabled must be true or false")
			} else {
				err = v.Decode(&r.Enabled)
			}
		case "priority":
			if v.ShortTag() != "!!int" {
				err = errors.New("priority must be an integer")
			} else {
				err = v.Decode(&r.Priority)
			}
		case "seed_version":
			if v.ShortTag() != "!!int" {
				err = errors.New("seed_version must be an integer")
			} else {
				err = v.Decode(&r.SeedVersion)
			}
		case "verdict":
			var s string
			err = scalarString(v, &s)
			r.Verdict = Verdict(s)
		case "severity":
			var s string
			err = scalarString(v, &s)
			r.Severity = alert.Severity(s)
		case "tags":
			if v.Kind != yaml.SequenceNode {
				err = errors.New("tags must be a list")
				break
			}
			for _, t := range v.Content {
				var s string
				if err = scalarString(t, &s); err != nil {
					break
				}
				r.Tags = append(r.Tags, s)
			}
		case "when":
			r.When = cloneNode(v)
		default:
			err = fmt.Errorf("unknown key %q (expected id, name, enabled, priority, when, verdict, severity, tags, seed_version)", k.Value)
		}
		if err != nil {
			if !strings.Contains(err.Error(), file+":") {
				err = at(v, "%s", err)
			}
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return r, err
	}
	return r, r.check()
}

// check validates the fields other than When, which compile checks.
func (r *Rule) check() error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", r.Where(), fmt.Sprintf(format, args...)))
	}
	if r.ID == "" {
		bad("id is required")
	}
	if r.Name == "" || len(r.Name) > maxNameLen || !printable(r.Name) {
		bad("name is required: printable text of at most %d bytes", maxNameLen)
	}
	if r.Priority < 1 || r.Priority > maxPriority {
		bad("priority must be between 1 and %d (lower runs first)", maxPriority)
	}
	if r.SeedVersion < 0 {
		bad("seed_version must not be negative")
	}
	switch r.Verdict {
	case Allow:
		if r.Severity != "" {
			bad("severity applies to alert and escalate rules only")
		}
	case Alert, Escalate:
		if r.Severity.Rank() == 0 {
			bad("severity must be one of info, low, medium, high, critical")
		}
	case "":
		bad("verdict is required: allow, alert or escalate")
	default:
		bad("verdict %q is not one of allow, alert, escalate", r.Verdict)
	}
	if len(r.Tags) > maxTags {
		bad("at most %d tags", maxTags)
	}
	for _, t := range r.Tags {
		if len(t) > maxTagLen || !tagPattern.MatchString(t) {
			bad("tag %q: lower-case letters, digits, '-' and '_', at most %d bytes", t, maxTagLen)
		}
	}
	if r.When == nil || isNull(r.When) || (r.When.Kind == yaml.MappingNode && len(r.When.Content) == 0) {
		bad("when is required and must have at least one condition")
	}
	return errors.Join(errs...)
}

// scalarString reads a scalar as text; lengths are checked by the caller.
func scalarString(n *yaml.Node, s *string) error {
	if n.Kind != yaml.ScalarNode || isNull(n) {
		return errors.New("expected a text value")
	}
	*s = n.Value
	return nil
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return false
		}
	}
	return true
}

// cloneNode deep-copies n without comments, so a stored body is canonical.
func cloneNode(n *yaml.Node) *yaml.Node {
	c := &yaml.Node{Kind: n.Kind, Style: n.Style, Tag: n.Tag, Value: n.Value, Line: n.Line, Column: n.Column}
	if n.Kind == yaml.ScalarNode && n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		c.Style = yaml.DoubleQuotedStyle
	}
	for _, k := range n.Content {
		c.Content = append(c.Content, cloneNode(k))
	}
	return c
}

// ruleYAML is the stored form of a rule, in a fixed key order.
type ruleYAML struct {
	ID       string     `yaml:"id"`
	Name     string     `yaml:"name"`
	Enabled  bool       `yaml:"enabled"`
	Priority int        `yaml:"priority"`
	When     *yaml.Node `yaml:"when"`
	Verdict  Verdict    `yaml:"verdict"`
	Severity string     `yaml:"severity,omitempty"`
	Tags     []string   `yaml:"tags,omitempty,flow"`
}

// Body returns the rule as it is stored: YAML, keys in a fixed order, no
// comments, no seed_version (the store keeps that apart).
func (r *Rule) Body() (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	err := enc.Encode(ruleYAML{
		ID: r.ID, Name: r.Name, Enabled: r.Enabled, Priority: r.Priority, When: r.When,
		Verdict: r.Verdict, Severity: string(r.Severity), Tags: r.Tags,
	})
	if err != nil {
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}
