// Package sigma reads Sigma detection rules and evaluates them against what the
// agents collect.
//
// A rule can refer to fields that Boîte noire does not collect. Their value is
// then "unknown", neither true nor false, and evaluation uses three-valued
// logic: a rule that can never be true is reported as not applicable instead of
// appearing to have no matches.
package sigma

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Kind is the event source that a rule examines.
type Kind string

const (
	Process Kind = "process" // program launch
	Network Kind = "network" // connection
	Execve  Kind = "execve"  // program launch, seen as an auditd EXECVE record
	Files   Kind = "file"    // file access; Rule.Ops says which ones
	Path    Kind = "path"    // file access, seen as an auditd PATH record
)

// fileOps gives, for each source of file rules, the accesses it examines.
// file_event is, as in Sysmon, a file created or overwritten.
var fileOps = map[string][]string{
	"file_event":  {"create", "write", "rename"},
	"file_change": {"write"},
	"file_rename": {"rename"},
	"file_delete": {"delete"},
	"file_access": {"read", "write"},
}

// Support says to what extent a rule applies to the collected data.
type Support string

const (
	Full    Support = "full"
	Partial Support = "partial" // some fields are missing, but it can still match
	None    Support = "none"
)

type Rule struct {
	UID            string   `json:"uid"`
	Title          string   `json:"title"`
	Level          string   `json:"level"`
	Status         string   `json:"status"`
	Description    string   `json:"description"`
	Author         string   `json:"author"`
	License        string   `json:"license"`
	References     []string `json:"references"`
	Tags           []string `json:"tags"`
	FalsePositives []string `json:"falsePositives"`
	Source         string   `json:"source"` // logsource, as written in the rule
	Kind           Kind     `json:"kind"`
	Support        Support  `json:"support"`
	Missing        []string `json:"missing"` // fields referred to but not collected
	Reason         string   `json:"reason"`  // why it is not applicable

	Ops []string `json:"-"` // Files: accesses examined

	cond node
}

const titleUID = "titre-"

// ErrOther marks a correct rule that targets a system other than Linux.
var ErrOther = errors.New("rule for another system")

// texts accepts a single value or a list, as rules do.
type texts []string

func (t *texts) UnmarshalYAML(n *yaml.Node) error {
	add := func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode && n.Tag != "!!null" {
			*t = append(*t, n.Value)
		}
	}
	add(n)
	if n.Kind == yaml.SequenceNode {
		for _, c := range n.Content {
			add(c)
		}
	}
	return nil
}

type file struct {
	Title, ID, Status, Level, Description, Author, License string

	References     texts
	Tags           texts
	FalsePositives texts
	Action         string
	Correlation    yaml.Node
	Logsource      struct{ Product, Category, Service string }
	Detection      yaml.Node
}

// Split separates the rules of a single YAML file.
func Split(src []byte) ([][]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var docs [][]byte
	var nodes []*yaml.Node
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("unreadable YAML: %w", err)
		}
		if len(n.Content) > 0 && n.Content[0].Tag != "!!null" {
			nodes = append(nodes, &n)
		}
	}
	if len(nodes) == 1 {
		return [][]byte{src}, nil // keeps the original formatting
	}
	for _, n := range nodes {
		b, err := yaml.Marshal(n)
		if err != nil {
			return nil, err
		}
		docs = append(docs, b)
	}
	return docs, nil
}

// Parse reads a rule. An error means that it is malformed or targets another
// system; a valid but inapplicable rule is returned with its Reason.
func Parse(src []byte) (*Rule, error) {
	var f file
	if err := yaml.Unmarshal(src, &f); err != nil {
		return nil, fmt.Errorf("unreadable YAML: %w", err)
	}
	if !f.Correlation.IsZero() {
		return nil, errors.New("correlation rules are not supported")
	}
	if f.Action != "" {
		return nil, errors.New("rule collections (action: global) are not supported")
	}
	if strings.TrimSpace(f.Title) == "" {
		return nil, errors.New("not a Sigma rule: no title")
	}
	if f.Detection.Kind != yaml.MappingNode {
		return nil, errors.New("not a Sigma rule: no detection section")
	}
	ls := f.Logsource
	r := &Rule{UID: strings.ToLower(f.ID), Title: f.Title, Level: strings.ToLower(f.Level), Status: f.Status, Description: strings.TrimSpace(f.Description),
		Author: f.Author, License: f.License, References: f.References, Tags: f.Tags, FalsePositives: f.FalsePositives}
	if r.UID == "" {
		h := sha256.Sum256([]byte(f.Title + "\x00" + ls.Product + "\x00" + ls.Category + "\x00" + ls.Service))
		r.UID = titleUID + hex.EncodeToString(h[:8])
	}
	var from []string
	for _, x := range []string{ls.Product, ls.Category, ls.Service} {
		if x != "" {
			from = append(from, x)
		}
	}
	r.Source = strings.Join(from, " / ")
	switch {
	case ls.Product != "" && !strings.EqualFold(ls.Product, "linux"):
		return nil, ErrOther
	case ls.Category == "process_creation":
		r.Kind = Process
	case ls.Category == "network_connection":
		r.Kind = Network
	case fileOps[ls.Category] != nil:
		r.Kind, r.Ops = Files, fileOps[ls.Category]
	case ls.Service == "auditd":
		r.Kind = Execve
	case ls.Product == "":
		return nil, ErrOther
	}
	c := &compiler{kind: r.Kind, sel: map[string]node{}}
	cond, err := c.detection(&f.Detection)
	if err == nil && r.Kind == Execve && c.otherType && cond.can()&canTrue == 0 {
		// Not a program launch: a file access, perhaps.
		c2 := &compiler{kind: Path, sel: map[string]node{}}
		if x, err2 := c2.detection(&f.Detection); err2 == nil && (x.can()&canTrue != 0 || !c2.otherType) {
			r.Kind, c, cond = Path, c2, x
		}
	}
	if ls.Category == "file_access" {
		c.missing = append(c.missing, "reads that the agent does not track")
	}
	var un unsupported
	switch {
	case errors.As(err, &un):
		r.Support, r.Reason = None, string(un)
		return r, nil
	case err != nil:
		return nil, err
	}
	r.cond, r.Missing = cond, c.missing
	slices.Sort(r.Missing)
	switch {
	case r.Kind == "":
		r.Missing = nil
		r.Support, r.Reason = None, "reads "+logName(ls.Category, ls.Service)+", which Boîte noire does not collect"
	case cond.can()&canTrue == 0:
		r.Support = None
		if r.Reason = "requires data that is not collected: " + strings.Join(r.Missing, ", "); c.otherType {
			r.Reason = "requires auditd records other than program launches and file accesses"
		} else if len(r.Missing) == 0 {
			r.Reason = "can never be true"
		}
	case len(r.Missing) > 0:
		r.Support = Partial
	default:
		r.Support = Full
	}
	return r, nil
}

func logName(category, service string) string {
	switch {
	case category != "":
		return "the source \"" + category + "\""
	case service != "":
		return "the log \"" + service + "\""
	}
	return "the system logs"
}

// HasID reports whether the rule has its own identifier, or UID comes from the title.
func (r *Rule) HasID() bool { return !strings.HasPrefix(r.UID, titleUID) }

// Match reports whether the rule matches the event, which must be from its source.
func (r *Rule) Match(e *Event) bool { return r.cond != nil && r.cond.eval(e) == yes }

// unsupported: the rule is correct, but this program cannot evaluate it.
type unsupported string

func (u unsupported) Error() string { return string(u) }

type compiler struct {
	kind      Kind
	sel       map[string]node
	names     []string
	missing   []string
	otherType bool
	size      int
}

// Nested YAML aliases can pack a huge tree into a small rule, or a tree that
// contains itself.
const maxSize = 100000

func (c *compiler) grow(n int) error {
	if c.size += n; c.size > maxSize {
		return errors.New("rule too large")
	}
	return nil
}

func (c *compiler) detection(n *yaml.Node) (node, error) {
	var conds []string
	var later error // an unsupported form does not excuse a malformed rule
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, deref(n.Content[i+1])
		switch k {
		case "condition":
			var t texts
			t.UnmarshalYAML(v)
			conds = t
			continue
		case "timeframe":
			later = unsupported("counts events over a period (timeframe), which is not supported")
			continue
		}
		x, err := c.selection(v)
		if err != nil {
			if err = fmt.Errorf("%s: %w", k, err); !errors.As(err, new(unsupported)) {
				return nil, err
			}
			later = unsupported(err.Error())
		}
		c.sel[k] = x
		c.names = append(c.names, k)
	}
	if len(conds) == 0 {
		return nil, errors.New("no condition")
	}
	if later != nil {
		return nil, later
	}
	var or anyOf
	for _, s := range conds {
		x, err := c.condition(s)
		if err != nil {
			return nil, fmt.Errorf("condition %q: %w", s, err)
		}
		or = append(or, x)
	}
	return or, nil
}

func deref(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// selection: a mapping is an AND, a list an OR, a bare text a search across the
// whole event.
func (c *compiler) selection(n *yaml.Node) (node, error) {
	if err := c.grow(1); err != nil {
		return nil, err
	}
	switch n = deref(n); n.Kind {
	case yaml.MappingNode:
		var and allOf
		for i := 0; i+1 < len(n.Content); i += 2 {
			x, err := c.item(n.Content[i].Value, n.Content[i+1])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", n.Content[i].Value, err)
			}
			and = append(and, x)
		}
		if len(and) == 0 {
			return nil, errors.New("empty selection")
		}
		return and, nil
	case yaml.SequenceNode:
		var or anyOf
		for _, v := range n.Content {
			x, err := c.selection(v)
			if err != nil {
				return nil, err
			}
			or = append(or, x)
		}
		if len(or) == 0 {
			return nil, errors.New("empty selection")
		}
		return or, nil
	case yaml.ScalarNode:
		return c.item("", n)
	}
	return nil, errors.New("unreadable selection")
}

// ---- condition ----

type parser struct {
	c     *compiler
	toks  []string
	depth int
}

func (c *compiler) condition(s string) (node, error) {
	if strings.Contains(s, "|") {
		return nil, unsupported("counts or groups events (\"|\" in the condition), which is not supported")
	}
	p := &parser{c: c, toks: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s))}
	x, err := p.or()
	if err == nil && len(p.toks) > 0 {
		err = fmt.Errorf("unexpected %q", p.toks[0])
	}
	return x, err
}

func (p *parser) accept(word string) bool {
	if len(p.toks) > 0 && strings.EqualFold(p.toks[0], word) {
		p.toks = p.toks[1:]
		return true
	}
	return false
}

func (p *parser) or() (node, error) {
	x, err := p.and()
	or := anyOf{x}
	for err == nil && p.accept("or") {
		x, err = p.and()
		or = append(or, x)
	}
	return or, err
}

func (p *parser) and() (node, error) {
	x, err := p.not()
	and := allOf{x}
	for err == nil && p.accept("and") {
		x, err = p.not()
		and = append(and, x)
	}
	return and, err
}

func (p *parser) not() (node, error) {
	if p.depth++; p.depth > 200 {
		return nil, errors.New("nested too deeply")
	}
	defer func() { p.depth-- }()
	if p.accept("not") {
		x, err := p.not()
		return not{x}, err
	}
	if p.accept("(") {
		x, err := p.or()
		if err == nil && !p.accept(")") {
			err = errors.New("unclosed parenthesis")
		}
		return x, err
	}
	if len(p.toks) == 0 {
		return nil, errors.New("incomplete")
	}
	t := p.toks[0]
	p.toks = p.toks[1:]
	if x, ok := p.c.sel[t]; ok {
		return x, nil
	}
	n, err := strconv.Atoi(t)
	all := strings.EqualFold(t, "all")
	if (err == nil && n > 0 || all) && len(p.toks) >= 2 && strings.EqualFold(p.toks[0], "of") {
		pat := p.toks[1]
		p.toks = p.toks[2:]
		var l []node
		for _, name := range p.c.names {
			if strings.EqualFold(pat, "them") && name[:min(1, len(name))] != "_" || glob(pat).match(name) {
				l = append(l, p.c.sel[name])
			}
		}
		switch {
		case len(l) == 0:
			return nil, fmt.Errorf("no selection matches %q", pat)
		case all:
			return allOf(l), nil
		case n == 1:
			return anyOf(l), nil
		}
		return nil, unsupported("\"" + strconv.Itoa(n) + " of\" is not supported")
	}
	return nil, fmt.Errorf("%q does not refer to any selection", t)
}
