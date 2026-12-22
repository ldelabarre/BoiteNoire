package sigma

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// ---- three-valued logic ----

type tri int8

const (
	no tri = iota
	unknown
	yes
)

// Values that a node can take, across all events.
const (
	canFalse = 1 << iota
	canUnknown
	canTrue
)

type node interface {
	eval(*Event) tri
	can() uint8
}

type allOf []node

func (l allOf) eval(e *Event) tri {
	v := yes
	for _, n := range l {
		if v = min(v, n.eval(e)); v == no {
			break
		}
	}
	return v
}

func (l allOf) can() uint8 { return combine(l, func(a, b tri) tri { return min(a, b) }) }

type anyOf []node

func (l anyOf) eval(e *Event) tri {
	v := no
	for _, n := range l {
		if v = max(v, n.eval(e)); v == yes {
			break
		}
	}
	return v
}

func (l anyOf) can() uint8 { return combine(l, func(a, b tri) tri { return max(a, b) }) }

func combine(l []node, op func(a, b tri) tri) uint8 {
	c := l[0].can()
	for _, n := range l[1:] {
		d, r := n.can(), uint8(0)
		for a := no; a <= yes; a++ {
			for b := no; b <= yes; b++ {
				if c>>a&1 == 1 && d>>b&1 == 1 {
					r |= 1 << op(a, b)
				}
			}
		}
		c = r
	}
	return c
}

type not struct{ node }

func (n not) eval(e *Event) tri { return yes - n.node.eval(e) }
func (n not) can() uint8 {
	c := n.node.can()
	return c>>2&1 | c&canUnknown | c&1<<2
}

type constant tri

func (c constant) eval(*Event) tri { return tri(c) }
func (c constant) can() uint8      { return 1 << c }

// ---- events ----

// Event holds the fields of an event, under their Sigma names. An empty field
// is absent from that particular event.
type Event struct{ vals [nFields]value }

type value struct{ raw, low string }

const (
	fImage = iota
	fCommandLine
	fUser
	fProcessID
	fParentImage
	fParentCommandLine
	fParentUser
	fParentProcessID
	fProtocol
	fInitiated
	fSourceIP
	fSourcePort
	fDestinationIP
	fDestinationPort
	fTargetFilename
	fSourceFilename
	fPathName
	fNameType
	fArgs // a0, a1…: to the end
	nArgs = 32

	nFields = fArgs + nArgs
)

var fields = map[Kind]map[string]int{
	Process: {"Image": fImage, "CommandLine": fCommandLine, "User": fUser, "ProcessId": fProcessID, "ParentImage": fParentImage,
		"ParentCommandLine": fParentCommandLine, "ParentUser": fParentUser, "ParentProcessId": fParentProcessID},
	Network: {"Image": fImage, "User": fUser, "ProcessId": fProcessID, "Protocol": fProtocol, "Initiated": fInitiated,
		"SourceIp": fSourceIP, "SourcePort": fSourcePort, "DestinationIp": fDestinationIP, "DestinationPort": fDestinationPort},
	Files:  {"Image": fImage, "CommandLine": fCommandLine, "User": fUser, "ProcessId": fProcessID, "TargetFilename": fTargetFilename, "SourceFilename": fSourceFilename},
	Path:   {"name": fPathName, "nametype": fNameType},
	Execve: {},
}

func init() {
	for i := range nArgs {
		fields[Execve]["a"+strconv.Itoa(i)] = fArgs + i
	}
}

// Fields returns the non-empty fields of the event, under their Sigma names.
func (e *Event) Fields(k Kind) map[string]string {
	m := map[string]string{}
	for name, f := range fields[k] {
		if v := e.vals[f].raw; v != "" {
			m[name] = v
		}
	}
	return m
}

func (e *Event) set(f int, v string) { e.vals[f] = value{v, strings.ToLower(v)} }

// Proc describes a launched program, and its parent if known.
type Proc struct {
	Image, Command, User string
	PID                  int64
	Parent               *Proc
}

func id(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func ProcessEvent(p *Proc) *Event {
	e := &Event{}
	e.set(fImage, p.Image)
	e.set(fCommandLine, strings.Join(Args(p.Command), " "))
	e.set(fUser, p.User)
	e.set(fProcessID, id(p.PID))
	if q := p.Parent; q != nil {
		e.set(fParentImage, q.Image)
		e.set(fParentCommandLine, strings.Join(Args(q.Command), " "))
		e.set(fParentUser, q.User)
		e.set(fParentProcessID, id(q.PID))
	}
	return e
}

func ExecveEvent(p *Proc) *Event {
	e := &Event{}
	for i, a := range Args(p.Command) {
		if i == nArgs {
			break
		}
		e.set(fArgs+i, a)
	}
	return e
}

// Conn describes a connection; the source is the side that opens it.
type Conn struct {
	Proc             Proc
	Protocol         string
	Initiated        bool // opened by the observed machine
	SrcIP, DstIP     string
	SrcPort, DstPort int
}

func NetworkEvent(c *Conn) *Event {
	e := &Event{}
	e.set(fImage, c.Proc.Image)
	e.set(fUser, c.Proc.User)
	e.set(fProcessID, id(c.Proc.PID))
	e.set(fProtocol, c.Protocol)
	e.set(fInitiated, strconv.FormatBool(c.Initiated))
	e.set(fSourceIP, c.SrcIP)
	e.set(fSourcePort, id(int64(c.SrcPort)))
	e.set(fDestinationIP, c.DstIP)
	e.set(fDestinationPort, id(int64(c.DstPort)))
	return e
}

// File describes a file access.
type File struct {
	Proc      Proc
	Op        string // as in proto.File
	Path, Old string
}

func FileEvent(f *File) *Event {
	e := &Event{}
	e.set(fImage, f.Proc.Image)
	e.set(fCommandLine, strings.Join(Args(f.Proc.Command), " "))
	e.set(fUser, f.Proc.User)
	e.set(fProcessID, id(f.Proc.PID))
	e.set(fTargetFilename, f.Path)
	if f.Op == "rename" {
		e.set(fSourceFilename, f.Old)
	}
	return e
}

// PathEvents returns the PATH records that auditd would write for this access:
// a rename gives two.
func PathEvents(f *File) []*Event {
	one := func(name, kind string) *Event {
		e := &Event{}
		e.set(fPathName, name)
		e.set(fNameType, kind)
		return e
	}
	switch f.Op {
	case "create":
		return []*Event{one(f.Path, "CREATE")}
	case "delete":
		return []*Event{one(f.Path, "DELETE")}
	case "rename":
		return []*Event{one(f.Old, "DELETE"), one(f.Path, "CREATE")}
	}
	return []*Event{one(f.Path, "NORMAL")}
}

// Args splits a command line as written by the agent: arguments that need it
// are enclosed in single quotes. Sigma rules, on the other hand, expect the
// raw arguments.
func Args(cmd string) []string {
	if !strings.Contains(cmd, "'") {
		return strings.Fields(cmd)
	}
	var out []string
	var b strings.Builder
	in, some := false, false
	for i := 0; i < len(cmd); i++ {
		switch c := cmd[i]; {
		case c == '\'':
			in, some = !in, true
		case in:
			b.WriteByte(c)
		case c == '\\' && i+1 < len(cmd):
			i++
			b.WriteByte(cmd[i])
			some = true
		case c == ' ':
			if some {
				out = append(out, b.String())
				b.Reset()
				some = false
			}
		default:
			b.WriteByte(c)
			some = true
		}
	}
	if in {
		return strings.Fields(cmd) // not a line written by the agent
	}
	if some {
		out = append(out, b.String())
	}
	return out
}

// ---- comparing a field ----

type matcher interface{ match(v *value) bool }

type item struct {
	field int
	all   bool
	ms    []matcher
}

func (t *item) eval(e *Event) tri {
	v := &e.vals[t.field]
	for _, m := range t.ms {
		if m.match(v) != t.all {
			return result(!t.all)
		}
	}
	return result(t.all)
}
func (*item) can() uint8 { return canFalse | canTrue }

func result(b bool) tri {
	if b {
		return yes
	}
	return no
}

// words searches all the fields of the event.
type words struct {
	all bool
	ms  []matcher
}

func (w *words) eval(e *Event) tri {
	for _, m := range w.ms {
		found := false
		for i := range e.vals {
			if v := &e.vals[i]; v.raw != "" && m.match(v) {
				found = true
				break
			}
		}
		if found != w.all {
			return result(!w.all)
		}
	}
	return result(w.all)
}
func (*words) can() uint8 { return canFalse | canTrue }

func (c *compiler) item(key string, n *yaml.Node) (node, error) {
	parts := strings.Split(key, "|")
	name, mods := parts[0], parts[1:]
	if err := c.grow(1 + len(deref(n).Content)); err != nil {
		return nil, err
	}
	ms, all, negate, err := matchers(mods, deref(n), name == "")
	if err != nil {
		return nil, err
	}
	wrap := func(x node) node {
		if negate {
			return not{x}
		}
		return x
	}
	if name == "" {
		return wrap(&words{all, ms}), nil
	}
	if f, ok := fields[c.kind][name]; ok {
		return wrap(&item{f, all, ms}), nil
	}
	if t := map[Kind]string{Execve: "EXECVE", Path: "PATH"}[c.kind]; t != "" && name == "type" {
		// The type is known in advance: only these two can be reconstructed.
		e := &Event{}
		e.set(0, t)
		v := wrap(&item{0, all, ms}).eval(e)
		c.otherType = c.otherType || v == no
		return constant(v), nil
	}
	if !slices.Contains(c.missing, name) {
		c.missing = append(c.missing, name)
	}
	return constant(unknown), nil
}

func matchers(mods []string, n *yaml.Node, anywhere bool) (ms []matcher, all, negate bool, err error) {
	var vals []*yaml.Node
	switch n.Kind {
	case yaml.ScalarNode:
		vals = []*yaml.Node{n}
	case yaml.SequenceNode:
		for _, v := range n.Content {
			if v = deref(v); v.Kind != yaml.ScalarNode {
				return nil, false, false, errors.New("unreadable value")
			}
			vals = append(vals, v)
		}
	default:
		return nil, false, false, errors.New("unreadable value")
	}
	if len(vals) == 0 {
		return nil, false, false, errors.New("empty list of values")
	}
	var pre, post, cased, dash bool
	var kind, flags string
	var enc []string
	for _, m := range mods {
		switch m {
		case "all":
			all = true
		case "neq":
			negate = true
		case "contains":
			pre, post = true, true
		case "startswith":
			post = true
		case "endswith":
			pre = true
		case "cased":
			cased = true
		case "windash":
			dash = true
		case "re", "cidr", "exists", "lt", "lte", "gt", "gte":
			kind = m
		case "i", "m", "s":
			flags += m
		case "base64", "base64offset", "wide", "utf16", "utf16le", "utf16be":
			enc = append(enc, m)
		default:
			return nil, false, false, unsupported("the modifier \"" + m + "\" is not supported")
		}
	}
	if flags != "" && kind != "re" {
		return nil, false, false, errors.New("modifier \"" + flags[:1] + "\" without \"re\"")
	}
	for _, v := range vals {
		s := v.Value
		if v.Tag == "!!null" {
			ms = append(ms, empty{})
			continue
		}
		switch kind {
		case "re":
			if flags != "" {
				s = "(?" + flags + ")" + s
			}
			re, err := regexp.Compile(s)
			if err != nil {
				return nil, false, false, unsupported("unsupported regular expression: " + err.Error())
			}
			ms = append(ms, regex{re})
			continue
		case "cidr":
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, false, false, errors.New("unreadable network \"" + s + "\"")
			}
			ms = append(ms, cidr{p.Masked()})
			continue
		case "exists":
			b, err := strconv.ParseBool(s)
			if err != nil {
				return nil, false, false, errors.New("\"exists\" expects true or false")
			}
			ms = append(ms, exists(b))
			continue
		case "lt", "lte", "gt", "gte":
			x, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, false, false, errors.New("\"" + s + "\" is not a number")
			}
			ms = append(ms, compare{kind, x})
			continue
		}
		forms := []string{s}
		if dash {
			forms = dashes(s)
		}
		var or oneOf
		for _, f := range forms {
			if len(enc) == 0 {
				or = append(or, glob(f).finish(pre || anywhere, post || anywhere, cased))
				continue
			}
			l, err := encode(f, enc)
			if err != nil {
				return nil, false, false, err
			}
			for _, x := range l {
				or = append(or, pattern{{text: x}}.finish(pre || anywhere, post || anywhere, true))
			}
		}
		if len(or) == 1 {
			ms = append(ms, or[0])
		} else {
			ms = append(ms, or)
		}
	}
	return ms, all, negate, nil
}

type oneOf []matcher

func (o oneOf) match(v *value) bool {
	for _, m := range o {
		if m.match(v) {
			return true
		}
	}
	return false
}

type empty struct{}

func (empty) match(v *value) bool { return v.raw == "" }

type exists bool

func (x exists) match(v *value) bool { return (v.raw != "") == bool(x) }

type regex struct{ *regexp.Regexp }

func (r regex) match(v *value) bool { return v.raw != "" && r.MatchString(v.raw) }

type cidr struct{ netip.Prefix }

func (c cidr) match(v *value) bool {
	a, err := netip.ParseAddr(v.raw)
	return err == nil && c.Contains(a.Unmap().WithZone(""))
}

type compare struct {
	op string
	n  float64
}

func (c compare) match(v *value) bool {
	x, err := strconv.ParseFloat(v.raw, 64)
	if err != nil {
		return false
	}
	switch c.op {
	case "lt":
		return x < c.n
	case "lte":
		return x <= c.n
	case "gt":
		return x > c.n
	}
	return x >= c.n
}

// ---- text and wildcards ----

// pattern is a series of texts separated by wildcards: "*" stands for
// anything, "?" for one character.
type pattern []token

type token struct {
	text string
	wild byte // 0, '*' or '?'
}

func glob(s string) pattern {
	var p pattern
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			p = append(p, token{text: b.String()})
			b.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && strings.IndexByte(`\*?`, s[i+1]) >= 0:
			i++
			b.WriteByte(s[i])
		case c == '*' || c == '?':
			flush()
			p = append(p, token{wild: c})
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return p
}

func (p pattern) match(s string) bool {
	head, rest, star := p.cut()
	s, ok := head.prefix(s)
	switch {
	case !ok:
		return false
	case !star:
		return s == ""
	}
	return rest.search(s)
}

// cut splits p at its first "*".
func (p pattern) cut() (head, rest pattern, star bool) {
	for i, t := range p {
		if t.wild == '*' {
			return p[:i], p[i+1:], true
		}
	}
	return p, nil, false
}

// search looks for p starting at any position of s. After a "*", the first
// position where the next piece fits is always the right one: no
// backtracking, hence no pattern with a runaway cost.
func (p pattern) search(s string) bool {
	head, rest, star := p.cut()
	switch {
	case len(head) == 0:
		return !star || rest.search(s)
	case !star && len(head) == 1 && head[0].wild == 0:
		return strings.HasSuffix(s, head[0].text)
	}
	for {
		if head[0].wild == 0 {
			i := strings.Index(s, head[0].text)
			if i < 0 {
				return false
			}
			s = s[i:]
		}
		if after, ok := head.prefix(s); ok && (star || after == "") {
			return !star || rest.search(after)
		}
		if s == "" {
			return false
		}
		s = skip(s)
	}
}

// prefix consumes the beginning of s with p, which has no "*".
func (p pattern) prefix(s string) (rest string, ok bool) {
	for _, t := range p {
		switch {
		case t.wild == 0:
			if s, ok = strings.CutPrefix(s, t.text); !ok {
				return "", false
			}
		case s == "":
			return "", false
		default:
			s = skip(s)
		}
	}
	return s, true
}

// skip moves past one character, not one byte.
func skip(s string) string {
	_, n := utf8.DecodeRuneInString(s)
	return s[n:]
}

type text struct {
	p     pattern
	part  string // if not empty, finding it anywhere is enough
	cased bool
}

func (t text) match(v *value) bool {
	s := v.low
	if t.cased {
		s = v.raw
	}
	if t.part != "" {
		return strings.Contains(s, t.part)
	}
	return t.p.match(s)
}

func (p pattern) finish(pre, post, cased bool) matcher {
	var q pattern
	if pre {
		q = append(q, token{wild: '*'})
	}
	for _, t := range p {
		if !cased {
			t.text = strings.ToLower(t.text)
		}
		q = append(q, t)
	}
	if post {
		q = append(q, token{wild: '*'})
	}
	t := text{p: q, cased: cased}
	if len(q) == 3 && q[0].wild == '*' && q[1].wild == 0 && q[2].wild == '*' {
		t.part = q[1].text
	}
	return t
}

// ---- variants of a value ----

var option = regexp.MustCompile(`\B[-/]\b`)

// dashes: the forms of an option that Windows accepts (-x, /x, –x…).
func dashes(s string) (out []string) {
	for _, d := range []string{"-", "/", "–", "—", "―"} {
		if x := option.ReplaceAllString(s, d); !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func encode(s string, how []string) (out []string, err error) {
	p := glob(s)
	if len(p) != 1 || p[0].wild != 0 {
		return nil, unsupported("a wildcard in an encoded value is not supported")
	}
	out = []string{p[0].text}
	for _, h := range how {
		var next []string
		for _, x := range out {
			switch h {
			case "wide", "utf16le", "utf16be", "utf16":
				var b []byte
				u := utf16.Encode([]rune(x))
				if h == "utf16" {
					u = append([]uint16{0xfeff}, u...)
				}
				for _, c := range u {
					if h == "utf16be" {
						b = append(b, byte(c>>8), byte(c))
					} else {
						b = append(b, byte(c), byte(c>>8))
					}
				}
				next = append(next, string(b))
			case "base64":
				next = append(next, base64.StdEncoding.EncodeToString([]byte(x)))
			case "base64offset":
				// The text can start at any of three alignments; keep only the
				// characters that do not depend on what surrounds it.
				for i := range 3 {
					e := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + x))
					next = append(next, e[[]int{0, 2, 3}[i]:len(e)-[]int{0, 3, 2}[(len(x)+i)%3]])
				}
			}
		}
		out = next
	}
	return out, nil
}
