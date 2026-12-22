// Package sigma lit des règles de détection Sigma et les évalue sur ce que les
// agents collectent.
//
// Une règle peut citer des champs que Boîte noire ne collecte pas. Leur valeur
// est alors « inconnue », ni vraie ni fausse, et le calcul se fait en logique à
// trois valeurs : une règle qui ne peut jamais être vraie est déclarée non
// applicable au lieu de paraître sans résultat.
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

// Kind est la source d'événements qu'une règle examine.
type Kind string

const (
	Process Kind = "process" // lancement d'un programme
	Network Kind = "network" // connexion
	Execve  Kind = "execve"  // lancement, vu comme un enregistrement EXECVE d'auditd
	Files   Kind = "file"    // accès à un fichier ; Rule.Ops dit lesquels
	Path    Kind = "path"    // accès à un fichier, vu comme un enregistrement PATH d'auditd
)

// fileOps donne, pour chaque source de règles sur les fichiers, les accès
// qu'elle examine. file_event est, comme dans Sysmon, un fichier créé ou réécrit.
var fileOps = map[string][]string{
	"file_event":  {"create", "write", "rename"},
	"file_change": {"write"},
	"file_rename": {"rename"},
	"file_delete": {"delete"},
	"file_access": {"read", "write"},
}

// Support dit dans quelle mesure une règle s'applique aux données collectées.
type Support string

const (
	Full    Support = "full"
	Partial Support = "partial" // des champs manquent, mais elle peut aboutir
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
	Source         string   `json:"source"` // logsource, tel qu'écrit dans la règle
	Kind           Kind     `json:"kind"`
	Support        Support  `json:"support"`
	Missing        []string `json:"missing"` // champs cités mais pas collectés
	Reason         string   `json:"reason"`  // pourquoi elle n'est pas applicable

	Ops []string `json:"-"` // Files : accès examinés

	cond node
}

const titleUID = "titre-"

// ErrOther marque une règle correcte qui vise un autre système que Linux.
var ErrOther = errors.New("règle pour un autre système")

// texts accepte une valeur seule ou une liste, comme le font les règles.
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

// Split sépare les règles d'un même fichier YAML.
func Split(src []byte) ([][]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var docs [][]byte
	var nodes []*yaml.Node
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("YAML illisible : %w", err)
		}
		if len(n.Content) > 0 && n.Content[0].Tag != "!!null" {
			nodes = append(nodes, &n)
		}
	}
	if len(nodes) == 1 {
		return [][]byte{src}, nil // garde la mise en forme d'origine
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

// Parse lit une règle. Une erreur signifie qu'elle est mal formée ou vise un
// autre système ; une règle valable mais inapplicable est renvoyée avec sa Reason.
func Parse(src []byte) (*Rule, error) {
	var f file
	if err := yaml.Unmarshal(src, &f); err != nil {
		return nil, fmt.Errorf("YAML illisible : %w", err)
	}
	if !f.Correlation.IsZero() {
		return nil, errors.New("les règles de corrélation ne sont pas prises en charge")
	}
	if f.Action != "" {
		return nil, errors.New("les collections de règles (action: global) ne sont pas prises en charge")
	}
	if strings.TrimSpace(f.Title) == "" {
		return nil, errors.New("ce n'est pas une règle Sigma : pas de titre")
	}
	if f.Detection.Kind != yaml.MappingNode {
		return nil, errors.New("ce n'est pas une règle Sigma : pas de section detection")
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
		// Pas un lancement de programme : un accès à un fichier, peut-être.
		c2 := &compiler{kind: Path, sel: map[string]node{}}
		if x, err2 := c2.detection(&f.Detection); err2 == nil && (x.can()&canTrue != 0 || !c2.otherType) {
			r.Kind, c, cond = Path, c2, x
		}
	}
	if ls.Category == "file_access" {
		c.missing = append(c.missing, "les lectures que l'agent ne suit pas")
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
		r.Support, r.Reason = None, "lit "+logName(ls.Category, ls.Service)+", que Boîte noire ne collecte pas"
	case cond.can()&canTrue == 0:
		r.Support = None
		if r.Reason = "demande des données qui ne sont pas collectées : " + strings.Join(r.Missing, ", "); c.otherType {
			r.Reason = "demande d'autres enregistrements d'auditd que les lancements de programmes et les accès aux fichiers"
		} else if len(r.Missing) == 0 {
			r.Reason = "ne peut jamais être vraie"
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
		return "la source « " + category + " »"
	case service != "":
		return "le journal « " + service + " »"
	}
	return "les journaux du système"
}

// HasID dit si la règle porte son propre identifiant, ou si UID vient du titre.
func (r *Rule) HasID() bool { return !strings.HasPrefix(r.UID, titleUID) }

// Match dit si la règle reconnaît l'événement, qui doit être de sa source.
func (r *Rule) Match(e *Event) bool { return r.cond != nil && r.cond.eval(e) == yes }

// unsupported : la règle est correcte, mais ce programme ne sait pas l'évaluer.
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

// Des renvois YAML imbriqués peuvent faire tenir un arbre énorme dans une
// petite règle, ou un arbre qui se contient lui-même.
const maxSize = 100000

func (c *compiler) grow(n int) error {
	if c.size += n; c.size > maxSize {
		return errors.New("règle trop grande")
	}
	return nil
}

func (c *compiler) detection(n *yaml.Node) (node, error) {
	var conds []string
	var later error // une forme non prise en charge n'excuse pas une règle mal formée
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, deref(n.Content[i+1])
		switch k {
		case "condition":
			var t texts
			t.UnmarshalYAML(v)
			conds = t
			continue
		case "timeframe":
			later = unsupported("compte des événements sur une durée (timeframe), ce qui n'est pas pris en charge")
			continue
		}
		x, err := c.selection(v)
		if err != nil {
			if err = fmt.Errorf("%s : %w", k, err); !errors.As(err, new(unsupported)) {
				return nil, err
			}
			later = unsupported(err.Error())
		}
		c.sel[k] = x
		c.names = append(c.names, k)
	}
	if len(conds) == 0 {
		return nil, errors.New("pas de condition")
	}
	if later != nil {
		return nil, later
	}
	var or anyOf
	for _, s := range conds {
		x, err := c.condition(s)
		if err != nil {
			return nil, fmt.Errorf("condition « %s » : %w", s, err)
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

// selection : un dictionnaire est un ET, une liste un OU, un texte seul une
// recherche dans tout l'événement.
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
				return nil, fmt.Errorf("%s : %w", n.Content[i].Value, err)
			}
			and = append(and, x)
		}
		if len(and) == 0 {
			return nil, errors.New("sélection vide")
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
			return nil, errors.New("sélection vide")
		}
		return or, nil
	case yaml.ScalarNode:
		return c.item("", n)
	}
	return nil, errors.New("sélection illisible")
}

// ---- condition ----

type parser struct {
	c     *compiler
	toks  []string
	depth int
}

func (c *compiler) condition(s string) (node, error) {
	if strings.Contains(s, "|") {
		return nil, unsupported("compte ou regroupe des événements (« | » dans la condition), ce qui n'est pas pris en charge")
	}
	p := &parser{c: c, toks: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s))}
	x, err := p.or()
	if err == nil && len(p.toks) > 0 {
		err = fmt.Errorf("« %s » inattendu", p.toks[0])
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
		return nil, errors.New("trop d'imbrications")
	}
	defer func() { p.depth-- }()
	if p.accept("not") {
		x, err := p.not()
		return not{x}, err
	}
	if p.accept("(") {
		x, err := p.or()
		if err == nil && !p.accept(")") {
			err = errors.New("parenthèse non fermée")
		}
		return x, err
	}
	if len(p.toks) == 0 {
		return nil, errors.New("incomplète")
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
			return nil, fmt.Errorf("aucune sélection ne correspond à « %s »", pat)
		case all:
			return allOf(l), nil
		case n == 1:
			return anyOf(l), nil
		}
		return nil, unsupported("« " + strconv.Itoa(n) + " of » n'est pas pris en charge")
	}
	return nil, fmt.Errorf("« %s » ne désigne aucune sélection", t)
}
