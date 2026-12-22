package sigma

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func rule(t *testing.T, source, detection string) *Rule {
	t.Helper()
	r, err := Parse([]byte("title: essai\nlogsource:\n    product: linux\n    " + source + "\ndetection:\n    " + strings.ReplaceAll(detection, "\n", "\n    ")))
	if err != nil {
		t.Fatalf("%v\n%s", err, detection)
	}
	return r
}

const process, network, auditd = "category: process_creation", "category: network_connection", "service: auditd"

func TestValues(t *testing.T) {
	e := ProcessEvent(&Proc{Image: "/usr/bin/Bash", Command: `bash -c 'echo '\''a b'\'' > /dev/tcp/1.2.3.4/99'`, User: "root", PID: 42,
		Parent: &Proc{Image: "/usr/sbin/nginx", PID: 7}})
	for _, c := range []struct {
		sel  string
		want bool
	}{
		{`Image: /usr/bin/bash`, true}, // sans tenir compte de la casse
		{`Image: bash`, false},
		{`Image|cased: /usr/bin/bash`, false},
		{`Image|endswith: /bash`, true},
		{`Image|startswith: /usr/`, true},
		{`Image: '*/b?sh'`, true},
		{`Image: '*/b?h'`, false},
		{`Image: ['/bin/a', '*/bash']`, true},
		{`CommandLine|contains: "echo 'a b' > /dev/tcp/"`, true}, // l'apostrophe ajoutée par l'agent ne gêne pas
		{`CommandLine|contains|all: ['echo', '/dev/tcp']`, true},
		{`CommandLine|contains|all: ['echo', '/dev/udp']`, false},
		{`CommandLine: 'bash*a*b*99'`, true},
		{`CommandLine: 'bash*b*a b*99'`, false},
		{`CommandLine|contains: '\*'`, false},
		{`CommandLine|re: 'tcp/[\d.]+/\d+$'`, true},
		{`CommandLine|re: 'TCP'`, false},
		{`CommandLine|re|i: 'TCP'`, true},
		{`User|neq: root`, false},
		{`ProcessId: 42`, true},
		{`ProcessId|gt: 41`, true},
		{`ProcessId|lte: 41`, false},
		{`ParentImage|endswith: /nginx`, true},
		{`ParentCommandLine: null`, true},
		{`ParentUser|exists: false`, true},
		{`CommandLine|windash|contains: ' /c '`, true},
	} {
		if got := rule(t, process, "s:\n    "+c.sel+"\ncondition: s").Match(e); got != c.want {
			t.Errorf("%s : %v", c.sel, got)
		}
	}
}

func TestEncoded(t *testing.T) {
	r := rule(t, process, "s:\n    CommandLine|base64offset|contains: /bin/bash\ncondition: s")
	for _, x := range []string{"L2Jpbi9iYXNoIC1p", "eC9iaW4vYmFzaCAtaQ==", "eHgvYmluL2Jhc2ggLWk="} { // décalage 0, 1, 2
		if !r.Match(ProcessEvent(&Proc{Command: "echo " + x})) {
			t.Errorf("%s non reconnu", x)
		}
	}
	if r = rule(t, process, "s:\n    CommandLine|wide|base64|contains: ab\ncondition: s"); !r.Match(ProcessEvent(&Proc{Command: "x YQBiAA=="})) {
		t.Error("UTF-16 non reconnu")
	}
}

func TestConditions(t *testing.T) {
	const sel = "sel_a:\n    Image: a\nsel_b:\n    User: b\n_cache:\n    User: z\nlist:\n    - Image: a\n    - User: y\nwords:\n    - bonjour\ncondition: "
	for _, c := range []struct {
		cond, image, user, cmd string
		want                   bool
	}{
		{"sel_a and sel_b", "a", "b", "", true},
		{"sel_a and not sel_b", "a", "b", "", false},
		{"sel_a or sel_b and _cache", "a", "x", "", true}, // le ET d'abord
		{"(sel_a or sel_b) and _cache", "a", "x", "", false},
		{"not (sel_a or sel_b)", "x", "x", "", true},
		{"1 of sel_*", "x", "b", "", true},
		{"all of sel_*", "x", "b", "", false},
		{"1 of them", "x", "z", "", false}, // sans les noms en _
		{"list", "x", "y", "", true},
		{"words", "", "", "dire Bonjour", true},
		{"[sel_a, words]", "", "", "bonjour", true},
	} {
		if got := rule(t, process, sel+c.cond).Match(ProcessEvent(&Proc{Image: c.image, User: c.user, Command: c.cmd})); got != c.want {
			t.Errorf("%s : %v", c.cond, got)
		}
	}
}

func TestNetwork(t *testing.T) {
	r := rule(t, network, "s:\n    Initiated: 'true'\n    DestinationPort: [4444, 2222]\nf:\n    DestinationIp|cidr: ['10.0.0.0/8', 'fc00::/7']\ncondition: s and not f")
	for _, c := range []struct {
		c    Conn
		want bool
	}{
		{Conn{Initiated: true, DstIP: "203.0.113.5", DstPort: 4444}, true},
		{Conn{Initiated: true, DstIP: "10.1.2.3", DstPort: 4444}, false},
		{Conn{Initiated: true, DstIP: "::ffff:10.1.2.3", DstPort: 4444}, false},
		{Conn{Initiated: true, DstIP: "fd00::1", DstPort: 4444}, false},
		{Conn{DstIP: "203.0.113.5", DstPort: 4444}, false},
	} {
		if got := r.Match(NetworkEvent(&c.c)); got != c.want {
			t.Errorf("%+v : %v", c.c, got)
		}
	}
}

// Un champ absent des données ne doit jamais faire passer une règle pour
// satisfaite, ni pour « sans résultat ».
func TestUncollectedFields(t *testing.T) {
	for _, c := range []struct {
		source, det string
		want        Support
		missing     string
	}{
		{process, "s:\n    Image: a\ncondition: s", Full, ""},
		{process, "s:\n    CurrentDirectory: /tmp\n    Image: a\ncondition: s", None, "CurrentDirectory"},
		{process, "s:\n    Image: a\nf:\n    CurrentDirectory: /tmp\ncondition: s and not f", None, "CurrentDirectory"},
		{process, "s:\n    Image: a\nf:\n    CurrentDirectory: /tmp\n    User: root\ncondition: s and not f", Partial, "CurrentDirectory"},
		{process, "s:\n    Image: a\no:\n    LogonId: 0\ncondition: s or o", Partial, "LogonId"},
		{network, "s:\n    DestinationHostname: x\ncondition: s", None, "DestinationHostname"},
		{auditd, "s:\n    type: EXECVE\n    a0: a\ncondition: s", Full, ""},
		{auditd, "s:\n    type: SYSCALL\n    a0: a\ncondition: s", None, ""},
		{"category: file_event", "s:\n    TargetFilename: /etc/x\ncondition: s", Full, ""},
		{"category: file_event", "s:\n    Contents: x\ncondition: s", None, "Contents"},
		{"category: file_access", "s:\n    TargetFilename: /etc/x\ncondition: s", Partial, "les lectures que l'agent ne suit pas"},
		{auditd, "s:\n    type: PATH\n    name: /etc/x\ncondition: s", Full, ""},
		{auditd, "s:\n    type: PATH\n    inode: 3\ncondition: s", None, "inode"},
		{"service: sshd", "k:\n    - Failed\ncondition: k", None, ""},
		{process, "s:\n    Image|expand: '%x%'\ncondition: s", None, ""},
		{process, "s:\n    Image|re: '(?=a)'\ncondition: s", None, ""},
		{process, "s:\n    Image: a\ncondition: s | count() > 5", None, ""},
	} {
		r := rule(t, c.source, c.det)
		if r.Support != c.want || strings.Join(r.Missing, " ") != c.missing || (r.Reason != "") != (c.want == None) {
			t.Errorf("%s\n→ %s %v %q", c.det, r.Support, r.Missing, r.Reason)
		}
	}
	r := rule(t, process, "s:\n    Image: a\nf:\n    CurrentDirectory: /tmp\n    User: root\ncondition: s and not f")
	if !r.Match(ProcessEvent(&Proc{Image: "a", User: "x"})) || r.Match(ProcessEvent(&Proc{Image: "a", User: "root"})) {
		t.Error("le filtre incertain doit écarter root, et lui seul")
	}
}

func TestFiles(t *testing.T) {
	create := &File{Proc: Proc{Image: "/usr/bin/vi"}, Op: "create", Path: "/etc/cron.d/x", Old: "/cible"}
	rename := &File{Op: "rename", Path: "/etc/cron.d/x", Old: "/tmp/x"}
	r := rule(t, "category: file_event", "s:\n    TargetFilename|startswith: /etc/cron.d/\n    Image|endswith: /vi\ncondition: s")
	if !r.Match(FileEvent(create)) || r.Match(FileEvent(rename)) || !slices.Contains(r.Ops, "rename") || slices.Contains(r.Ops, "delete") {
		t.Errorf("file_event : %v", r.Ops)
	}
	r = rule(t, "category: file_rename", "s:\n    SourceFilename|startswith: /\ncondition: s")
	if r.Match(FileEvent(create)) || !r.Match(FileEvent(rename)) {
		t.Error("SourceFilename est l'ancien nom d'un fichier renommé, et rien d'autre")
	}
	r = rule(t, auditd, "s:\n    type: PATH\n    name|startswith: /tmp/\n    nametype: DELETE\ncondition: s")
	match := func(f *File) bool { return slices.ContainsFunc(PathEvents(f), r.Match) }
	if r.Kind != Path || match(create) || !match(rename) {
		t.Error("un renommage doit supprimer l'ancien nom")
	}
}

func TestAuditdArguments(t *testing.T) {
	r := rule(t, auditd, "s:\n    type: EXECVE\n    a0: chmod\n    a1|contains: '7 7'\ncondition: s")
	if !r.Match(ExecveEvent(&Proc{Command: "chmod '7 7' x"})) || r.Match(ExecveEvent(&Proc{Command: "chmod 7 7"})) {
		t.Error("arguments mal découpés")
	}
	ExecveEvent(&Proc{Command: strings.Repeat("a ", 1000)})
}

func TestArgs(t *testing.T) {
	for in, want := range map[string][]string{
		`ls -l /tmp`:             {"ls", "-l", "/tmp"},
		`echo '' 'a b' x'y`:      {"echo", "''", "'a", "b'", "x'y"}, // apostrophe seule : laissé tel quel
		`echo '' 'a b'`:          {"echo", "", "a b"},
		`sh -c 'it'\''s "ok"' …`: {"sh", "-c", `it's "ok"`, "…"},
	} {
		if got := Args(in); !slices.Equal(got, want) {
			t.Errorf("%s : %q", in, got)
		}
	}
}

func TestRefused(t *testing.T) {
	const head = "title: x\nlogsource: {product: linux, category: process_creation}\n"
	for _, src := range []string{
		"", "- a", "a: [", "title: x",
		head + "detection: {s: {Image: a}}",
		head + "detection: {s: {Image: a}, condition: t}",
		head + "detection: {s: {Image: a}, condition: s and}",
		head + "detection: {s: {Image: a}, condition: (s}",
		head + "detection: {s: {Image: a}, condition: s s}",
		head + "detection: {s: {Image: a}, condition: 1 of z*}",
		head + "detection: {s: {Image: a}, condition: " + strings.Repeat("(", 10000) + "}",
		head + "detection: {s: {Image: []}, condition: s}",
		head + "detection: {s: {Image: {a: b}}, condition: s}",
		head + "detection: {s: {Image|cidr: a}, condition: s}",
		head + "detection: {s: &s [*s, *s], condition: s}", // se contient lui-même
		"title: x\ncorrelation: {type: event_count}",
	} {
		if r, err := Parse([]byte(src)); err == nil || errors.Is(err, ErrOther) {
			t.Errorf("accepté : %.120s → %+v", src, r)
		}
	}
	if _, err := Parse([]byte("title: x\nlogsource: {product: windows, category: process_creation}\ndetection: {s: {Image: a}, condition: s}")); !errors.Is(err, ErrOther) {
		t.Errorf("règle Windows : %v", err)
	}
}

func TestSplit(t *testing.T) {
	d, err := Split([]byte("---\ntitle: a\n---\ntitle: b\n---\n"))
	if err != nil || len(d) != 2 || !strings.Contains(string(d[1]), "title: b") {
		t.Errorf("%q %v", d, err)
	}
	if d, _ = Split([]byte("title: a # note\n")); len(d) != 1 || !strings.Contains(string(d[0]), "# note") {
		t.Errorf("%q", d)
	}
}

func TestWildcardsStayFast(t *testing.T) {
	r := rule(t, process, "s:\n    CommandLine: '"+strings.Repeat("*a", 40)+"*b'\ncondition: s")
	start := time.Now()
	if r.Match(ProcessEvent(&Proc{Command: strings.Repeat("a", 20000)})) || time.Since(start) > time.Second {
		t.Errorf("%v", time.Since(start))
	}
}
