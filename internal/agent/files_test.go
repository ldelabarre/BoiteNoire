package agent

import (
	"fmt"
	"slices"
	"testing"

	"boitenoire/internal/probe"
	"boitenoire/internal/proto"
)

func fileAgent(t *testing.T, mode, reads, ignore string) *Agent {
	t.Helper()
	c, err := ParseFiles(mode, reads, ignore)
	if err != nil {
		t.Fatal(err)
	}
	return &Agent{files: newFiles(c), procs: map[int64]*proto.Proc{}, users: map[uint32]string{0: "root"}}
}

func (a *Agent) paths() (out []string) {
	for r := range a.files.dirty {
		out = append(out, fmt.Sprint(r.Op, " ", r.Path, " ", r.Count))
	}
	slices.Sort(out)
	return out
}

func TestFilesKept(t *testing.T) {
	a := fileAgent(t, "", "+/srv/secrets/", "/home/*/.cache/:/tmp/bruit*")
	for _, e := range []probe.File{
		{Op: probe.FileRead, Path: "/etc/shadow"},
		{Op: probe.FileRead, Path: "/copie/etc/shadow"},
		{Op: probe.FileRead, Path: "/home/luis/.ssh/id_ed25519"},
		{Op: probe.FileRead, Path: "/srv/secrets/a"},
		{Op: probe.FileWrite, Path: "/home/luis/.cache/a/b"},
		{Op: probe.FileWrite, Path: "/home/luis/.cachette"},
		{Op: probe.FileWrite, Path: "/tmp/bruit1"},
		{Op: probe.FileRename, Path: "/home/luis/.cache/x", Old: "/etc/x"},
		{Op: probe.FileWrite, Path: "/proc/12/oom_score_adj"},
		{Op: probe.FileWrite, Path: "/proc/sys/kernel/core_pattern"},
	} {
		a.file(&e)
	}
	want := []string{"read /etc/shadow 1", "read /home/luis/.ssh/id_ed25519 1", "read /srv/secrets/a 1", "rename /home/luis/.cache/x 1",
		"write /home/luis/.cachette 1", "write /proc/sys/kernel/core_pattern 1"}
	if got := a.paths(); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestFilesGrouped(t *testing.T) {
	a := fileAgent(t, "1", "", "")
	for i := range 3 * filesPerDir {
		a.file(&probe.File{Op: probe.FileCreate, Path: fmt.Sprint("/srv/x/", i)})
		a.file(&probe.File{Op: probe.FileCreate, Path: fmt.Sprint("/etc/x/", i)})
	}
	for range 5 { // déjà cité : garde sa ligne
		a.file(&probe.File{Op: probe.FileCreate, Path: "/srv/x/0"})
	}
	got := a.paths()
	if len(got) != 3*filesPerDir+filesPerDir+1 || !slices.Contains(got, "create /srv/x/ 200") || !slices.Contains(got, "create /srv/x/0 6") {
		t.Errorf("%d lignes", len(got))
	}
}

// Une nouvelle tranche fait de nouvelles lignes, sans toucher aux anciennes.
func TestFilesSpan(t *testing.T) {
	a := fileAgent(t, "1", "", "")
	for _, s := range []uint64{0, 1, 400} {
		a.file(&probe.File{Op: probe.FileWrite, Path: "/a", TS: s * 1e9})
	}
	if got := a.paths(); !slices.Equal(got, []string{"write /a 1", "write /a 2"}) {
		t.Errorf("%q", got)
	}
}

func TestParseFiles(t *testing.T) {
	for _, x := range [][3]string{{"oui", "", ""}, {"", "etc/shadow", ""}, {"", "/home/*/*", ""}, {"", "/", ""}, {"", "/a[", ""}, {"", "", "tmp/"}} {
		if _, err := ParseFiles(x[0], x[1], x[2]); err == nil {
			t.Errorf("%q accepté", x)
		}
	}
	if c, err := ParseFiles("all", "/etc/shadow : /srv/k/*", ""); err != nil || len(c.Reads) != 2 || !c.AllReads || c.mode() != "all" {
		t.Errorf("%+v %v", c, err)
	}
	if c, _ := ParseFiles("", "", ""); !slices.Equal(c.Reads, DefaultReads) {
		t.Errorf("%+v", c)
	}
}
