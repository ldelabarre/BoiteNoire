package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"boitenoire/internal/proto"
)

type fakeShield struct{ on *int }

func (fakeShield) Blocked() (uint64, uint64) { return 2, bootNow() }
func (f fakeShield) Close()                  { *f.on-- }

func TestGuard(t *testing.T) {
	var orders []proto.ProtectOrder
	var last proto.ProtectReport
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last = proto.ProtectReport{}
		json.NewDecoder(r.Body).Decode(&last)
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(proto.ProtectOrders{Wanted: orders})
	}))
	defer srv.Close()
	on := 0
	dir := t.TempDir()
	start := func() *guard {
		g := newGuard(Config{Server: srv.URL, SpoolDir: dir}, srv.Client(), "m")
		g.load = func(b []byte) (shield, error) {
			if string(b) == "bad" {
				return nil, errors.New("refused")
			}
			on++
			return fakeShield{&on}, nil
		}
		return g
	}
	sync := func(g *guard, ok bool, want int) {
		t.Helper()
		if err := g.sync(context.Background()); (err == nil) != ok || on != want {
			t.Fatalf("%v, %d in force, want %d", err, on, want)
		}
	}
	g := start()
	orders = []proto.ProtectOrder{{ID: 1, Object: []byte("a")}, {ID: 2, Object: []byte("b"), Left: 60000}, {ID: 3, Object: []byte("bad")}}
	sync(g, true, 2)
	sync(g, true, 2) // nothing is loaded twice
	if len(last.Known) != 3 || last.MachineID != "m" {
		t.Errorf("report: %+v", last)
	}
	for _, k := range last.Known {
		if (k.ID == 3) != (k.Error != "") || k.ID != 3 && (k.Blocked != 2 || time.Now().UnixMilli()-k.Last > 60000) {
			t.Errorf("report: %+v", k)
		}
	}

	// Server down: what is in force stays, and comes back after a restart.
	status = http.StatusInternalServerError
	sync(g, false, 2)
	on = 0
	g = start()
	if g.restore(); on != 2 || g.known[3] != nil {
		t.Fatalf("%d restored", on)
	}
	g.known[2].Deadline = time.Now().UnixMilli() - 1
	if g.expire(); on != 1 || g.known[2] != nil {
		t.Errorf("%d in force after expiry", on)
	}
	status, orders = http.StatusOK, nil
	sync(g, true, 0)
	if f, _ := filepath.Glob(filepath.Join(dir, "protections", "*")); len(f) != 0 {
		t.Errorf("files left: %v", f)
	}

	// The machine is no longer registered: nobody could remove anything.
	orders = []proto.ProtectOrder{{ID: 4, Object: []byte("a")}}
	sync(g, true, 1)
	status = http.StatusUnauthorized
	sync(g, false, 0)
}

func TestRealProgram(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "tool"), nil, 0o755), os.Symlink("tool", filepath.Join(dir, "alias"))); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	p, bin := realProgram(uint32(os.Getpid()), filepath.Join(dir, "alias"))
	if p != filepath.Join(dir, "tool") || bin != self {
		t.Errorf("%q, %q", p, bin)
	}
	t.Chdir(dir)
	if p, _ = realProgram(uint32(os.Getpid()), "./alias"); p != filepath.Join(dir, "tool") {
		t.Errorf("relative: %q", p)
	}
	if p, _ = realProgram(uint32(os.Getpid()), filepath.Join(dir, "gone")); p != "" {
		t.Errorf("missing: %q", p)
	}
}
