package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"boitenoire/internal/protect"
	"boitenoire/internal/proto"

	"golang.org/x/sys/unix"
)

const guardGap = 3 * time.Second

func protectMode(on bool) string {
	switch {
	case !on:
		return "off"
	case protect.Supported() != nil:
		return "none"
	}
	return "on"
}

// realProgram returns the absolute path, symbolic links resolved, of the program
// launched as file, then that of the program actually running: they differ for a
// script. Protections compare these paths. What a process that has already ended
// leaves unknown is empty.
func realProgram(pid uint32, file string) (path, bin string) {
	proc := "/proc/" + strconv.Itoa(int(pid))
	if l, err := os.Readlink(proc + "/exe"); err == nil {
		bin = strings.TrimSuffix(l, " (deleted)")
	}
	from := []string{proc + "/root", "/proc/1/root"} // the agent has its own /tmp
	if !filepath.IsAbs(file) {
		from = []string{proc + "/cwd/"}
	}
	for _, dir := range from {
		fd, err := unix.Open(dir+file, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		l, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		unix.Close(fd)
		if err == nil && filepath.IsAbs(l) {
			return strings.ToValidUTF8(l, "?"), strings.ToValidUTF8(bin, "?")
		}
	}
	return "", strings.ToValidUTF8(bin, "?")
}

// shield is a protection in force; a test replaces it.
type shield interface {
	Blocked() (count, last uint64)
	Close()
}

type guarded struct {
	Deadline int64  `json:"deadline"` // Unix ms; 0: permanent
	Object   []byte `json:"object"`
	active   shield
	since    int64
	err      string
}

// guard keeps the protections in force the same as those the server wants. It
// also keeps them on disk, to put them back after a restart even if the server is
// unreachable. They all disappear with the agent.
type guard struct {
	cfg     Config
	client  *http.Client
	machine string
	dir     string
	known   map[int64]*guarded
	load    func([]byte) (shield, error)
	fails   int // in a row
}

func newGuard(cfg Config, client *http.Client, machine string) *guard {
	return &guard{cfg: cfg, client: client, machine: machine, dir: filepath.Join(cfg.SpoolDir, "protections"), known: map[int64]*guarded{},
		load: func(b []byte) (shield, error) {
			a, err := protect.Load(b)
			if err != nil {
				return nil, err // not a nil *Active in the interface
			}
			return a, nil
		}}
}

func (g *guard) run(ctx context.Context) {
	if protectMode(g.cfg.Protect) != "on" {
		if err := protect.Supported(); g.cfg.Protect && err != nil {
			log.Printf("BN_PROTECT=1 has no effect: %v", err)
		}
		os.RemoveAll(g.dir) // turned off: do not bring them back one day
		return
	}
	g.restore()
	defer func() {
		for _, p := range g.known {
			if p.active != nil {
				p.active.Close()
			}
		}
	}()
	t := time.NewTicker(guardGap)
	defer t.Stop()
	for {
		g.expire()
		if err := g.sync(ctx); err == nil {
			g.fails = 0
		} else if g.fails++; g.fails == 2 && ctx.Err() == nil { // the first contact often comes too early
			log.Printf("protections: %v; those in force stay until they expire", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (g *guard) file(id int64) string {
	return filepath.Join(g.dir, strconv.FormatInt(id, 10)+".json")
}

func (g *guard) restore() {
	files, _ := filepath.Glob(filepath.Join(g.dir, "*.json"))
	for _, f := range files {
		id, err := strconv.ParseInt(strings.TrimSuffix(filepath.Base(f), ".json"), 10, 64)
		b, err2 := os.ReadFile(f)
		p := &guarded{}
		if errors.Join(err, err2) != nil || json.Unmarshal(b, p) != nil || p.expired() {
			os.Remove(f)
			continue
		}
		g.apply(id, p)
	}
}

func (p *guarded) expired() bool { return p.Deadline != 0 && time.Now().UnixMilli() >= p.Deadline }

func (g *guard) apply(id int64, p *guarded) {
	p.since = time.Now().UnixMilli()
	a, err := g.load(p.Object)
	if err != nil {
		p.err = err.Error()
		log.Printf("protection %d refused: %v", id, err)
	} else {
		p.active = a
		log.Printf("protection %d in force", id)
	}
	g.known[id] = p
}

func (g *guard) remove(id int64, why string) {
	if p := g.known[id]; p.active != nil {
		p.active.Close()
		log.Printf("protection %d removed: %s", id, why)
	}
	delete(g.known, id)
	os.Remove(g.file(id))
}

func (g *guard) expire() {
	for id, p := range g.known {
		if p.expired() {
			g.remove(id, "expired")
		}
	}
}

func (g *guard) save(id int64, p *guarded) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(g.file(id)+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(g.file(id)+".tmp", g.file(id))
}

func (g *guard) sync(ctx context.Context) error {
	rep := proto.ProtectReport{Version: proto.Version, MachineID: g.machine, Known: []proto.Protection{}}
	boot := time.Now().UnixMilli() - int64(bootNow()/1e6)
	for id, p := range g.known {
		r := proto.Protection{ID: id, Error: p.err, Since: p.since}
		if p.active != nil {
			n, last := p.active.Blocked()
			if r.Blocked = n; n > 0 {
				r.Last = boot + int64(last/1e6)
			}
		}
		rep.Known = append(rep.Known, r)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(g.cfg.Server, "/")+"/api/agent/protections", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	r, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	switch r.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		// The server no longer knows this machine: nobody could remove them any more.
		for id := range g.known {
			g.remove(id, "the server no longer accepts this machine")
		}
		return errors.New("the server refuses the token")
	default:
		msg, _ := io.ReadAll(io.LimitReader(r.Body, 300))
		return fmt.Errorf("%s: %s", r.Status, bytes.TrimSpace(msg))
	}
	var in proto.ProtectOrders
	if err := json.NewDecoder(io.LimitReader(r.Body, proto.MaxBody)).Decode(&in); err != nil {
		return fmt.Errorf("unreadable orders: %w", err)
	}
	wanted := map[int64]bool{}
	for _, o := range in.Wanted {
		wanted[o.ID] = true
		if g.known[o.ID] != nil || len(o.Object) == 0 {
			continue
		}
		p := &guarded{Object: o.Object}
		if o.Left > 0 {
			p.Deadline = time.Now().UnixMilli() + o.Left
		}
		if g.apply(o.ID, p); p.err != "" {
			continue // the server is told; a restart tries again
		}
		if err := g.save(o.ID, p); err != nil {
			log.Printf("protection %d will not survive a restart: %v", o.ID, err)
		}
	}
	for id := range g.known {
		if !wanted[id] {
			g.remove(id, "at the server's request")
		}
	}
	return nil
}
