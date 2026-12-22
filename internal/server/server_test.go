package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"boitenoire/internal/proto"
)

func newStore(t *testing.T, names ...string) (*Store, []string) {
	t.Helper()
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	var toks []string
	for _, n := range names {
		tok, err := s.AddHost(n)
		if err != nil {
			t.Fatal(err)
		}
		toks = append(toks, tok)
	}
	return s, toks
}

const t0 = int64(1_700_000_040_000) // une minute pile

func batch(id, machine string, addrs ...string) *proto.Batch {
	return &proto.Batch{Version: 1, ID: id, SentAt: t0 + 30000, Epoch: 1, Host: proto.Host{MachineID: machine, Name: machine, Addrs: addrs}}
}

func ingest(t *testing.T, s *Store, host int64, b *proto.Batch) {
	t.Helper()
	if err := s.Ingest(host, b, 0); err != nil {
		t.Fatal(err)
	}
}

func TestGraphCountsAnExchangeOnce(t *testing.T) {
	s, _ := newStore(t, "a", "b")
	a, b := batch("1", "ma", "10.0.0.1", "172.17.0.1"), batch("2", "mb", "10.0.0.2", "172.17.0.1")
	a.Flows = []proto.Flow{
		{Minute: t0, Proto: "tcp", RAddr: "10.0.0.2", Port: 5432, Comm: "psql", Conns: 3, Fails: 1, Tx: 10, Rx: 100},
		{Minute: t0, Proto: "tcp", RAddr: "203.0.113.9", Port: 443, Comm: "curl", Conns: 1, Tx: 5, Rx: 50},
		{Minute: t0, Proto: "tcp", RAddr: "172.17.0.1", Port: 80, Conns: 9}, // elle-même
	}
	b.Flows = []proto.Flow{{Minute: t0, In: true, Proto: "tcp", RAddr: "10.0.0.1", Port: 5432, Comm: "postgres", Conns: 2, Tx: 100, Rx: 10}}
	ingest(t, s, 1, a)
	ingest(t, s, 1, a) // le même lot, renvoyé après un accusé perdu
	ingest(t, s, 2, b)
	g, err := s.Graph(context.Background(), t0, t0+60000)
	if err != nil {
		t.Fatal(err)
	}
	if len(g) != 2 {
		t.Fatalf("%d liens, 2 attendus", len(g))
	}
	e := g[0]
	if e.Src != 1 || e.Dst != 2 || e.Conns != 3 || e.Fails != 1 || e.Out != 10 || e.Back != 100 || e.Ports[0].Comm != "postgres" {
		t.Errorf("lien a→b : %+v", e)
	}
	if e = g[1]; e.Src != 1 || e.DstIP != "203.0.113.9" || e.Conns != 1 {
		t.Errorf("lien extérieur : %+v", e)
	}
	if g, _ = s.Graph(context.Background(), t0+3600000, t0+7200000); len(g) != 0 {
		t.Errorf("liens hors période : %v", g)
	}
}

func TestStatesMergeInAnyOrder(t *testing.T) {
	s, _ := newStore(t, "a")
	end := batch("1", "m")
	end.Procs = []proto.Proc{{ID: 7, PID: 70, Comm: "ls", Start: t0, End: t0 + 5, Code: 2}}
	begin := batch("2", "m")
	begin.Procs = []proto.Proc{{ID: 7, PID: 70, Comm: "ls", Cmd: "ls /x", Start: t0, Exec: true}}
	ingest(t, s, 1, end)
	ingest(t, s, 1, begin)
	d, err := s.Proc(context.Background(), 1, 7)
	if err != nil || d == nil {
		t.Fatal(err)
	}
	if p := d.Proc; p.End != t0+5 || p.Code != 2 || p.Cmd != "ls /x" || !p.Exec {
		t.Errorf("%+v", p)
	}
}

func TestAgentRestart(t *testing.T) {
	s, _ := newStore(t, "a")
	b := batch("1", "m")
	b.Procs = []proto.Proc{{ID: 1, PID: 1, Start: t0, Cmd: "init"}, {ID: 2, PID: 2, Start: t0, Cmd: "mort pendant l'arrêt"}}
	ingest(t, s, 1, b)
	b = batch("2", "m")
	b.Epoch, b.SentAt = 2, t0+90000
	b.Procs = []proto.Proc{{ID: 1, PID: 1, Start: t0}}
	ingest(t, s, 1, b)
	n, l, err := s.Procs(context.Background(), Filter{Host: 1, From: t0 + 60000, To: t0 + 120000, Limit: 10})
	if err != nil || n != 1 || l[0].ID != 1 || l[0].End != 0 || l[0].Guess || l[0].Cmd != "init" {
		t.Errorf("n=%d %+v %v", n, l, err)
	}
	if d, _ := s.Proc(context.Background(), 1, 2); d.Proc.End != t0+30000 || !d.Proc.Guess {
		t.Errorf("%+v", d.Proc)
	}
}

func TestSearchAndPeer(t *testing.T) {
	s, _ := newStore(t, "a", "b")
	a := batch("1", "ma", "10.0.0.1")
	a.Procs = []proto.Proc{{ID: 1, PID: 1, Start: t0, Cmd: "rsync 100%_ok x"}, {ID: 2, PID: 2, Start: t0, Cmd: "rsync 100 ok"}}
	a.Conns = []proto.Conn{{ID: 1, Proto: "tcp", RAddr: "10.0.0.2", RPort: 22, Start: t0}, {ID: 2, Proto: "tcp", RAddr: "192.0.2.1", RPort: 22, Start: t0}}
	ingest(t, s, 1, a)
	ingest(t, s, 2, batch("2", "mb", "10.0.0.2"))
	f := Filter{From: t0, To: t0 + 60000, Limit: 10, Q: "RSYNC 100%_"}
	if n, l, err := s.Procs(context.Background(), f); err != nil || n != 1 || l[0].ID != 1 {
		t.Errorf("recherche : %d %v %v", n, l, err)
	}
	f.Q, f.Peer = "", 2
	if n, l, err := s.Conns(context.Background(), f); err != nil || n != 1 || l[0].Peer != 2 {
		t.Errorf("distant : %d %v %v", n, l, err)
	}
}

func TestFiles(t *testing.T) {
	s, _ := newStore(t, "a")
	b := batch("1", "m")
	b.Host.Files = "writes"
	b.Files = []proto.File{
		{ID: 1, Proc: 5, Comm: "vi", User: "luis", Op: "write", Path: "/etc/hosts", Start: t0, End: t0 + 1000, Count: 2},
		{ID: 2, Proc: 5, Comm: "vi", User: "luis", Op: "read", Path: "/etc/shadow", Start: t0 - 90000, End: t0 + 1, Count: 1},
		{ID: 3, Proc: 6, Comm: "mv", User: "root", Op: "rename", Path: "/b", Old: "/a_1", Start: t0 - 90000, End: t0 - 80000, Count: 1},
	}
	b.Procs = []proto.Proc{{ID: 5, PID: 5, Start: t0}}
	ingest(t, s, 1, b)
	c := batch("2", "m")
	c.Host.Files = "writes"
	c.Files = []proto.File{{ID: 1, Proc: 5, Comm: "vi", User: "luis", Op: "write", Path: "/etc/hosts", Start: t0, End: t0 + 5000, Count: 9}}
	ingest(t, s, 1, c)
	for _, x := range []struct {
		q, kind string
		from    int64
		want    []int64
	}{{"", "", t0, []int64{1, 2}}, {"", "mods", t0, []int64{1}}, {"", "read", t0, []int64{2}}, {"a_1", "", t0 - 85000, []int64{3}}, {"HOSTS luis", "", t0, []int64{1}}, {"", "", t0 + 4000, []int64{1}}} {
		n, l, err := s.Files(context.Background(), Filter{Host: 1, From: x.from, To: t0 + 60000, Q: x.q, Kind: x.kind, Limit: 10})
		var ids []int64
		for _, f := range l {
			ids = append(ids, f.ID)
		}
		if err != nil || int(n) != len(x.want) || !slices.Equal(ids, x.want) {
			t.Errorf("%+v : %d %v %v", x, n, ids, err)
		}
	}
	d, err := s.Proc(context.Background(), 1, 5)
	if err != nil || len(d.Files) != 2 || d.Files[0].Count != 9 || d.Files[0].End != t0+5000 {
		t.Errorf("%+v %v", d, err)
	}
	if h, _ := s.Hosts(context.Background()); h[0].Files != "writes" {
		t.Errorf("%+v", h[0])
	}
	if err := s.Expire(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := s.Files(context.Background(), Filter{Host: 1, From: t0, To: t0 + 60000}); n != 0 {
		t.Errorf("%d accès gardés après expiration", n)
	}
}

// Une base d'avant la collecte des fichiers doit s'ouvrir et garder ses données.
func TestOldDatabase(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHost("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.Exec(`DROP TABLE files; ALTER TABLE hosts DROP COLUMN files`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for range 2 {
		if s, err = OpenStore(dir); err != nil {
			t.Fatal(err)
		}
		h, err := s.Hosts(context.Background())
		if err != nil || len(h) != 1 || h[0].Files != "" {
			t.Errorf("%+v %v", h, err)
		}
		b := batch(rand.Text(), "m") // d'un ancien agent
		b.Procs = []proto.Proc{{ID: 5, PID: 5, Start: t0}}
		ingest(t, s, 1, b)
		s.Close()
	}
}

func TestExpire(t *testing.T) {
	s, _ := newStore(t, "a")
	b := batch("1", "m")
	b.Procs = []proto.Proc{{ID: 1, Start: t0, End: t0 + 1}, {ID: 2, Start: t0}, {ID: 3, Start: t0, End: time.Now().UnixMilli()}}
	ingest(t, s, 1, b)
	if err := s.Expire(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	var n int
	s.r.QueryRow(`SELECT count(*) FROM procs`).Scan(&n)
	if n != 2 {
		t.Errorf("%d processus gardés, 2 attendus", n)
	}
}

func TestHTTPAccess(t *testing.T) {
	s, toks := newStore(t, "a")
	if err := s.SetPassword("un mot de passe"); err != nil {
		t.Fatal(err)
	}
	h := (&Server{Store: s}).Handler()
	do := func(method, path, tok, cookie string, body any) *httptest.ResponseRecorder {
		j, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(j))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"hosts", "graph", "timeline", "procs", "conns", "listeners", "proc"} {
		if w := do("GET", "/api/"+p, "", "x", nil); w.Code != 401 {
			t.Errorf("%s sans session : %d", p, w.Code)
		}
	}
	if w := do("POST", "/api/ingest", "bn_faux", "", batch("1", "m1")); w.Code != 401 {
		t.Errorf("faux jeton : %d", w.Code)
	}
	if w := do("POST", "/api/ingest", toks[0], "", batch("1", "m1")); w.Code != 204 {
		t.Errorf("réception : %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/ingest", toks[0], "", batch("2", "m2")); w.Code != 403 {
		t.Errorf("jeton d'une autre machine : %d", w.Code)
	}
	w := do("POST", "/api/login", "", "", map[string]string{"password": "un mot de passe"})
	if w.Code != 200 {
		t.Fatalf("connexion : %d", w.Code)
	}
	c := w.Result().Cookies()[0].Value
	if w := do("GET", "/api/hosts", "", c, nil); w.Code != 200 {
		t.Errorf("avec session : %d", w.Code)
	}
	do("POST", "/api/logout", "", c, nil)
	if w := do("GET", "/api/hosts", "", c, nil); w.Code != 401 {
		t.Errorf("après déconnexion : %d", w.Code)
	}
	for range 5 {
		do("POST", "/api/login", "", "", map[string]string{"password": "faux"})
	}
	if w := do("POST", "/api/login", "", "", map[string]string{"password": "un mot de passe"}); w.Code != 429 {
		t.Errorf("sixième essai : %d", w.Code)
	}
}
