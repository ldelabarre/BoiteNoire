package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"boitenoire/internal/protect"
	"boitenoire/internal/proto"
)

// invaded is a machine where www-data went from nginx to a dropped program.
func invaded(t *testing.T) (*Store, []string) {
	t.Helper()
	if err := protect.Compiler(); err != nil {
		t.Skip(err)
	}
	s, toks := newStore(t, "a", "b")
	b := batch("1", "m")
	b.Host.Protect = "on"
	b.Procs = []proto.Proc{
		{ID: 1, PID: 1, Exe: "/usr/sbin/nginx", Real: "/usr/sbin/nginx", Bin: "/usr/sbin/nginx", Cmd: "nginx", User: "www-data", Start: t0, Exec: true},
		{ID: 2, PID: 2, Parent: 1, Exe: "/bin/sh", Real: "/usr/bin/dash", Bin: "/usr/bin/dash", Cmd: "sh -c x", User: "www-data", Start: t0 + 1, Exec: true},
		{ID: 3, PID: 3, Parent: 2, Exe: "./evil", Real: "/tmp/.x/evil", Bin: "/tmp/.x/evil", Cmd: "./evil", User: "www-data", Start: t0 + 2, Exec: true},
		{ID: 4, PID: 4, Parent: 2, Exe: "./gone", Cmd: "./gone", User: "www-data", Start: t0 + 2, Exec: true},
		{ID: 5, PID: 5, Parent: 2, Exe: "/usr/bin/dash", Cmd: "sh", Start: t0 + 2},
	}
	b.Conns = []proto.Conn{
		{ID: 1, Proto: "tcp", RAddr: "::ffff:203.0.113.9", RPort: 4444, Proc: 2, Start: t0},
		{ID: 2, Proto: "tcp", In: true, LPort: 22, RAddr: "2001:db8::7", Proc: 1, Start: t0},
		{ID: 3, Proto: "udp", In: true, LPort: 53, RAddr: "10.0.0.7", Proc: 1, Start: t0},
	}
	b.Files = []proto.File{
		{ID: 1, Proc: 3, Op: "create", Path: "/etc/cron.d/x", Start: t0, End: t0, Count: 4},
		{ID: 2, Proc: 3, Op: "delete", Path: "/var/log/x", Start: t0, End: t0, Count: 1},
		{ID: 3, Proc: 3, Op: "read", Path: "…/deep", Start: t0, End: t0, Count: 1},
	}
	ingest(t, s, 1, b)
	b2 := batch("2", "m2")
	b2.Host.Protect = "off"
	ingest(t, s, 2, b2)
	return s, toks
}

const evilCode = `BLOCK_EXEC(program) { return path_is(program, "/tmp/.x/evil") ? DENY : ALLOW; }`

func answerCode(code string) string {
	b, _ := json.Marshal(protectProposal{Title: "Evil\nprogram \\", Explanation: "Because */ \\ of this.", Code: code})
	return string(b)
}

func TestThreats(t *testing.T) {
	s, _ := invaded(t)
	for _, c := range []struct {
		o    Origin
		code string // blocks the event; empty: no protection possible
	}{
		{Origin{Host: 1, Proc: 2}, `BLOCK_EXEC(p) { return path_is(p, "/usr/bin/dash") && current_is("/usr/sbin/nginx"); }`},
		{Origin{Host: 1, Proc: 3}, evilCode},
		{Origin{Host: 1, Proc: 4}, `BLOCK_EXEC(p) { return name_is(p, "gone"); }`},
		{Origin{Host: 1, Proc: 5}, ""},
		{Origin{Host: 1, Proc: 9}, ""},
		{Origin{Host: 1, Proc: 2, Conn: 1}, `BLOCK_CONNECT(r) { return remote_is(r, IP4(203,0,113,9)); }`},
		{Origin{Host: 1, Proc: 1, Conn: 2}, `BLOCK_ACCEPT(r) { return remote_is(r, IP6(0x2001, 0xDB8, 0x0, 0x0, 0x0, 0x0, 0x0, 0x7)); }`},
		{Origin{Host: 1, Proc: 1, Conn: 3}, ""},
		{Origin{Host: 1, Proc: 3, File: 1}, `BLOCK_OPEN(f) { return path_under(f, "/etc/cron.d/") && for_writing(f); }`},
		{Origin{Host: 1, Proc: 3, File: 2}, ""},
		{Origin{Host: 1, Proc: 3, File: 3}, ""},
	} {
		th, err := s.threat(context.Background(), c.o)
		if c.code == "" {
			if !errors.As(err, new(errNoLine)) {
				t.Errorf("%+v: %v", c.o, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%+v: %v", c.o, err)
			continue
		}
		if !th.aims(c.code) || th.aims(strings.Replace(c.code, "return ", "return uid() == 0 && ", 1)) != (th.block == "BLOCK_ACCEPT") {
			t.Errorf("%+v: %s %q", c.o, th.block, th.target)
		}
		if _, err := protect.Compile(context.Background(), c.code); err != nil {
			t.Errorf("%s: %v", c.code, err)
		}
	}
}

func TestProtectDraft(t *testing.T) {
	s, _ := invaded(t)
	th, err := s.threat(context.Background(), Origin{Host: 1, Proc: 3})
	if err != nil {
		t.Fatal(err)
	}
	ai, asked := fakeLLM(t, answerCode("```c\n"+evilCode+"\n```"))
	src, err := ai.Protect(context.Background(), th)
	if err != nil || len(*asked) != 1 || protectTitle(src) != "Evil program /" || !strings.HasSuffix(src, "\n"+evilCode+"\n") {
		t.Errorf("%d questions, %v\n%s", len(*asked), err, src)
	}
	// The error of the compiler goes back to the model, once.
	for _, bad := range []string{`BLOCK_EXEC(p) { return missing; }`, `BLOCK_EXEC(p) { return name_is(p, "other"); }`} {
		ai, asked = fakeLLM(t, answerCode(bad), answerCode(evilCode))
		if src, err = ai.Protect(context.Background(), th); err != nil || !strings.Contains(src, evilCode) || len(*asked) != 2 {
			t.Errorf("%s: %v\n%s", bad, err, src)
		}
		ai, asked = fakeLLM(t, answerCode(bad))
		if src, err = ai.Protect(context.Background(), th); err != nil || !strings.Contains(src, bad) || len(*asked) != 2 {
			t.Errorf("%s: %v\n%s", bad, err, src)
		}
	}
	if !strings.Contains((*asked)[0], "/usr/bin/dash") || !strings.Contains((*asked)[1], "does not block") {
		t.Error("the model lacks something")
	}
}

func TestProtectionLife(t *testing.T) {
	s, _ := invaded(t)
	ctx, o := context.Background(), Origin{Host: 1, Proc: 3}
	c, err := s.CheckProtection(ctx, "// x\n"+evilCode, o, t0-1, t0+1000)
	if err != nil || c.Error != "" || !c.Match || !slices.Equal(c.Blocks, []string{"program launches"}) || len(c.Uses) != 1 || c.Uses[0].Launches != 1 {
		t.Errorf("%+v, %v", c, err)
	}
	if c, err = s.CheckProtection(ctx, `BLOCK_OPEN(f) { return path_under(f, "/etc/"); }`, o, t0-1, t0+1000); err != nil || c.Match || c.Uses[0].Accesses != 4 {
		t.Errorf("%+v, %v", c, err)
	}
	if c, err = s.CheckProtection(ctx, "nothing", o, t0-1, t0+1000); err != nil || c.Error == "" {
		t.Errorf("%+v, %v", c, err)
	}

	for _, bad := range []Origin{{Host: 2}, {Host: 7}} {
		if _, err := s.AddProtection(ctx, bad, evilCode, "m", 0); !errors.As(err, new(errDraft)) {
			t.Errorf("machine %d: %v", bad.Host, err)
		}
	}
	id, err := s.AddProtection(ctx, o, "// Evil\n"+evilCode, "m", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(known ...proto.Protection) []proto.ProtectOrder {
		t.Helper()
		out, err := s.ExchangeProtections(ctx, 1, &proto.ProtectReport{MachineID: "m", Known: known})
		if err != nil {
			t.Fatal(err)
		}
		return out.Wanted
	}
	is := func(state string, blocked int64) {
		t.Helper()
		l, err := s.Protections(ctx, 1)
		if err != nil || len(l) != 1 || l[0].State != state || l[0].Blocked != blocked || l[0].Title != "Evil" {
			t.Errorf("want %s %d: %+v, %v", state, blocked, l, err)
		}
	}
	is("waiting", 0)
	w := exchange()
	if len(w) != 1 || w[0].ID != id || w[0].Left <= 0 || w[0].Left > 3600000 {
		t.Fatalf("%+v", w)
	}
	if _, err := protect.Check(w[0].Object); err != nil {
		t.Error(err)
	}
	if w = exchange(proto.Protection{ID: id, Error: "no"}); len(w) != 1 || w[0].Object != nil {
		t.Errorf("sent again: %+v", w)
	}
	is("error", 0)
	exchange(proto.Protection{ID: id, Since: 1, Blocked: 3, Last: 5})
	is("active", 3)
	exchange(proto.Protection{ID: id, Since: 1, Blocked: 4, Last: 6})
	exchange(proto.Protection{ID: id, Since: 2, Blocked: 4, Last: 7}) // the agent has restarted
	is("active", 8)
	if err := s.EndProtection(id); err != nil {
		t.Fatal(err)
	}
	is("removing", 8)
	if w = exchange(proto.Protection{ID: id, Since: 2, Blocked: 4}); len(w) != 0 {
		t.Errorf("still wanted: %+v", w)
	}
	exchange()
	is("removed", 8)

	if id, err = s.AddProtection(ctx, o, evilCode, "m", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if w = exchange(); len(w) != 0 {
		t.Errorf("expired but wanted: %+v", w)
	}
	if l, _ := s.Protections(ctx, 1); l[0].ID != id || l[0].State != "expired" {
		t.Errorf("%+v", l)
	}
	if err := s.RemoveHost("a"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Protections(ctx, 1); len(l) != 0 {
		t.Error("protections survive their machine")
	}
}

func TestProtectHTTP(t *testing.T) {
	s, toks := invaded(t)
	ai, _ := fakeLLM(t, answerCode(evilCode))
	h := (&Server{Store: s, AI: ai}).Handler()
	do := func(method, path, tok, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// Neither a stranger nor an agent can touch the protections.
	for _, tok := range []string{"", toks[0]} {
		if c := do("GET", "/api/protections?host=1", tok, ""); c != 401 {
			t.Errorf("list: %d", c)
		}
		for _, p := range []string{"draft", "check", "apply", "remove"} {
			if c := do("POST", "/api/protect/"+p, tok, "{}"); c != 401 {
				t.Errorf("%s: %d", p, c)
			}
		}
	}
	const agent = "/api/agent/protections"
	for _, c := range []struct {
		tok, body string
		want      int
	}{
		{"", `{"v":1,"machine_id":"m"}`, http.StatusUnauthorized},
		{toks[0], `{"v":1,"machine_id":"m"}`, http.StatusOK},
		{toks[0], `{"v":1,"machine_id":"m2"}`, http.StatusForbidden},
		{toks[0], `{"v":9,"machine_id":"m"}`, http.StatusBadRequest},
	} {
		if got := do("POST", agent, c.tok, c.body); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
	tok, err := s.AddHost("new")
	if err != nil {
		t.Fatal(err)
	}
	if c := do("POST", agent, tok, `{"v":1,"machine_id":"m3"}`); c != http.StatusConflict {
		t.Errorf("before the first batch: %d", c)
	}
}
