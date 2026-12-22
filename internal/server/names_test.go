package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"

	"boitenoire/internal/proto"
)

type fakeDNS struct {
	ptr   map[string]string
	a     map[string]string
	down  bool
	mu    sync.Mutex
	asked []string
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	f.asked = append(f.asked, addr)
	f.mu.Unlock()
	if f.down {
		return nil, errors.New("timed out")
	}
	if n := f.ptr[addr]; n != "" {
		return []string{n}, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func (f *fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a := f.a[host]; a != "" {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func TestNames(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, "a", "b")
	ingest(t, s, 2, batch("0", "mb", "10.0.0.2"))
	const good, liar, none, tracked = "203.0.113.9", "198.51.100.7", "192.0.2.1", "10.0.0.2"
	b := batch("1", "ma", "10.0.0.1")
	for i, a := range []string{good, liar, none, tracked, "127.0.0.1", "ff02::fb", "fe80::1"} {
		b.Conns = append(b.Conns, proto.Conn{ID: int64(i + 1), Proto: "tcp", RAddr: a, RPort: 443, Start: t0})
		b.Flows = append(b.Flows, proto.Flow{Minute: t0, Proto: "tcp", RAddr: a, Port: 443, Conns: 1})
	}
	ingest(t, s, 1, b)

	step := func(d *fakeDNS, want int) {
		t.Helper()
		d.asked = nil
		if n, err := s.resolveSome(ctx, d); err != nil || n != want {
			t.Fatalf("%d addresses looked up %v, want %d; %v", n, d.asked, want, err)
		}
	}
	later := func() {
		t.Helper()
		if _, err := s.w.Exec(`UPDATE names SET due=due-?, seen=seen-?`, nameTTL.Milliseconds()+1000, nameTTL.Milliseconds()+1000); err != nil {
			t.Fatal(err)
		}
	}
	down := &fakeDNS{down: true}
	up := &fakeDNS{ptr: map[string]string{good: "web.example.org.", liar: "www.bank.example."},
		a: map[string]string{"web.example.org.": good, "www.bank.example.": "192.0.2.80"}}
	step(down, 3) // failure: neither the monitored address nor the local ones
	step(up, 0)   // no immediate retry
	later()
	step(up, 3)
	step(up, 0)

	f := Filter{From: t0, To: t0 + 60000, Limit: 10}
	_, l, err := s.Conns(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*Name{}
	for _, c := range l {
		got[c.RAddr] = c.Name
	}
	if n := got[good]; n == nil || *n != (Name{"web.example.org", true}) {
		t.Errorf("confirmed name: %+v", n)
	}
	if n := got[liar]; n == nil || *n != (Name{"www.bank.example", false}) {
		t.Errorf("name that does not resolve back to the address: %+v", n)
	}
	if got[none] != nil || got[tracked] != nil {
		t.Errorf("unexpected names: %v %v", got[none], got[tracked])
	}
	f.Q = "EXAMPLE.org"
	if n, l, err := s.Conns(ctx, f); err != nil || n != 1 || l[0].RAddr != good {
		t.Errorf("search by name: %d %v %v", n, l, err)
	}
	g, err := s.Graph(ctx, t0, t0+60000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range g {
		if n := e.DstName; (n != nil) != (e.DstIP == good || e.DstIP == liar) {
			t.Errorf("%s: %+v", e.DstIP, n)
		}
	}

	later()
	step(up, 0) // not seen again since: nothing is asked again
	b.ID = "2"
	ingest(t, s, 1, b)
	step(down, 3)
	if _, l, _ := s.Conns(ctx, f); len(l) != 1 || l[0].Name == nil {
		t.Error("a failure erased a known name")
	}

	if err := s.RemoveHost("a"); err != nil {
		t.Fatal(err)
	}
	var n int
	if s.r.QueryRow(`SELECT count(*) FROM names`).Scan(&n); n != 0 {
		t.Errorf("%d addresses remain after the machine that saw them", n)
	}
}

// Addresses received before the server upgrade are picked up, once.
func TestNamesOfOlderData(t *testing.T) {
	s, _ := newStore(t, "a")
	b := batch("1", "ma")
	b.Flows = []proto.Flow{{Minute: t0, Proto: "udp", RAddr: "203.0.113.9", Port: 53}, {Minute: t0, Proto: "udp", RAddr: "224.0.0.251", Port: 5353}}
	ingest(t, s, 1, b)
	count := func() (n int) { s.r.QueryRow(`SELECT count(*) FROM names`).Scan(&n); return }
	for _, want := range []int{1, 0} {
		if _, err := s.w.Exec(`DELETE FROM names`); err != nil {
			t.Fatal(err)
		}
		if err := s.fillNames(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := count(); n != want {
			t.Errorf("%d addresses picked up, want %d", n, want)
		}
	}
}
