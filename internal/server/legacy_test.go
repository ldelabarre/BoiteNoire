package server

import (
	"context"
	"testing"

	"boitenoire/internal/proto"
)

// What a French agent sent, or still sends, must be displayed in English.
func TestLegacyFrench(t *testing.T) {
	s, _ := newStore(t, "a")
	b := batch("1", "m")
	b.Host.Missing = []string{"échanges UDP émis", "fichiers ouverts"}
	b.Procs = []proto.Proc{{ID: 1, PID: 1, Start: t0, Cmd: "nginx", Unit: "conteneur 0123456789ab", Exec: true}}
	b.Conns = []proto.Conn{{ID: 1, Proto: "tcp", RAddr: "192.0.2.1", RPort: 22, Proc: 1, Start: t0, End: t0 + 1, Failed: true, Err: "délai dépassé"}}
	ingest(t, s, 1, b)
	ctx := context.Background()
	if h, err := s.Hosts(ctx); err != nil || len(h[0].Missing) != 2 || h[0].Missing[0] != "UDP traffic sent" || h[0].Missing[1] != "files opened" {
		t.Errorf("%+v %v", h, err)
	}
	f := Filter{From: t0, To: t0 + 60000, Limit: 10}
	if _, l, err := s.Conns(ctx, f); err != nil || len(l) != 1 || l[0].Err != "timed out" {
		t.Errorf("%+v %v", l, err)
	}
	f.Q = "container 0123"
	if n, l, err := s.Procs(ctx, f); err != nil || n != 1 || l[0].Unit != "container 0123456789ab" {
		t.Errorf("%d %+v %v", n, l, err)
	}
	if _, err := s.SaveDraft(portRule, "modèle local"); err != nil {
		t.Fatal(err)
	}
	if l := ruleList(t, s); l[0].Made != "local model" {
		t.Errorf("%+v", l[0])
	}
}
