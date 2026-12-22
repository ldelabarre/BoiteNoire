package server

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// DNS names of external addresses. Ingesting a batch records its addresses in
// the names table; ResolveNames looks them up in the background. Nothing, neither
// ingestion nor display, ever waits for a DNS reply.

// Name is the name found by a reverse lookup. The owner of an address can put
// anything there: Sure means that the name does resolve back to the address.
type Name struct {
	Name string `json:"name"`
	Sure bool   `json:"sure"`
}

const (
	nameTTL     = 24 * time.Hour   // before rechecking an address that is still seen
	nameRetry   = 10 * time.Minute // after a failure, then four times longer on each attempt
	nameTries   = 5
	nameTimeout = 10 * time.Second
	nameWorkers = 16
	nameBatch   = 64
)

// nameable rules out addresses that have no name to look up.
func nameable(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Unmap().IsGlobalUnicast() // including private addresses
}

const wantName = `INSERT INTO names(addr, seen) VALUES(?,?) ON CONFLICT DO UPDATE SET seen=max(seen,excluded.seen)`

// fillNames records, only once, the addresses received before this feature
// existed.
func (s *Store) fillNames(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if r, err := tx.Exec(`INSERT OR IGNORE INTO meta VALUES('names','1')`); err != nil {
		return err
	} else if n, _ := r.RowsAffected(); n == 0 {
		return nil
	}
	l, err := column(tx.QueryContext(ctx, `SELECT raddr FROM conns UNION SELECT raddr FROM flows`))
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	for _, a := range l {
		if nameable(a) {
			if _, err := tx.Exec(wantName, a, now); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func column(rows *sql.Rows, err error) (out []string, _ error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ResolveNames looks up missing names until ctx is done.
func (s *Store) ResolveNames(ctx context.Context) {
	if err := s.fillNames(ctx); err != nil && ctx.Err() == nil {
		log.Printf("DNS names: %v", err)
	}
	for {
		n, err := s.resolveSome(ctx, net.DefaultResolver)
		if err != nil && ctx.Err() == nil {
			log.Printf("DNS names: %v", err)
		}
		if n == nameBatch && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// dns is the part of net.Resolver used here.
type dns interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// resolveSome processes a series of addresses and returns their number. An address
// already processed comes back only if seen again since, or after a failure.
func (s *Store) resolveSome(ctx context.Context, d dns) (int, error) {
	now := time.Now()
	l, err := column(s.r.QueryContext(ctx, `SELECT addr FROM names WHERE due<=? AND (seen>=due OR tries>0)
		AND addr NOT IN (SELECT addr FROM addrs) ORDER BY tries, seen DESC LIMIT ?`, now.UnixMilli(), nameBatch))
	if err != nil || len(l) == 0 {
		return 0, err
	}
	names, errs := make([]Name, len(l)), make([]error, len(l))
	var wg sync.WaitGroup
	slots := make(chan struct{}, nameWorkers)
	for i, a := range l {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			c, cancel := context.WithTimeout(ctx, nameTimeout)
			defer cancel()
			names[i], errs[i] = lookup(c, d, a)
		})
	}
	wg.Wait()
	if ctx.Err() != nil { // server shutting down: these failures mean nothing
		return 0, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	settled := now.Add(nameTTL).UnixMilli()
	for i, a := range l {
		if errs[i] == nil {
			_, err = tx.Exec(`UPDATE names SET name=?, sure=?, tries=0, due=? WHERE addr=?`, names[i].Name, names[i].Sure, settled, a)
		} else { // the name already known, if any, is kept
			_, err = tx.Exec(`UPDATE names SET tries=CASE WHEN tries+1>=?1 THEN 0 ELSE tries+1 END,
				due=CASE WHEN tries+1>=?1 THEN ?2 ELSE ?3+(?4<<(2*tries)) END WHERE addr=?5`, nameTries, settled, now.UnixMilli(), nameRetry.Milliseconds(), a)
		}
		if err != nil {
			return 0, err
		}
	}
	return len(l), tx.Commit()
}

// lookup returns an empty name if the address has none, an error if we could not
// find out.
func lookup(ctx context.Context, d dns, addr string) (Name, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return Name{}, nil
	}
	l, err := d.LookupAddr(ctx, addr)
	if len(l) == 0 {
		var e *net.DNSError
		if err == nil || errors.As(err, &e) && e.IsNotFound {
			return Name{}, nil
		}
		return Name{}, err
	}
	slices.SortFunc(l, func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) }) // the order of the replies varies
	for _, n := range l[:min(len(l), 4)] {
		back, _ := d.LookupNetIP(ctx, "ip", n)
		if slices.ContainsFunc(back, func(b netip.Addr) bool { return b.Unmap() == ip.Unmap() }) {
			return Name{strings.TrimSuffix(n, "."), true}, nil
		}
	}
	return Name{strings.TrimSuffix(l[0], "."), false}, nil
}

// names returns the known names among addrs.
func (s *Store) names(ctx context.Context, addrs []string) (map[string]*Name, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	j, _ := json.Marshal(addrs)
	rows, err := s.r.QueryContext(ctx, `SELECT addr, name, sure FROM names WHERE name<>'' AND addr IN (SELECT value FROM json_each(?))`, string(j))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Name{}
	for rows.Next() {
		var a string
		n := &Name{}
		if err := rows.Scan(&a, &n.Name, &n.Sure); err != nil {
			return nil, err
		}
		out[a] = n
	}
	return out, rows.Err()
}

// nameConns fills in the connections to external addresses.
func (s *Store) nameConns(ctx context.Context, l []Conn) error {
	var addrs []string
	for i := range l {
		if l[i].Peer == 0 {
			addrs = append(addrs, l[i].RAddr)
		}
	}
	names, err := s.names(ctx, addrs)
	for i := range l {
		if l[i].Peer == 0 {
			l[i].Name = names[l[i].RAddr]
		}
	}
	return err
}
