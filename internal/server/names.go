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

// Noms DNS des adresses extérieures. La réception d'un lot inscrit ses adresses
// dans la table names ; ResolveNames les cherche en arrière-plan. Rien, ni la
// réception ni l'affichage, n'attend une réponse DNS.

// Name est le nom trouvé par une recherche inverse. Le propriétaire d'une
// adresse y met ce qu'il veut : Sure dit que le nom ramène bien à l'adresse.
type Name struct {
	Name string `json:"name"`
	Sure bool   `json:"sure"`
}

const (
	nameTTL     = 24 * time.Hour   // avant de vérifier à nouveau une adresse encore vue
	nameRetry   = 10 * time.Minute // après une panne, puis quatre fois plus à chaque essai
	nameTries   = 5
	nameTimeout = 10 * time.Second
	nameWorkers = 16
	nameBatch   = 64
)

// nameable écarte les adresses qui n'ont pas de nom à chercher.
func nameable(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Unmap().IsGlobalUnicast() // y compris les adresses privées
}

const wantName = `INSERT INTO names(addr, seen) VALUES(?,?) ON CONFLICT DO UPDATE SET seen=max(seen,excluded.seen)`

// fillNames inscrit, une seule fois, les adresses reçues avant que cette
// fonction existe.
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

// ResolveNames cherche les noms qui manquent, jusqu'à la fin de ctx.
func (s *Store) ResolveNames(ctx context.Context) {
	if err := s.fillNames(ctx); err != nil && ctx.Err() == nil {
		log.Printf("noms DNS : %v", err)
	}
	for {
		n, err := s.resolveSome(ctx, net.DefaultResolver)
		if err != nil && ctx.Err() == nil {
			log.Printf("noms DNS : %v", err)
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

// dns est la partie de net.Resolver utilisée ici.
type dns interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// resolveSome traite une série d'adresses et renvoie leur nombre. Une adresse
// déjà traitée n'y revient que si on l'a revue depuis, ou après une panne.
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
	if ctx.Err() != nil { // arrêt du serveur : ces échecs ne disent rien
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
		} else { // le nom déjà connu, s'il y en a un, reste
			_, err = tx.Exec(`UPDATE names SET tries=CASE WHEN tries+1>=?1 THEN 0 ELSE tries+1 END,
				due=CASE WHEN tries+1>=?1 THEN ?2 ELSE ?3+(?4<<(2*tries)) END WHERE addr=?5`, nameTries, settled, now.UnixMilli(), nameRetry.Milliseconds(), a)
		}
		if err != nil {
			return 0, err
		}
	}
	return len(l), tx.Commit()
}

// lookup renvoie un nom vide si l'adresse n'en a pas, une erreur si on n'a pas
// pu le savoir.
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
	slices.SortFunc(l, func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) }) // l'ordre des réponses varie
	for _, n := range l[:min(len(l), 4)] {
		back, _ := d.LookupNetIP(ctx, "ip", n)
		if slices.ContainsFunc(back, func(b netip.Addr) bool { return b.Unmap() == ip.Unmap() }) {
			return Name{strings.TrimSuffix(n, "."), true}, nil
		}
	}
	return Name{strings.TrimSuffix(l[0], "."), false}, nil
}

// names renvoie les noms connus parmi addrs.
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

// nameConns complète les connexions vers des adresses extérieures.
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
