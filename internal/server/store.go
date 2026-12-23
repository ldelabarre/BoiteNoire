// Package server receives the agents' batches, stores them in SQLite and serves
// the web interface.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"boitenoire/internal/proto"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// open marks what has not ended. A real value, rather than NULL, lets the
// indexes answer "still there after this date".
const open = int64(1) << 60

const schema = `
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hosts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL UNIQUE, token TEXT NOT NULL UNIQUE,
  machine TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', kernel TEXT NOT NULL DEFAULT '',
  cpus INTEGER NOT NULL DEFAULT 0, mem_kb INTEGER NOT NULL DEFAULT 0, boot INTEGER NOT NULL DEFAULT 0, agent TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL, first_seen INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0,
  epoch INTEGER NOT NULL DEFAULT 0, lost INTEGER NOT NULL DEFAULT 0, skew INTEGER NOT NULL DEFAULT 0, missing TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS addrs(host INTEGER, addr TEXT, first INTEGER NOT NULL, last INTEGER NOT NULL, PRIMARY KEY(host, addr)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS batches(host INTEGER, id TEXT, at INTEGER NOT NULL, PRIMARY KEY(host, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS procs(
  host INTEGER, id INTEGER, parent INTEGER NOT NULL, pid INTEGER NOT NULL, ppid INTEGER NOT NULL, user TEXT NOT NULL, login TEXT NOT NULL,
  comm TEXT NOT NULL, exe TEXT NOT NULL, cmd TEXT NOT NULL, unit TEXT NOT NULL, start INTEGER NOT NULL, stop INTEGER NOT NULL,
  exec INTEGER NOT NULL, code INTEGER NOT NULL, signal INTEGER NOT NULL, oom INTEGER NOT NULL, guess INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(host, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS procs_start ON procs(host, start);
CREATE INDEX IF NOT EXISTS procs_end ON procs(host, stop);
CREATE INDEX IF NOT EXISTS procs_parent ON procs(host, parent);
CREATE TABLE IF NOT EXISTS conns(
  host INTEGER, id INTEGER, proto TEXT NOT NULL, dir INTEGER NOT NULL, laddr TEXT NOT NULL, lport INTEGER NOT NULL, raddr TEXT NOT NULL, rport INTEGER NOT NULL,
  pid INTEGER NOT NULL, proc INTEGER NOT NULL, comm TEXT NOT NULL, start INTEGER NOT NULL, stop INTEGER NOT NULL,
  failed INTEGER NOT NULL, err TEXT NOT NULL, tx INTEGER NOT NULL, rx INTEGER NOT NULL, existing INTEGER NOT NULL, guess INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(host, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS conns_start ON conns(host, start);
CREATE INDEX IF NOT EXISTS conns_end ON conns(host, stop);
CREATE INDEX IF NOT EXISTS conns_proc ON conns(host, proc);
CREATE TABLE IF NOT EXISTS files(
  host INTEGER, id INTEGER, proc INTEGER NOT NULL, pid INTEGER NOT NULL, user TEXT NOT NULL, comm TEXT NOT NULL,
  op TEXT NOT NULL, path TEXT NOT NULL, old TEXT NOT NULL, start INTEGER NOT NULL, stop INTEGER NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY(host, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS files_start ON files(host, start);
CREATE INDEX IF NOT EXISTS files_proc ON files(host, proc);
CREATE TABLE IF NOT EXISTS flows(
  minute INTEGER, host INTEGER, dir INTEGER, proto TEXT, raddr TEXT, port INTEGER, comm TEXT,
  conns INTEGER NOT NULL, fails INTEGER NOT NULL, tx INTEGER NOT NULL, rx INTEGER NOT NULL,
  PRIMARY KEY(minute, host, dir, proto, raddr, port, comm)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS listeners(
  host INTEGER, proto TEXT, addr TEXT, port INTEGER, comm TEXT, pid INTEGER NOT NULL, proc INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
  PRIMARY KEY(host, proto, addr, port, comm)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS metrics(host INTEGER, ts INTEGER, cpu REAL NOT NULL, mem REAL NOT NULL, load REAL NOT NULL, PRIMARY KEY(host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sigma_rules(id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT NOT NULL UNIQUE, src TEXT NOT NULL, imported INTEGER NOT NULL, made TEXT NOT NULL DEFAULT '', edited TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS protections(
  id INTEGER PRIMARY KEY AUTOINCREMENT, host INTEGER NOT NULL, title TEXT NOT NULL, src TEXT NOT NULL, obj BLOB NOT NULL, made TEXT NOT NULL,
  proc INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, ended INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', blocked INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0, since INTEGER NOT NULL DEFAULT 0, last INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS protections_host ON protections(host);
CREATE TABLE IF NOT EXISTS names(
  addr TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', sure INTEGER NOT NULL DEFAULT 0,
  seen INTEGER NOT NULL, due INTEGER NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
`

type Store struct {
	w, r *sql.DB
	mu   sync.Mutex // a single writer

	rules ruleCache
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f := filepath.Join(dir, "boitenoire.db")
	dsn := "file:" + (&url.URL{Path: f}).EscapedPath() + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	w, err := sql.Open("sqlite", dsn+"&_pragma=auto_vacuum(INCREMENTAL)")
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	if _, err := w.Exec(schema); err != nil {
		w.Close()
		return nil, fmt.Errorf("%s: %w", f, err)
	}
	// Columns added since the first version of the database.
	for _, c := range []string{`hosts ADD COLUMN files`, `sigma_rules ADD COLUMN made`, `sigma_rules ADD COLUMN edited`,
		`hosts ADD COLUMN protect`, `procs ADD COLUMN real`, `procs ADD COLUMN bin`} {
		if _, err := w.Exec(`ALTER TABLE ` + c + ` TEXT NOT NULL DEFAULT ''`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			w.Close()
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	os.Chmod(f, 0o600)
	r, err := sql.Open("sqlite", dsn+"&_pragma=query_only(1)")
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)
	return &Store{w: w, r: r}, nil
}

func (s *Store) Close() { s.r.Close(); s.w.Close() }

func hash(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

// ---- machines and password ----

// AddHost registers a machine and returns its token, shown only once.
func (s *Store) AddHost(label string) (string, error) {
	if label = strings.TrimSpace(label); label == "" {
		return "", errors.New("empty machine name")
	}
	tok := "bn_" + rand.Text()
	_, err := s.w.Exec(`INSERT INTO hosts(label, token, created) VALUES(?,?,?)`, label, hash(tok), time.Now().UnixMilli())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return "", fmt.Errorf("machine %q already exists; 'agent token %s' issues it a new token", label, label)
	}
	return tok, err
}

// NewToken replaces the token of a machine; the old one stops working.
func (s *Store) NewToken(label string) (string, error) {
	tok := "bn_" + rand.Text()
	r, err := s.w.Exec(`UPDATE hosts SET token=?, machine='' WHERE label=?`, hash(tok), label)
	if err != nil {
		return "", err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return "", fmt.Errorf("unknown machine %q", label)
	}
	return tok, nil
}

// RemoveHost deletes a machine and everything it has sent.
func (s *Store) RemoveHost(label string) error {
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRow(`SELECT id FROM hosts WHERE label=?`, label).Scan(&id); err != nil {
		return fmt.Errorf("unknown machine %q", label)
	}
	for _, t := range []string{"addrs", "batches", "procs", "conns", "files", "flows", "listeners", "metrics", "protections"} {
		if _, err := tx.Exec(`DELETE FROM `+t+` WHERE host=?`, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM hosts WHERE id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM names WHERE addr NOT IN (SELECT raddr FROM conns UNION SELECT raddr FROM flows)`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetPassword(p string) error {
	if len(p) < 10 || len(p) > 72 {
		return errors.New("the password must be 10 to 72 characters long")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(p), 12)
	if err != nil {
		return err
	}
	_, err = s.w.Exec(`INSERT INTO meta VALUES('password',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, string(h))
	return err
}

func (s *Store) passwordHash() string {
	var h string
	s.r.QueryRow(`SELECT v FROM meta WHERE k='password'`).Scan(&h)
	return h
}

func (s *Store) HasPassword() bool { return s.passwordHash() != "" }

// ---- ingestion ----

var (
	errToken   = errors.New("unknown token")
	errMachine = errors.New("this token is already used by another machine; register this one with 'bn-server agent add'")
)

func (s *Store) hostByToken(tok string) (id int64, err error) {
	err = s.r.QueryRow(`SELECT id FROM hosts WHERE token=?`, hash(tok)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = errToken
	}
	return id, err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func endOf(t int64) int64 {
	if t == 0 {
		return open
	}
	return t
}

// Ingest applies a batch, exactly once. States are merged in such a way that
// the order of arrival does not matter; skew is how far ahead the agent is, in ms.
func (s *Store) Ingest(host int64, b *proto.Batch, skew int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var machine string
	var epoch, seen int64
	if err := tx.QueryRow(`SELECT machine, epoch, last_seen FROM hosts WHERE id=?`, host).Scan(&machine, &epoch, &seen); err != nil {
		return errToken
	}
	if machine != "" && machine != b.Host.MachineID {
		return errMachine
	}
	if r, err := tx.Exec(`INSERT OR IGNORE INTO batches VALUES(?,?,?)`, host, b.ID, time.Now().UnixMilli()); err != nil {
		return err
	} else if n, _ := r.RowsAffected(); n == 0 {
		return nil // already received: the acknowledgement was lost
	}

	if b.Epoch > epoch {
		// The agent has restarted. Whatever is still alive will be sent again, and reopened.
		for _, t := range []string{"procs", "conns"} {
			if _, err := tx.Exec(`UPDATE `+t+` SET stop=max(start,?), guess=1 WHERE host=? AND stop=?`, seen, host, open); err != nil {
				return err
			}
		}
		epoch = b.Epoch
	}
	h := &b.Host
	if _, err := tx.Exec(`UPDATE hosts SET machine=?, name=?, os=?, kernel=?, cpus=?, mem_kb=?, boot=?, agent=?, epoch=?, lost=lost+?, skew=?, missing=?, files=?, protect=?,
		first_seen=CASE first_seen WHEN 0 THEN ? ELSE min(first_seen,?) END, last_seen=max(last_seen,?) WHERE id=?`,
		h.MachineID, h.Name, h.OS, h.Kernel, h.CPUs, h.MemKB, h.Boot, h.Agent, epoch, int64(b.Lost), skew, strings.Join(h.Missing, "\n"), h.Files, h.Protect, b.SentAt, b.SentAt, b.SentAt, host); err != nil {
		return err
	}

	run := func(q string, n int, args func(i int) []any) error {
		if n == 0 {
			return nil
		}
		st, err := tx.Prepare(q)
		if err != nil {
			return err
		}
		defer st.Close()
		for i := range n {
			if _, err := st.Exec(args(i)...); err != nil {
				return err
			}
		}
		return nil
	}
	outside := map[string]bool{}
	for i := range b.Conns {
		outside[b.Conns[i].RAddr] = true
	}
	for i := range b.Flows {
		outside[b.Flows[i].RAddr] = true
	}
	maps.DeleteFunc(outside, func(a string, _ bool) bool { return !nameable(a) })
	named, now := slices.Collect(maps.Keys(outside)), time.Now().UnixMilli()
	// A real end wins over "open" and over an assumed end; an open state only
	// reopens an assumed end.
	merge := fmt.Sprintf(`stop=CASE
		WHEN guess=1 THEN excluded.stop
		WHEN excluded.stop=%[1]d THEN stop
		WHEN stop=%[1]d THEN excluded.stop
		ELSE min(stop, excluded.stop) END, guess=0`, open)
	if err := errors.Join(
		run(`INSERT INTO addrs VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET first=min(first,excluded.first), last=max(last,excluded.last)`,
			len(h.Addrs), func(i int) []any { return []any{host, h.Addrs[i], b.SentAt, b.SentAt} }),
		run(`INSERT INTO procs(host,id,parent,pid,ppid,user,login,comm,exe,cmd,unit,start,stop,exec,code,signal,oom,real,bin) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET user=excluded.user, comm=excluded.comm,
			login=coalesce(nullif(excluded.login,''),login), exe=coalesce(nullif(excluded.exe,''),exe),
			real=CASE excluded.exe WHEN '' THEN real ELSE excluded.real END, bin=CASE excluded.exe WHEN '' THEN bin ELSE excluded.bin END, cmd=coalesce(nullif(excluded.cmd,''),cmd), unit=coalesce(nullif(excluded.unit,''),unit),
			parent=CASE excluded.parent WHEN 0 THEN parent ELSE excluded.parent END,
			exec=max(exec,excluded.exec), code=max(code,excluded.code), signal=max(signal,excluded.signal), oom=max(oom,excluded.oom), `+merge,
			len(b.Procs), func(i int) []any {
				p := &b.Procs[i]
				return []any{host, p.ID, p.Parent, p.PID, p.PPID, p.User, p.Login, p.Comm, p.Exe, p.Cmd, p.Unit, p.Start, endOf(p.End), b2i(p.Exec), p.Code, p.Signal, b2i(p.OOM), p.Real, p.Bin}
			}),
		run(`INSERT INTO conns(host,id,proto,dir,laddr,lport,raddr,rport,pid,proc,comm,start,stop,failed,err,tx,rx,existing) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET pid=max(pid,excluded.pid), proc=max(proc,excluded.proc), comm=CASE excluded.comm WHEN '' THEN comm ELSE excluded.comm END,
			tx=max(tx,excluded.tx), rx=max(rx,excluded.rx), `+merge,
			len(b.Conns), func(i int) []any {
				c := &b.Conns[i]
				return []any{host, c.ID, c.Proto, b2i(c.In), c.LAddr, c.LPort, c.RAddr, c.RPort, c.PID, c.Proc, c.Comm, c.Start, endOf(c.End), b2i(c.Failed), c.Err, c.Tx, c.Rx, b2i(c.Existing)}
			}),
		run(`INSERT INTO files(host,id,proc,pid,user,comm,op,path,old,start,stop,count) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET start=min(start,excluded.start), stop=max(stop,excluded.stop), count=max(count,excluded.count)`,
			len(b.Files), func(i int) []any {
				f := &b.Files[i]
				return []any{host, f.ID, f.Proc, f.PID, f.User, f.Comm, f.Op, f.Path, f.Old, f.Start, f.End, f.Count}
			}),
		run(`INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET conns=conns+excluded.conns, fails=fails+excluded.fails, tx=tx+excluded.tx, rx=rx+excluded.rx`,
			len(b.Flows), func(i int) []any {
				f := &b.Flows[i]
				return []any{f.Minute, host, b2i(f.In), f.Proto, f.RAddr, f.Port, f.Comm, f.Conns, f.Fails, f.Tx, f.Rx}
			}),
		run(`INSERT INTO listeners VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET pid=excluded.pid, proc=excluded.proc, first=min(first,excluded.first), last=max(last,excluded.last)`,
			len(b.Listeners), func(i int) []any {
				l := &b.Listeners[i]
				return []any{host, l.Proto, l.Addr, l.Port, l.Comm, l.PID, l.Proc, l.Seen, l.Seen}
			}),
		run(wantName, len(named), func(i int) []any { return []any{named[i], now} }),
		run(`INSERT OR REPLACE INTO metrics VALUES(?,?,?,?,?)`,
			len(b.Metrics), func(i int) []any { m := &b.Metrics[i]; return []any{host, m.TS, m.CPU, m.MemPct, m.Load} }),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// Expire deletes what ended longer ago than keep, in small chunks so as not to
// block ingestion.
func (s *Store) Expire(ctx context.Context, keep time.Duration) error {
	cut := time.Now().Add(-keep).UnixMilli()
	var ids []int64
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM hosts`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	del := func(q string, args ...any) error {
		for ctx.Err() == nil {
			s.mu.Lock()
			r, err := s.w.ExecContext(ctx, q, args...)
			s.mu.Unlock()
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n < 5000 {
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return ctx.Err()
	}
	for _, h := range ids {
		for _, t := range []string{"procs", "conns"} {
			if err := del(`DELETE FROM `+t+` WHERE host=?1 AND id IN (SELECT id FROM `+t+` WHERE host=?1 AND stop<?2 LIMIT 5000)`, h, cut); err != nil {
				return err
			}
		}
		if err := del(`DELETE FROM files WHERE host=?1 AND id IN (SELECT id FROM files WHERE host=?1 AND start<?2 LIMIT 5000)`, h, cut); err != nil {
			return err
		}
		if err := del(`DELETE FROM metrics WHERE host=?1 AND ts IN (SELECT ts FROM metrics WHERE host=?1 AND ts<?2 LIMIT 5000)`, h, cut); err != nil {
			return err
		}
	}
	for q, c := range map[string]int64{
		`DELETE FROM flows WHERE minute<?`:                                               cut - 60000,
		`DELETE FROM listeners WHERE last<?`:                                             cut,
		`DELETE FROM addrs WHERE last<?`:                                                 cut,
		`DELETE FROM names WHERE seen<?`:                                                 cut,
		`DELETE FROM protections WHERE ended>0 AND ended<?1 OR expires>0 AND expires<?1`: cut,
		// An agent spools a few days of batches at most.
		`DELETE FROM batches WHERE at<?`: time.Now().Add(-30 * 24 * time.Hour).UnixMilli(),
	} {
		s.mu.Lock()
		_, err := s.w.ExecContext(ctx, q, c)
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.ExecContext(ctx, `PRAGMA incremental_vacuum(2000)`)
	return err
}
