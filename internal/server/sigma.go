package server

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"boitenoire/internal/sigma"
)

// SigmaRule is an imported rule.
type SigmaRule struct {
	ID       int64  `json:"id"`
	Imported int64  `json:"imported"`
	Made     string `json:"made,omitempty"`   // created here, with this model; empty: imported
	Edited   string `json:"edited,omitempty"` // date of the last edit made here, in ms; empty: none
	*sigma.Rule
}

// ruleCache avoids reading all the rules again on every display.
type ruleCache struct {
	sync.Mutex
	list []SigmaRule // nil: to be reloaded; never modified once published
}

func (s *Store) SigmaRules(ctx context.Context) ([]SigmaRule, error) {
	c := &s.rules
	c.Lock()
	defer c.Unlock()
	if c.list != nil {
		return c.list, nil
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, src, imported, made, edited FROM sigma_rules`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SigmaRule{}
	for rows.Next() {
		var r SigmaRule
		var src []byte
		if err := rows.Scan(&r.ID, &src, &r.Imported, &r.Made, &r.Edited); err != nil {
			return nil, err
		}
		if r.Rule, err = sigma.Parse(src); err != nil { // accepted by another version
			log.Printf("Sigma rule %d skipped: %v", r.ID, err)
			continue
		}
		r.Made = english(r.Made)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b SigmaRule) int { return strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)) })
	c.list = out
	return out, nil
}

func (s *Store) SigmaSource(ctx context.Context, id int64) (src string, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT src FROM sigma_rules WHERE id=?`, id).Scan(&src)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return src, err
}

type ImportError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// ImportReport gives the outcome of an import.
type ImportReport struct {
	Added     int           `json:"added"`
	Updated   int           `json:"updated"`
	Unchanged int           `json:"unchanged"`
	Kept      int           `json:"kept"`     // edited here, left as they are
	Unusable  int           `json:"unusable"` // imported, but not applicable to the collected data
	Other     int           `json:"other"`    // for another system, skipped
	Failed    int           `json:"failed"`
	Errors    []ImportError `json:"errors"` // the first ones
}

func (r *ImportReport) fail(file string, err error) {
	if r.Failed++; len(r.Errors) < 50 {
		r.Errors = append(r.Errors, ImportError{file, err.Error()})
	}
}

type ruleFile struct {
	name string
	src  []byte
}

// ImportSigma adds the rules in these files. A rule already known, with the
// same identifier, is replaced, unless it was imported and then edited here:
// updating a publisher's rules must not undo that work.
func (s *Store) ImportSigma(files []ruleFile, rep *ImportReport) error {
	type item struct{ uid, src string }
	var items []item
	for _, f := range files {
		docs, err := sigma.Split(f.src)
		if err != nil {
			rep.fail(f.name, err)
			continue
		}
		if len(docs) == 0 {
			rep.fail(f.name, errors.New("empty file"))
		}
		for _, d := range docs {
			r, err := sigma.Parse(d)
			if errors.Is(err, sigma.ErrOther) {
				rep.Other++
				continue
			}
			if err != nil {
				rep.fail(f.name, err)
				continue
			}
			if r.Support == sigma.None {
				rep.Unusable++
			}
			items = append(items, item{r.UID, string(d)})
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, it := range items {
		var old, made, edited string
		err := tx.QueryRow(`SELECT src, made, edited FROM sigma_rules WHERE uid=?`, it.uid).Scan(&old, &made, &edited)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			rep.Added++
		case err != nil:
			return err
		case old == it.src:
			rep.Unchanged++
			continue
		case made == "" && edited != "":
			rep.Kept++
			continue
		default:
			rep.Updated++
		}
		if _, err := tx.Exec(`INSERT INTO sigma_rules(uid, src, imported) VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET src=excluded.src, imported=excluded.imported, edited=''`,
			it.uid, it.src, time.Now().UnixMilli()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.forgetRules()
	return nil
}

func (s *Store) forgetRules() {
	s.rules.Lock()
	s.rules.list = nil
	s.rules.Unlock()
}

func (s *Store) DeleteSigma(ids []int64) error {
	j, _ := json.Marshal(ids)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Exec(`DELETE FROM sigma_rules WHERE id IN (SELECT value FROM json_each(?))`, string(j)); err != nil {
		return err
	}
	s.forgetRules()
	return nil
}

// ---- running rules ----

// hitMax caps the events returned per rule; the total itself is exact.
const hitMax = 100

type SigmaHit struct {
	Rule  int64  `json:"rule"`
	Total int64  `json:"total"`
	Procs []Proc `json:"procs,omitempty"` // the most recent ones
	Conns []Conn `json:"conns,omitempty"`
	Files []File `json:"files,omitempty"`

	skip *Origin // event not to be counted
}

func (h *SigmaHit) proc(p Proc) {
	if h.skip != nil && h.skip.Proc == p.ID {
		return
	}
	if h.Total++; len(h.Procs) < hitMax {
		h.Procs = append(h.Procs, p)
	}
}

func (h *SigmaHit) conn(c Conn) {
	if h.skip != nil && h.skip.Conn == c.ID {
		return
	}
	if h.Total++; len(h.Conns) < hitMax {
		h.Conns = append(h.Conns, c)
	}
}

type SigmaRun struct {
	Host  int64       `json:"host"`
	From  int64       `json:"from"`
	To    int64       `json:"to"`
	Rules int         `json:"rules"` // run
	Procs int64       `json:"procs"` // examined
	Conns int64       `json:"conns"`
	Files int64       `json:"files"`
	Hits  []*SigmaHit `json:"hits"`
}

// RunSigma evaluates rules against the programs and connections present on a
// machine during the time range, and against its file accesses.
func (s *Store) RunSigma(ctx context.Context, host, from, to int64, ids []int64) (*SigmaRun, error) {
	all, err := s.SigmaRules(ctx)
	if err != nil {
		return nil, err
	}
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	all = slices.DeleteFunc(slices.Clone(all), func(r SigmaRule) bool { return !want[r.ID] })
	return s.runSigma(ctx, host, from, to, all, nil)
}

// runSigma leaves out the origin event, if given.
func (s *Store) runSigma(ctx context.Context, host, from, to int64, rules []SigmaRule, origin *Origin) (*SigmaRun, error) {
	run := &SigmaRun{Host: host, From: from, To: to, Hits: []*SigmaHit{}}
	by := map[sigma.Kind][]SigmaRule{}
	hits := map[int64]*SigmaHit{}
	for _, r := range rules {
		if r.Support != sigma.None {
			by[r.Kind] = append(by[r.Kind], r)
			hits[r.ID] = &SigmaHit{Rule: r.ID, skip: origin}
			run.Rules++
		}
	}
	// A fork has launched nothing: it carries its parent's command.
	f := Filter{Host: host, From: from, To: to}
	w, a := f.where()
	cols := "p." + strings.ReplaceAll(procCols, ",", ",p.")
	if len(by[sigma.Process])+len(by[sigma.Execve]) > 0 {
		rows, err := s.r.QueryContext(ctx, `SELECT `+cols+`, q.pid, q.exe, q.cmd, q.user
			FROM (SELECT * FROM procs `+w+` AND exec=1) p LEFT JOIN procs q ON q.host=p.host AND q.id=p.parent ORDER BY p.start DESC`, a...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var p Proc
			var pid sql.NullInt64
			var exe, cmd, user sql.NullString
			if err := rows.Scan(append(p.dest(), &pid, &exe, &cmd, &user)...); err != nil {
				return nil, err
			}
			p.fix()
			run.Procs++
			e := &sigma.Proc{Image: p.Exe, Command: p.Cmd, User: p.User, PID: p.PID}
			if pid.Valid {
				e.Parent = &sigma.Proc{Image: exe.String, Command: cmd.String, User: user.String, PID: pid.Int64}
			}
			test := func(rules []SigmaRule, ev *sigma.Event) {
				for _, r := range rules {
					if r.Match(ev) {
						hits[r.ID].proc(p)
					}
				}
			}
			if l := by[sigma.Process]; len(l) > 0 {
				test(l, sigma.ProcessEvent(e))
			}
			if l := by[sigma.Execve]; len(l) > 0 {
				test(l, sigma.ExecveEvent(e))
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if l := by[sigma.Network]; len(l) > 0 {
		res, err := s.resolver(ctx, from, to)
		if err != nil {
			return nil, err
		}
		rows, err := s.r.QueryContext(ctx, `SELECT `+"c."+strings.ReplaceAll(connCols, ",", ",c.")+`, q.exe, q.user
			FROM (SELECT * FROM conns `+w+`) c LEFT JOIN procs q ON q.host=c.host AND q.id=c.proc ORDER BY c.start DESC`, a...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var c Conn
			var exe, user sql.NullString
			if err := rows.Scan(append(c.dest(), &exe, &user)...); err != nil {
				return nil, err
			}
			c.fix(res)
			run.Conns++
			ev := connEvent(&c, exe.String, user.String)
			for _, r := range l {
				if r.Match(ev) {
					hits[r.ID].conn(c)
				}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(by[sigma.Files])+len(by[sigma.Path]) > 0 {
		w, a := f.whereFiles()
		rows, err := s.r.QueryContext(ctx, `SELECT `+"f."+strings.ReplaceAll(fileCols, ",", ",f.")+`, q.exe, q.cmd
			FROM (SELECT * FROM files `+w+`) f LEFT JOIN procs q ON q.host=f.host AND q.id=f.proc ORDER BY f.start DESC`, a...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var f File
			var exe, cmd sql.NullString
			if err := rows.Scan(append(f.dest(), &exe, &cmd)...); err != nil {
				return nil, err
			}
			run.Files++
			e := &sigma.File{Proc: sigma.Proc{Image: exe.String, Command: cmd.String, User: f.User, PID: f.PID}, Op: f.Op, Path: f.Path, Old: f.Old}
			test := func(r *SigmaRule, evs ...*sigma.Event) {
				if slices.ContainsFunc(evs, r.Match) {
					h := hits[r.ID]
					if h.Total++; len(h.Files) < hitMax {
						h.Files = append(h.Files, f)
					}
				}
			}
			if l := by[sigma.Files]; len(l) > 0 {
				ev := sigma.FileEvent(e)
				for i := range l {
					if slices.Contains(l[i].Ops, f.Op) {
						test(&l[i], ev)
					}
				}
			}
			if l := by[sigma.Path]; len(l) > 0 {
				evs := sigma.PathEvents(e)
				for i := range l {
					test(&l[i], evs...)
				}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for _, h := range hits {
		if err := s.nameConns(ctx, h.Conns); err != nil {
			return nil, err
		}
		if h.Total > 0 {
			run.Hits = append(run.Hits, h)
		}
	}
	slices.SortFunc(run.Hits, func(a, b *SigmaHit) int { return cmpOr(b.Total-a.Total, a.Rule-b.Rule) })
	return run, nil
}

func connEvent(c *Conn, exe, user string) *sigma.Event {
	e := &sigma.Conn{Proc: sigma.Proc{Image: exe, User: user, PID: c.PID}, Protocol: c.Proto, Initiated: !c.In,
		SrcIP: c.LAddr, SrcPort: c.LPort, DstIP: c.RAddr, DstPort: c.RPort}
	if c.In {
		e.SrcIP, e.SrcPort, e.DstIP, e.DstPort = c.RAddr, c.RPort, c.LAddr, c.LPort
	}
	return sigma.NetworkEvent(e)
}

// ---- HTTP ----

const (
	importMax = 64 << 20  // upload
	ruleMax   = 1 << 20   // one rule file
	unzipMax  = 128 << 20 // rules of an archive, uncompressed
	runMax    = 10 * time.Minute
)

func (s *Server) sigmaRoutes(m *http.ServeMux, get func(string, func(*http.Request, *query) (any, error))) {
	st := s.Store
	get("/api/sigma/rules", func(r *http.Request, q *query) (any, error) { return st.SigmaRules(r.Context()) })
	get("/api/sigma/source", func(r *http.Request, q *query) (any, error) {
		id := q.int("id", 0)
		if q.err != nil {
			return nil, nil
		}
		src, err := st.SigmaSource(r.Context(), id)
		if src == "" {
			return nil, err
		}
		return map[string]string{"source": src}, err
	})
	post := func(p string, f http.HandlerFunc) {
		m.HandleFunc("POST "+p, func(w http.ResponseWriter, r *http.Request) {
			if !s.authed(r) {
				fail(w, http.StatusUnauthorized, "login required")
				return
			}
			f(w, r)
		})
	}
	oops := func(w http.ResponseWriter, r *http.Request, err error) {
		if r.Context().Err() == nil {
			log.Printf("%s: %v", r.URL.Path, err)
			fail(w, http.StatusInternalServerError, "server error, see the server log")
		}
	}
	post("/api/sigma/import", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, importMax)
		rep := &ImportReport{Errors: []ImportError{}}
		files, err := readRules(r, rep)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := st.ImportSigma(files, rep); err != nil {
			oops(w, r, err)
			return
		}
		reply(w, rep)
	})
	post("/api/sigma/delete", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ IDs []int64 }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil {
			fail(w, http.StatusBadRequest, "unreadable request")
			return
		}
		if err := st.DeleteSigma(in.IDs); err != nil {
			oops(w, r, err)
			return
		}
		reply(w, map[string]bool{"ok": true})
	})
	post("/api/sigma/run", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Host, From, To int64
			IDs            []int64
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil || in.Host <= 0 || in.From >= in.To || len(in.IDs) == 0 {
			fail(w, http.StatusBadRequest, "unreadable request")
			return
		}
		if !s.running.TryLock() {
			fail(w, http.StatusConflict, "another run is in progress, try again when it has finished")
			return
		}
		defer s.running.Unlock()
		// Reads too: when their deadline passes, it would cancel the request.
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(runMax + time.Minute))
		rc.SetWriteDeadline(time.Now().Add(runMax + time.Minute))
		ctx, cancel := context.WithTimeout(r.Context(), runMax)
		defer cancel()
		run, err := st.RunSigma(ctx, in.Host, in.From, in.To, in.IDs)
		switch {
		case ctx.Err() == context.DeadlineExceeded:
			fail(w, http.StatusServiceUnavailable, "too much data for a single run: choose a shorter time range")
		case err != nil:
			oops(w, r, err)
		default:
			reply(w, run)
		}
	})
	s.draftRoutes(get, post, oops)
	s.protectRoutes(get, post, oops)
}

// readRules reads the uploaded files: YAML rules, or ZIP archives containing
// them.
func readRules(r *http.Request, rep *ImportReport) ([]ruleFile, error) {
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return nil, fmt.Errorf("upload too large: %d MB maximum", importMax>>20)
		}
		return nil, errors.New("unreadable upload")
	}
	defer r.MultipartForm.RemoveAll()
	var out []ruleFile
	for _, h := range r.MultipartForm.File["file"] {
		f, err := h.Open()
		if err != nil {
			return nil, errors.New("unreadable upload")
		}
		out, err = readFile(out, f, h, rep)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	if len(out) == 0 && rep.Failed == 0 {
		return nil, errors.New("no rules: choose .yml files or a .zip archive containing them")
	}
	return out, nil
}

func readFile(out []ruleFile, f multipart.File, h *multipart.FileHeader, rep *ImportReport) ([]ruleFile, error) {
	read := func(name string, size int64, r io.Reader) {
		if size > ruleMax {
			rep.fail(name, errors.New("too large for a rule"))
			return
		}
		b, err := io.ReadAll(io.LimitReader(r, ruleMax+1))
		if err != nil || len(b) > ruleMax {
			rep.fail(name, errors.New("unreadable"))
			return
		}
		out = append(out, ruleFile{name, bytes.TrimPrefix(b, []byte("\ufeff"))})
	}
	magic := make([]byte, 4)
	f.ReadAt(magic, 0)
	if !bytes.HasPrefix(magic, []byte("PK")) {
		read(h.Filename, h.Size, f)
		return out, nil
	}
	z, err := zip.NewReader(f, h.Size)
	if err != nil {
		rep.fail(h.Filename, errors.New("unreadable ZIP archive"))
		return out, nil
	}
	total := int64(0)
	for _, e := range z.File {
		if x := strings.ToLower(path.Ext(e.Name)); x != ".yml" && x != ".yaml" || strings.HasPrefix(path.Base(e.Name), ".") {
			continue
		}
		if total += min(int64(e.UncompressedSize64), ruleMax); total > unzipMax {
			return nil, errors.New("archive too large once uncompressed")
		}
		r, err := e.Open()
		if err != nil {
			rep.fail(e.Name, errors.New("unreadable"))
			continue
		}
		read(e.Name, int64(min(e.UncompressedSize64, 1<<40)), r)
		r.Close()
	}
	return out, nil
}
