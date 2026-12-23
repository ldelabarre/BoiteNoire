package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type Host struct {
	ID        int64    `json:"id"`
	Label     string   `json:"label"`
	Name      string   `json:"name"`
	OS        string   `json:"os"`
	Kernel    string   `json:"kernel"`
	CPUs      int      `json:"cpus"`
	MemKB     int64    `json:"memKB"`
	Boot      int64    `json:"boot"`
	Agent     string   `json:"agent"`
	FirstSeen int64    `json:"firstSeen"`
	LastSeen  int64    `json:"lastSeen"`
	Lost      int64    `json:"lost"`
	Skew      int64    `json:"skew"`
	Missing   []string `json:"missing"`
	Files     string   `json:"files"`   // off, writes, all; empty: agent older than file collection
	Protect   string   `json:"protect"` // on, off, none; empty: agent older than protections
	Addrs     []string `json:"addrs"`
}

func (s *Store) Hosts(ctx context.Context) ([]Host, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,label,name,os,kernel,cpus,mem_kb,boot,agent,first_seen,last_seen,lost,skew,missing,files,protect,
		(SELECT group_concat(addr,' ') FROM addrs WHERE host=hosts.id AND last>=last_seen-180000) FROM hosts ORDER BY label`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Host{}
	for rows.Next() {
		var h Host
		var a sql.NullString
		var miss string
		if err := rows.Scan(&h.ID, &h.Label, &h.Name, &h.OS, &h.Kernel, &h.CPUs, &h.MemKB, &h.Boot, &h.Agent, &h.FirstSeen, &h.LastSeen, &h.Lost, &h.Skew, &miss, &h.Files, &h.Protect, &a); err != nil {
			return nil, err
		}
		h.Addrs = strings.Fields(a.String)
		if miss != "" {
			h.Missing = strings.Split(miss, "\n")
			for i, m := range h.Missing {
				h.Missing[i] = english(m)
			}
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// resolver finds the machine behind an address, for a time range: an address
// can move from one machine to another (DHCP).
type resolver struct{ owners map[string][]int64 }

func (s *Store) resolver(ctx context.Context, from, to int64) (*resolver, error) {
	// Addresses are sampled once a minute: allow a margin of two samples.
	rows, err := s.r.QueryContext(ctx, `SELECT addr, host FROM addrs WHERE first<=? AND last>=?`, to+120000, from-120000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	r := &resolver{map[string][]int64{}}
	for rows.Next() {
		var a string
		var h int64
		if err := rows.Scan(&a, &h); err != nil {
			return nil, err
		}
		r.owners[a] = append(r.owners[a], h)
	}
	return r, rows.Err()
}

// host returns the machine that holds addr, as seen from from; 0 if none, or if
// several hold it (Docker's 172.17.0.x addresses exist everywhere).
func (r *resolver) host(from int64, addr string) int64 {
	if a, err := netip.ParseAddr(addr); err == nil && a.IsLoopback() {
		return from
	}
	o := r.owners[addr]
	if slices.Contains(o, from) {
		return from
	}
	if len(o) == 1 {
		return o[0]
	}
	return 0
}

func (r *resolver) addrs(host int64) (out []string) {
	for a, o := range r.owners {
		if len(o) == 1 && o[0] == host {
			out = append(out, a)
		}
	}
	return out
}

type Port struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	Comm  string `json:"comm"` // serving program, or else the calling one
	Conns int64  `json:"conns"`
	Fails int64  `json:"fails"`
	Bytes int64  `json:"bytes"`
}

// Edge goes from the side that opens the connection to the side that receives
// it. Each end is a machine (Src, Dst) or an external address (…IP).
type Edge struct {
	Src     int64  `json:"src,omitempty"`
	SrcIP   string `json:"srcIP,omitempty"`
	Dst     int64  `json:"dst,omitempty"`
	DstIP   string `json:"dstIP,omitempty"`
	SrcName *Name  `json:"srcName,omitempty"`
	DstName *Name  `json:"dstName,omitempty"`
	Conns   int64  `json:"conns"`
	Fails   int64  `json:"fails"`
	Out     int64  `json:"out"`  // bytes from Src to Dst
	Back    int64  `json:"back"` // bytes from Dst to Src
	Ports   []Port `json:"ports"`
}

func (s *Store) Graph(ctx context.Context, from, to int64) ([]*Edge, error) {
	res, err := s.resolver(ctx, from, to)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT host,dir,proto,raddr,port,comm,sum(conns),sum(fails),sum(tx),sum(rx) FROM flows
		WHERE minute>=? AND minute<=? GROUP BY host,dir,proto,raddr,port,comm`, from-from%60000, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct {
		src, dst     int64
		srcIP, dstIP string
	}
	type portKey struct {
		proto string
		port  int
	}
	type view struct { // what one of the two ends saw
		e     Edge
		ports map[portKey]*Port
	}
	views := map[key]*[2]*view{}
	for rows.Next() {
		var h, conns, fails, tx, rx int64
		var dir, port int
		var proto, raddr, comm string
		if err := rows.Scan(&h, &dir, &proto, &raddr, &port, &comm, &conns, &fails, &tx, &rx); err != nil {
			return nil, err
		}
		peer := res.host(h, raddr)
		if peer == h {
			continue
		}
		ip := ""
		if peer == 0 {
			ip = raddr
		}
		k, out, back := key{src: h, dst: peer, dstIP: ip}, tx, rx
		if dir == 1 {
			k, out, back = key{src: peer, dst: h, srcIP: ip}, rx, tx
		}
		if views[k] == nil {
			views[k] = &[2]*view{}
		}
		v := views[k][dir]
		if v == nil {
			v = &view{ports: map[portKey]*Port{}}
			views[k][dir] = v
		}
		v.e.Conns += conns
		v.e.Fails += fails
		v.e.Out += out
		v.e.Back += back
		pk := portKey{proto, port}
		p := v.ports[pk]
		if p == nil {
			p = &Port{Proto: proto, Port: port, Comm: comm}
			v.ports[pk] = p
		}
		if p.Comm == "" {
			p.Comm = comm
		}
		p.Conns += conns
		p.Fails += fails
		p.Bytes += tx + rx
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*Edge, 0, len(views))
	var ips []string
	for k, two := range views {
		// Between two monitored machines, each reports the same traffic:
		// keep a single account, the caller's (which also sees failures),
		// unless it missed some connections.
		v, in := two[0], two[1]
		if v == nil || in != nil && in.e.Conns > v.e.Conns-v.e.Fails && in.e.Out+in.e.Back > v.e.Out+v.e.Back {
			v = in
		}
		e := v.e
		e.Src, e.Dst, e.SrcIP, e.DstIP = k.src, k.dst, k.srcIP, k.dstIP
		for pk, p := range v.ports {
			if in != nil && v != in && in.ports[pk] != nil && in.ports[pk].Comm != "" {
				p.Comm = in.ports[pk].Comm // the server program says more than the client
			}
			e.Ports = append(e.Ports, *p)
		}
		slices.SortFunc(e.Ports, func(a, b Port) int {
			return cmpOr(b.Bytes-a.Bytes, b.Conns-a.Conns, int64(a.Port-b.Port), int64(strings.Compare(a.Proto, b.Proto)))
		})
		if len(e.Ports) > 50 {
			e.Ports = e.Ports[:50]
		}
		out = append(out, &e)
		if ip := k.srcIP + k.dstIP; ip != "" { // only one end can be external
			ips = append(ips, ip)
		}
	}
	names, err := s.names(ctx, ips)
	if err != nil {
		return nil, err
	}
	for _, e := range out {
		e.SrcName, e.DstName = names[e.SrcIP], names[e.DstIP]
	}
	slices.SortFunc(out, func(a, b *Edge) int {
		return cmpOr(b.Out+b.Back-a.Out-a.Back, b.Conns-a.Conns, a.Src-b.Src, a.Dst-b.Dst, int64(strings.Compare(a.SrcIP+a.DstIP, b.SrcIP+b.DstIP)))
	})
	return out, nil
}

func cmpOr(v ...int64) int {
	for _, x := range v {
		if x < 0 {
			return -1
		}
		if x > 0 {
			return 1
		}
	}
	return 0
}

type Bucket struct {
	T     int64    `json:"t"`
	CPU   *float64 `json:"cpu"`
	Mem   *float64 `json:"mem"`
	Execs int64    `json:"execs"`
	In    int64    `json:"in"`
	Out   int64    `json:"out"`
	Fails int64    `json:"fails"`
	Mods  int64    `json:"mods"`  // files modified
	Reads int64    `json:"reads"` // files read, among those the agent tracks
}

func (s *Store) Timeline(ctx context.Context, host, from, to int64, n int64) (step int64, out []Bucket, err error) {
	step = max((to-from+n-1)/n, 1000)
	n = (to - from + step - 1) / step
	out = make([]Bucket, n)
	for i := range out {
		out[i].T = from + int64(i)*step
	}
	each := func(q string, f func(b *Bucket, rows *sql.Rows, i *int64) error) error {
		rows, err := s.r.QueryContext(ctx, q, from, step, host, to)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i int64
			var b Bucket
			if err := f(&b, rows, &i); err != nil {
				return err
			}
			if i < 0 || i >= n {
				continue
			}
			o := &out[i]
			if b.CPU != nil {
				o.CPU, o.Mem = b.CPU, b.Mem
			}
			o.Execs += b.Execs
			o.In += b.In
			o.Out += b.Out
			o.Fails += b.Fails
			o.Mods += b.Mods
			o.Reads += b.Reads
		}
		return rows.Err()
	}
	err = errors.Join(
		each(`SELECT (ts-?1)/?2, avg(cpu), avg(mem) FROM metrics WHERE host=?3 AND ts>=?1 AND ts<?4 GROUP BY 1`,
			func(b *Bucket, r *sql.Rows, i *int64) error { return r.Scan(i, &b.CPU, &b.Mem) }),
		each(`SELECT (start-?1)/?2, sum(exec) FROM procs WHERE host=?3 AND start>=?1 AND start<?4 GROUP BY 1`,
			func(b *Bucket, r *sql.Rows, i *int64) error { return r.Scan(i, &b.Execs) }),
		each(`SELECT (start-?1)/?2, sum(dir=1), sum(dir=0 AND failed=0), sum(failed) FROM conns WHERE host=?3 AND start>=?1 AND start<?4 AND existing=0 GROUP BY 1`,
			func(b *Bucket, r *sql.Rows, i *int64) error { return r.Scan(i, &b.In, &b.Out, &b.Fails) }),
		each(`SELECT (start-?1)/?2, sum(op<>'read'), sum(op='read') FROM files WHERE host=?3 AND start>=?1 AND start<?4 GROUP BY 1`,
			func(b *Bucket, r *sql.Rows, i *int64) error { return r.Scan(i, &b.Mods, &b.Reads) }))
	return step, out, err
}

type Proc struct {
	Host   int64  `json:"host"`
	ID     int64  `json:"id"`
	Parent int64  `json:"parent"`
	PID    int64  `json:"pid"`
	PPID   int64  `json:"ppid"`
	User   string `json:"user"`
	Login  string `json:"login"`
	Comm   string `json:"comm"`
	Exe    string `json:"exe"`
	Real   string `json:"-"` // see proto.Proc; empty: unknown
	Bin    string `json:"-"`
	Cmd    string `json:"cmd"`
	Unit   string `json:"unit"`
	Start  int64  `json:"start"`
	End    int64  `json:"end"` // 0: running
	Exec   bool   `json:"exec"`
	Code   int    `json:"code"`
	Signal int    `json:"signal"`
	OOM    bool   `json:"oom"`
	Guess  bool   `json:"guess"` // assumed end: the agent stopped before it
}

const procCols = `host,id,parent,pid,ppid,user,login,comm,exe,cmd,unit,start,stop,exec,code,signal,oom,guess,real,bin`

// dest receives procCols; fix then converts database-specific values.
func (p *Proc) dest() []any {
	return []any{&p.Host, &p.ID, &p.Parent, &p.PID, &p.PPID, &p.User, &p.Login, &p.Comm, &p.Exe, &p.Cmd, &p.Unit, &p.Start, &p.End, &p.Exec, &p.Code, &p.Signal, &p.OOM, &p.Guess, &p.Real, &p.Bin}
}

func (p *Proc) fix() {
	if p.End == open {
		p.End = 0
	}
	p.Unit = englishUnit(p.Unit)
}

func (s *Store) procs(ctx context.Context, q string, args ...any) ([]Proc, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+procCols+` FROM procs `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Proc{}
	for rows.Next() {
		var p Proc
		if err := rows.Scan(p.dest()...); err != nil {
			return nil, err
		}
		p.fix()
		out = append(out, p)
	}
	return out, rows.Err()
}

type Conn struct {
	Host     int64  `json:"host"`
	ID       int64  `json:"id"`
	Proto    string `json:"proto"`
	In       bool   `json:"in"`
	LAddr    string `json:"laddr"`
	LPort    int    `json:"lport"`
	RAddr    string `json:"raddr"`
	RPort    int    `json:"rport"`
	Peer     int64  `json:"peer"`           // remote machine, if it is monitored
	Name     *Name  `json:"name,omitempty"` // otherwise, its DNS name if known
	PID      int64  `json:"pid"`
	Proc     int64  `json:"proc"`
	Comm     string `json:"comm"`
	Start    int64  `json:"start"`
	End      int64  `json:"end"`
	Failed   bool   `json:"failed"`
	Err      string `json:"err"`
	Tx       int64  `json:"tx"`
	Rx       int64  `json:"rx"`
	Existing bool   `json:"existing"`
	Guess    bool   `json:"guess"`
}

const connCols = `host,id,proto,dir,laddr,lport,raddr,rport,pid,proc,comm,start,stop,failed,err,tx,rx,existing,guess`

func (c *Conn) dest() []any {
	return []any{&c.Host, &c.ID, &c.Proto, &c.In, &c.LAddr, &c.LPort, &c.RAddr, &c.RPort, &c.PID, &c.Proc, &c.Comm, &c.Start, &c.End, &c.Failed, &c.Err, &c.Tx, &c.Rx, &c.Existing, &c.Guess}
}

func (c *Conn) fix(res *resolver) {
	if c.End == open {
		c.End = 0
	}
	c.Err = english(c.Err)
	c.Peer = res.host(c.Host, c.RAddr)
}

func (s *Store) conns(ctx context.Context, res *resolver, q string, args ...any) ([]Conn, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+connCols+` FROM conns `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Conn{}
	for rows.Next() {
		var c Conn
		if err := rows.Scan(c.dest()...); err != nil {
			return nil, err
		}
		c.fix(res)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, s.nameConns(ctx, out)
}

// File groups the accesses of the same kind by a process to a file, over a few
// minutes at most; see proto.File.
type File struct {
	Host  int64  `json:"host"`
	ID    int64  `json:"id"`
	Proc  int64  `json:"proc"`
	PID   int64  `json:"pid"`
	User  string `json:"user"`
	Comm  string `json:"comm"`
	Op    string `json:"op"`
	Path  string `json:"path"`
	Old   string `json:"old"`
	Start int64  `json:"start"`
	End   int64  `json:"end"`
	Count int64  `json:"count"`
}

const fileCols = `host,id,proc,pid,user,comm,op,path,old,start,stop,count`

func (f *File) dest() []any {
	return []any{&f.Host, &f.ID, &f.Proc, &f.PID, &f.User, &f.Comm, &f.Op, &f.Path, &f.Old, &f.Start, &f.End, &f.Count}
}

func (s *Store) files(ctx context.Context, q string, args ...any) ([]File, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+fileCols+` FROM files `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []File{}
	for rows.Next() {
		var f File
		if err := rows.Scan(f.dest()...); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Filter selects the rows of a list; empty fields exclude nothing.
type Filter struct {
	Host     int64 // 0: all machines
	From, To int64
	Q        string
	Kind     string // procs: exec, failed; conns: in, out, failed; files: mods or an operation
	Peer     int64
	PeerIP   string
	Limit    int
	Offset   int
}

// where writes the common condition: alive during the time range. Whatever is
// still open on a silent machine does not extend past its last report.
func (f *Filter) where() (string, []any) {
	w, a := `WHERE start<=? AND stop>=?`, []any{f.To, f.From}
	if f.Host != 0 {
		w += ` AND host=? AND (stop<? OR (SELECT last_seen FROM hosts WHERE id=?)>=?)`
		a = append(a, f.Host, open, f.Host, f.From-60000)
	} else {
		w += ` AND host IN (SELECT id FROM hosts) AND (stop<? OR host IN (SELECT id FROM hosts WHERE last_seen>=?))`
		a = append(a, open, f.From-60000)
	}
	return w, a
}

// fileSpan is an upper bound on the duration of a files row: the index on start is
// then enough to find the rows that overlap a time range.
const fileSpan = 10 * 60 * 1000

func (f *Filter) whereFiles() (string, []any) {
	w, a := `WHERE start<=? AND start>=? AND stop>=?`, []any{f.To, f.From - fileSpan, f.From}
	if f.Host != 0 {
		return w + ` AND host=?`, append(a, f.Host)
	}
	return w + ` AND host IN (SELECT id FROM hosts)`, a
}

// like looks for each word in any of the columns.
func like(q string, cols ...string) (w string, a []any) {
	for _, word := range strings.Fields(q) {
		p := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(word) + "%"
		var or []string
		for _, c := range cols {
			or = append(or, c+` LIKE ? ESCAPE '\'`)
			a = append(a, p)
		}
		w += ` AND (` + strings.Join(or, ` OR `) + `)`
	}
	return w, a
}

const maxCount = 100000

func (s *Store) count(ctx context.Context, table, w string, a []any) (n int64, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM `+table+` `+w+` LIMIT `+strconv.Itoa(maxCount)+`)`, a...).Scan(&n)
	return n, err
}

func (s *Store) Procs(ctx context.Context, f Filter) (n int64, out []Proc, err error) {
	w, a := f.where()
	lw, la := like(f.Q, "cmd", "exe", "comm", "user", "login", unitText, "pid")
	w, a = w+lw, append(a, la...)
	switch f.Kind {
	case "exec":
		w += ` AND exec=1`
	case "failed":
		w += ` AND (code<>0 OR signal<>0 OR oom<>0)`
	}
	if n, err = s.count(ctx, "procs", w, a); err != nil {
		return
	}
	out, err = s.procs(ctx, w+` ORDER BY start DESC, id LIMIT ? OFFSET ?`, append(a, f.Limit, f.Offset)...)
	return
}

func (s *Store) Files(ctx context.Context, f Filter) (n int64, out []File, err error) {
	w, a := f.whereFiles()
	lw, la := like(f.Q, "path", "old", "comm", "user", "pid")
	w, a = w+lw, append(a, la...)
	switch f.Kind {
	case "":
	case "mods":
		w += ` AND op<>'read'`
	default:
		w, a = w+` AND op=?`, append(a, f.Kind)
	}
	if n, err = s.count(ctx, "files", w, a); err != nil {
		return
	}
	out, err = s.files(ctx, w+` ORDER BY start DESC, id LIMIT ? OFFSET ?`, append(a, f.Limit, f.Offset)...)
	return
}

func (s *Store) Conns(ctx context.Context, f Filter) (n int64, out []Conn, err error) {
	res, err := s.resolver(ctx, f.From, f.To)
	if err != nil {
		return
	}
	w, a := f.where()
	lw, la := like(f.Q, "raddr", "(SELECT name FROM names WHERE addr=raddr)", "laddr", "comm", "proto", "rport", "lport", "pid")
	w, a = w+lw, append(a, la...)
	switch f.Kind {
	case "in":
		w += ` AND dir=1`
	case "out":
		w += ` AND dir=0`
	case "failed":
		w += ` AND failed=1`
	}
	if f.Peer != 0 {
		ad := res.addrs(f.Peer)
		w += ` AND raddr IN (''` + strings.Repeat(`,?`, len(ad)) + `)`
		for _, x := range ad {
			a = append(a, x)
		}
	}
	if f.PeerIP != "" {
		w, a = w+` AND raddr=?`, append(a, f.PeerIP)
	}
	if n, err = s.count(ctx, "conns", w, a); err != nil {
		return
	}
	out, err = s.conns(ctx, res, w+` ORDER BY start DESC, id LIMIT ? OFFSET ?`, append(a, f.Limit, f.Offset)...)
	return
}

type Listener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	Comm  string `json:"comm"`
	PID   int64  `json:"pid"`
	Proc  int64  `json:"proc"`
	First int64  `json:"first"`
	Last  int64  `json:"last"`
}

func (s *Store) Listeners(ctx context.Context, host, from, to int64) ([]Listener, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT proto,addr,port,comm,pid,proc,first,last FROM listeners WHERE host=? AND first<=? AND last>=? ORDER BY port,proto,addr`,
		host, to+60000, from-60000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Listener{}
	for rows.Next() {
		var l Listener
		if err := rows.Scan(&l.Proto, &l.Addr, &l.Port, &l.Comm, &l.PID, &l.Proc, &l.First, &l.Last); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

type ProcDetail struct {
	Proc      Proc   `json:"proc"`
	Ancestors []Proc `json:"ancestors"` // from nearest to farthest
	Children  []Proc `json:"children"`
	Conns     []Conn `json:"conns"`
	Files     []File `json:"files"`
}

const detailMax = 200

func (s *Store) Proc(ctx context.Context, host, id int64) (*ProcDetail, error) {
	l, err := s.procs(ctx, `WHERE host=? AND id=?`, host, id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	d := &ProcDetail{Proc: l[0], Ancestors: []Proc{}}
	for up := d.Proc.Parent; up != 0 && len(d.Ancestors) < 30; {
		p, err := s.procs(ctx, `WHERE host=? AND id=?`, host, up)
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			break
		}
		d.Ancestors = append(d.Ancestors, p[0])
		up = p[0].Parent
	}
	if d.Children, err = s.procs(ctx, fmt.Sprintf(`WHERE host=? AND parent=? ORDER BY start DESC LIMIT %d`, detailMax), host, id); err != nil {
		return nil, err
	}
	end := d.Proc.End
	if end == 0 {
		end = open - 1e6
	}
	res, err := s.resolver(ctx, d.Proc.Start, end)
	if err != nil {
		return nil, err
	}
	if d.Conns, err = s.conns(ctx, res, fmt.Sprintf(`WHERE host=? AND proc=? ORDER BY start DESC LIMIT %d`, detailMax), host, id); err != nil {
		return nil, err
	}
	d.Files, err = s.files(ctx, fmt.Sprintf(`WHERE host=? AND proc=? ORDER BY start DESC LIMIT %d`, detailMax), host, id)
	return d, err
}
