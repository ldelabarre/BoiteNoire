// Package agent tracks the processes and connections of a machine and sends
// them to the server in batches.
package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net/netip"
	"os"
	"os/user"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"boitenoire/internal/probe"
	"boitenoire/internal/proto"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

type Config struct {
	Server      string
	Token       string
	Fingerprint string // SHA-256 of the server certificate; empty: system certificate authorities
	SpoolDir    string
	SpoolMax    int64
	Flush       time.Duration
	AllowHTTP   bool
	Version     string
	Files       FileConfig
	Protect     bool // accept the eBPF protections sent by the server
}

const (
	udpIdle   = 60 * time.Second
	sampleGap = 10 * time.Second
	scanGap   = 60 * time.Second
	wakeGap   = 500 * time.Millisecond // file accesses
)

type conn struct {
	proto.Conn
	sk             uint64
	sentTx, sentRx int64 // already counted in a Flow
	external       bool  // not loopback: counts on the map
	failedCounted  bool
}

type udpKey struct {
	pid, netns uint32
	l          uint16
	r          netip.AddrPort
	first      uint64
}

type Agent struct {
	cfg    Config
	p      *probe.Probe
	send   *sender
	boot   int64 // machine boot time, Unix ms
	bootID string
	host   proto.Host
	epoch  int64 // agent start time

	procs   map[int64]*proto.Proc
	byPID   map[uint32]int64
	conns   map[uint64]*conn // open TCP connections, by kernel socket
	udp     map[udpKey]*conn
	listens map[uint16]bool // listening TCP and UDP ports

	dirtyP   map[int64]*proto.Proc
	dirtyC   map[int64]*conn
	flows    map[proto.Flow]*proto.Flow // key: the identity fields only
	listen   []proto.Listener
	metrics  []proto.Metric
	files    *files
	users    map[uint32]string
	lost     uint64
	busy     uint64
	total    uint64
	lastScan time.Time
}

func Run(ctx context.Context, cfg Config) error {
	p, err := probe.Open(cfg.Files.probe())
	if err != nil {
		return err
	}
	defer p.Close()
	s, err := newSender(cfg)
	if err != nil {
		return err
	}
	a := &Agent{cfg: cfg, p: p, send: s, epoch: time.Now().UnixMilli(),
		procs: map[int64]*proto.Proc{}, byPID: map[uint32]int64{}, conns: map[uint64]*conn{}, udp: map[udpKey]*conn{}, listens: map[uint16]bool{},
		dirtyP: map[int64]*proto.Proc{}, dirtyC: map[int64]*conn{}, flows: map[proto.Flow]*proto.Flow{}, users: map[uint32]string{}, files: newFiles(cfg.Files)}
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	a.bootID = strings.TrimSpace(string(b))
	a.setBoot()
	a.busy, a.total = cpuTimes()

	// The probes are already running: whatever starts during the inventory waits
	// in the buffer and will be merged by identifier.
	a.scanProcs()
	a.scanNet()
	a.seedConns()

	events := make(chan any, 8192)
	go func() {
		defer close(events)
		var rec ringbuf.Record
		for {
			e, err := p.Read(&rec)
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if err != nil {
				log.Printf("reading an event: %v", err)
				continue
			}
			select {
			case events <- e:
			case <-ctx.Done():
				return
			}
		}
	}()
	files := make(chan *probe.File, 8192)
	go func() {
		var rec ringbuf.Record
		for {
			e, err := p.ReadFile(&rec)
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if errors.Is(err, ringbuf.ErrFlushed) {
				continue
			}
			if err != nil {
				log.Printf("reading a file access: %v", err)
				continue
			}
			select {
			case files <- e:
			case <-ctx.Done():
				return
			}
		}
	}()
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	guarded := make(chan struct{})
	go func() { newGuard(cfg, s.client, a.host.MachineID).run(ctx); close(guarded) }()
	log.Printf("collecting on %s (%s), sending to %s", a.host.Name, a.host.Kernel, cfg.Server)

	flush, sample, wake := time.NewTicker(cfg.Flush), time.NewTicker(sampleGap), time.NewTicker(wakeGap)
	defer flush.Stop()
	defer wake.Stop()
	defer sample.Stop()
	a.flush()
	for {
		select {
		case e := <-events:
			a.handle(e)
			if len(a.dirtyP)+len(a.dirtyC) > 20000 {
				a.flush()
			}
		case e := <-files:
			if a.file(e); len(a.files.dirty) > 20000 {
				a.flush()
			}
		case <-wake.C:
			p.WakeFiles()
		case <-sample.C:
			a.setBoot()
			a.sample()
			if time.Since(a.lastScan) >= scanGap {
				a.reapProcs()
				a.scanNet()
			}
		case <-flush.C:
			a.flush()
		case <-ctx.Done():
			a.sample()
			a.flush()
			s.close()
			<-done
			<-guarded
			return nil
		}
	}
}

func bootNow() uint64 {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return uint64(ts.Nano())
}

// setBoot ties the probes' clock to wall-clock time, which NTP can adjust.
func (a *Agent) setBoot() { a.boot = time.Now().UnixMilli() - int64(bootNow()/1e6) }

func (a *Agent) ms(ns uint64) int64 { return a.boot + int64(ns/1e6) }

// id condenses an identity into 53 bits, exact in a JavaScript number.
func (a *Agent) id(parts ...any) int64 {
	h := fnv.New64a()
	fmt.Fprint(h, a.bootID, parts)
	v := int64(h.Sum64() & (1<<53 - 1))
	return max(v, 1)
}

// procID: /proc rounds the start time to a hundredth of a second, so do we.
func (a *Agent) procID(pid uint32, start uint64) int64 { return a.id("p", pid, start/tick) }

func (a *Agent) user(uid uint32) string {
	if uid == ^uint32(0) {
		return ""
	}
	n, ok := a.users[uid]
	if !ok {
		n = strconv.Itoa(int(uid))
		if u, err := user.LookupId(n); err == nil {
			n = u.Username
		}
		a.users[uid] = n
	}
	return n
}

var containerID = regexp.MustCompile(`([0-9a-f]{64})`)

func unit(cg string) string {
	if m := containerID.FindString(cg); m != "" {
		return "container " + m[:12]
	}
	if cg == "/" || cg == "." {
		return ""
	}
	return cg
}

// ---- processes ----

func (a *Agent) scanProcs() {
	for _, pid := range pids() {
		a.addFromProc(pid)
	}
	for _, p := range a.procs {
		p.Parent = a.byPID[p.PPID]
	}
}

func (a *Agent) addFromProc(pid uint32) *proto.Proc {
	st, ok := readStat(pid)
	if !ok {
		return nil
	}
	uid, login := procUIDs(pid)
	args, cut := procArgs(pid)
	p := &proto.Proc{ID: a.procID(pid, st.start), PID: pid, PPID: st.ppid, Comm: st.comm, Start: a.ms(st.start),
		User: a.user(uid), Login: a.user(login), Cmd: commandLine(args, cut), Unit: unit(procCgroup(pid)), Exec: len(args) > 0,
		Parent: a.byPID[st.ppid]}
	p.Exe, _ = os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe")
	p.Real, p.Bin = p.Exe, p.Exe
	if old := a.procs[p.ID]; old != nil {
		return old
	}
	a.procs[p.ID], a.byPID[pid], a.dirtyP[p.ID] = p, p.ID, p
	return p
}

// reapProcs closes the processes whose end we missed.
func (a *Agent) reapProcs() {
	now := time.Now().UnixMilli()
	for id, p := range a.procs {
		if p.End == 0 && now-p.Start > 5000 {
			if st, ok := readStat(p.PID); !ok || a.procID(p.PID, st.start) != id {
				p.End = now
				a.dirtyP[id] = p
				a.forget(p)
			}
		}
	}
}

func (a *Agent) forget(p *proto.Proc) {
	delete(a.procs, p.ID)
	if a.byPID[p.PID] == p.ID {
		delete(a.byPID, p.PID)
	}
}

func (a *Agent) proc(e *probe.Proc) {
	if e.Kind == probe.OOM {
		if p := a.procs[a.byPID[e.PID]]; p != nil {
			p.OOM = true
			a.dirtyP[p.ID] = p
		}
		return
	}
	id := a.procID(e.PID, e.Start)
	p := a.procs[id]
	if p == nil {
		p = &proto.Proc{ID: id, PID: e.PID, PPID: e.PPID, Parent: a.procID(e.PPID, e.PStart), Start: a.ms(e.Start)}
		if par := a.procs[p.Parent]; par != nil { // a fork runs the same program as its parent
			p.Exe, p.Real, p.Bin, p.Cmd = par.Exe, par.Real, par.Bin, par.Cmd
		}
		if e.Kind != probe.Exit {
			a.procs[id], a.byPID[e.PID] = p, id
		}
	}
	p.Comm, p.User, p.Login = strings.ToValidUTF8(e.Comm, "?"), a.user(e.UID), a.user(e.LoginUID)
	if u := unit(e.Cgroup); u != "" {
		p.Unit = u
	}
	switch e.Kind {
	case probe.Exec:
		p.Exec, p.Exe, p.Cmd = true, strings.ToValidUTF8(e.File, "?"), commandLine(e.Args, e.Truncated)
		if p.Cmd == "" {
			p.Cmd = p.Exe
		}
		p.Real, p.Bin = realProgram(e.PID, e.File)
	case probe.Exit:
		p.End = a.ms(e.TS)
		p.Code, p.Signal = int(e.ExitCode>>8&0xff), int(e.ExitCode&0x7f)
		a.forget(p)
	}
	a.dirtyP[id] = p
}

// ---- network ----

func (a *Agent) newConn(e *probe.Conn) *conn {
	c := &conn{sk: e.SK, sentTx: -1, external: !e.Raddr.Addr().IsLoopback() && e.Raddr.Addr() != e.Laddr.Addr()}
	c.Conn = proto.Conn{ID: a.id("t", e.SK, e.Start), Proto: "tcp", In: e.Inbound, Start: a.ms(e.Start),
		LAddr: e.Laddr.Addr().String(), LPort: e.Laddr.Port(), RAddr: e.Raddr.Addr().String(), RPort: e.Raddr.Port()}
	a.own(c, e.PID, e.PStart, e.Comm)
	return c
}

func (a *Agent) own(c *conn, pid uint32, start uint64, comm string) {
	if pid == 0 {
		return
	}
	c.PID, c.Comm, c.Proc = pid, strings.ToValidUTF8(comm, "?"), a.procID(pid, start)
}

func (a *Agent) tcp(e *probe.Conn) {
	c := a.conns[e.SK]
	switch e.Kind {
	case probe.TCPOpen:
		if c != nil && e.Start != 0 && c.ID != a.id("t", e.SK, e.Start) {
			a.closeConn(c, e.TS) // close event lost, socket reused
			c = nil
		}
		if c == nil {
			c = a.newConn(e)
			a.conns[e.SK] = c
		}
	case probe.TCPOwner:
		if c == nil {
			c = a.newConn(e)
			a.conns[e.SK] = c
		}
		a.own(c, e.PID, e.PStart, e.Comm)
	case probe.TCPClose:
		if c == nil {
			if e.Start == 0 {
				return // opened before the agent and never inventoried
			}
			c = a.newConn(e)
		}
		c.Tx, c.Rx = max(c.Tx, int64(e.Tx)), max(c.Rx, int64(e.Rx))
		a.closeConn(c, e.TS)
		return
	case probe.TCPFail:
		if e.Start == 0 {
			return
		}
		c = a.newConn(e)
		c.Failed, c.Err = true, failure(e.Err)
		a.closeConn(c, e.TS)
		return
	}
	a.dirtyC[c.ID] = c
}

func failure(errno int32) string {
	switch syscall.Errno(errno) {
	case 0:
		return "aborted"
	case unix.ECONNREFUSED:
		return "refused"
	case unix.ETIMEDOUT:
		return "timed out"
	case unix.EHOSTUNREACH, unix.ENETUNREACH:
		return "unreachable"
	}
	return unix.ErrnoName(syscall.Errno(errno))
}

func (a *Agent) closeConn(c *conn, ts uint64) {
	c.End = max(a.ms(ts), c.Start)
	delete(a.conns, c.sk)
	a.dirtyC[c.ID] = c
}

// account adds to the current minute what a connection has exchanged since the
// last pass. It is called on flush, once the process is known.
func (a *Agent) account(c *conn) {
	if !c.external {
		return
	}
	at := time.Now().UnixMilli()
	if c.End != 0 {
		at = c.End
	}
	k := proto.Flow{Minute: at - at%60000, In: c.In, Proto: c.Proto, RAddr: c.RAddr, Port: c.RPort, Comm: c.Comm}
	if c.In {
		k.Port = c.LPort
	}
	d := proto.Flow{Tx: c.Tx - c.sentTx, Rx: c.Rx - c.sentRx}
	if c.sentTx < 0 { // first time
		d.Tx, d.Rx = c.Tx, c.Rx
		if !c.Existing {
			d.Conns = 1
			// A connection counts in the minute it was opened.
			k.Minute = c.Start - c.Start%60000
		}
		if c.Existing {
			d.Tx, d.Rx = 0, 0 // exchanged before the agent started
		}
	}
	if c.Failed && !c.failedCounted {
		d.Fails, c.failedCounted = 1, true
	}
	c.sentTx, c.sentRx = c.Tx, c.Rx
	// An open but idle connection is still a link between two machines.
	f := a.flows[k]
	if f == nil {
		v := k
		f = &v
		a.flows[k] = f
	}
	f.Conns += d.Conns
	f.Fails += d.Fails
	f.Tx += d.Tx
	f.Rx += d.Rx
}

func (a *Agent) seedConns() {
	owners := socketOwners()
	eachNetNS(func(string) {
		list, err := a.p.Existing()
		if err != nil {
			log.Printf("pre-existing connections: %v", err)
		}
		for _, e := range list {
			e.Inbound = a.listens[e.Laddr.Port()] && !a.listens[e.Raddr.Port()]
			if pid := owners[e.Inode]; pid != 0 && e.Inode != 0 {
				if st, ok := readStat(pid); ok {
					e.PID, e.PStart, e.Comm = pid, st.start, st.comm
				}
			}
			c := a.newConn(e)
			c.Existing, c.Tx, c.Rx = true, int64(e.Tx), int64(e.Rx)
			a.conns[e.SK], a.dirtyC[c.ID] = c, c
		}
	})
}

// eachNetNS runs f in each network namespace of the machine (containers).
func eachNetNS(f func(pid string)) {
	runtime.LockOSThread()
	self, err := os.Open("/proc/thread-self/ns/net")
	f("self")
	if err != nil {
		runtime.UnlockOSThread()
		return
	}
	defer self.Close()
	seen := map[uint32]bool{netnsOf("self"): true}
	for _, pid := range pids() {
		s := strconv.Itoa(int(pid))
		ns := netnsOf(s)
		if ns == 0 || seen[ns] {
			continue
		}
		seen[ns] = true
		h, err := os.Open("/proc/" + s + "/ns/net")
		if err != nil {
			continue
		}
		if unix.Setns(int(h.Fd()), unix.CLONE_NEWNET) == nil {
			f(s)
		}
		h.Close()
	}
	if unix.Setns(int(self.Fd()), unix.CLONE_NEWNET) == nil {
		runtime.UnlockOSThread() // otherwise the thread stays locked and dies with us
	}
}

// scanNet collects the addresses and listening ports of all network namespaces.
func (a *Agent) scanNet() {
	a.lastScan = time.Now()
	owners := socketOwners()
	seen, addrs := map[uint32]bool{}, map[string]bool{}
	ports := map[uint16]bool{}
	now := time.Now().UnixMilli()
	a.listen = a.listen[:0]
	dup := map[proto.Listener]bool{}
	for _, s := range append([]string{"self"}, pidStrings()...) {
		ns := netnsOf(s)
		if ns == 0 || seen[ns] {
			continue
		}
		seen[ns] = true
		for _, ad := range localAddrs(s) {
			if usable(ad) {
				addrs[ad.String()] = true
			}
		}
		for _, l := range listenSockets(s) {
			ports[l.addr.Port()] = true
			r := proto.Listener{Proto: l.proto, Addr: l.addr.Addr().String(), Port: l.addr.Port(), Seen: now}
			if r.PID = owners[l.inode]; r.PID != 0 {
				r.Proc = a.byPID[r.PID]
				if p := a.procs[r.Proc]; p != nil {
					r.Comm = p.Comm
				}
			}
			if !dup[r] {
				dup[r] = true
				a.listen = append(a.listen, r)
			}
		}
	}
	a.listens = ports
	h := proto.Host{OS: osName(), CPUs: runtime.NumCPU(), Boot: a.boot, Agent: a.cfg.Version, Missing: a.p.Missing, Files: a.cfg.Files.mode(), Protect: protectMode(a.cfg.Protect)}
	h.Name, _ = os.Hostname()
	var u unix.Utsname
	unix.Uname(&u)
	h.Kernel = unix.ByteSliceToString(u.Release[:])
	h.MemKB, _ = meminfo()
	id, _ := os.ReadFile("/etc/machine-id")
	sum := sha256.Sum256(append([]byte("boitenoire:"), strings.TrimSpace(string(id))...))
	h.MachineID = hex.EncodeToString(sum[:16])
	for ad := range addrs {
		h.Addrs = append(h.Addrs, ad)
	}
	slices.Sort(h.Addrs)
	a.host = h
}

func pidStrings() (out []string) {
	for _, p := range pids() {
		out = append(out, strconv.Itoa(int(p)))
	}
	return out
}

// ---- periodic samples ----

func (a *Agent) sample() {
	now := time.Now().UnixMilli()
	busy, total := cpuTimes()
	m := proto.Metric{TS: now, Load: loadavg()}
	if total > a.total {
		m.CPU = 100 * float64(busy-a.busy) / float64(total-a.total)
	}
	a.busy, a.total = busy, total
	if t, av := meminfo(); t > 0 {
		m.MemPct = 100 * float64(t-av) / float64(t)
	}
	a.metrics = append(a.metrics, m)

	before := bootNow()
	if list, err := a.p.Bytes(); err != nil {
		log.Printf("connection counters: %v", err)
	} else {
		open := make(map[uint64]bool, len(list))
		for _, b := range list {
			open[b.SK] = true
			if c := a.conns[b.SK]; c != nil && (int64(b.Tx) > c.Tx || int64(b.Rx) > c.Rx) {
				c.Tx, c.Rx = max(c.Tx, int64(b.Tx)), max(c.Rx, int64(b.Rx))
				a.dirtyC[c.ID] = c
			}
		}
		for sk, c := range a.conns {
			switch {
			case !open[sk] && now-c.Start > 30000:
				a.closeConn(c, before) // close event lost
			case c.sentTx >= 0:
				a.account(c) // the link also exists during this minute
			}
		}
	}

	list, err := a.p.UDP(before, uint64(udpIdle))
	if err != nil {
		log.Printf("UDP traffic: %v", err)
	}
	seen := make(map[udpKey]bool, len(list))
	for _, u := range list {
		k := udpKey{u.PID, u.NetNS, u.Laddr.Port(), u.Raddr, u.First}
		seen[k] = true
		c := a.udp[k]
		if c == nil {
			c = &conn{external: !u.Raddr.Addr().IsLoopback() && u.Raddr.Addr() != u.Laddr.Addr() && usable(u.Raddr.Addr()), sentTx: -1}
			c.Conn = proto.Conn{ID: a.id("u", k.pid, k.netns, k.l, k.r, k.first), Proto: "udp", In: a.udpInbound(&u), Start: a.ms(u.First),
				LAddr: u.Laddr.Addr().String(), LPort: k.l, RAddr: k.r.Addr().String(), RPort: k.r.Port()}
			a.own(c, u.PID, u.PStart, u.Comm)
			a.udp[k] = c
		}
		if int64(u.Tx) != c.Tx || int64(u.Rx) != c.Rx || c.sentTx < 0 {
			c.Tx, c.Rx = int64(u.Tx), int64(u.Rx)
			a.dirtyC[c.ID] = c
		}
		if before > u.Last && before-u.Last > uint64(udpIdle) {
			c.End = a.ms(u.Last)
			a.dirtyC[c.ID] = c
			delete(a.udp, k)
		}
	}
	for k, c := range a.udp { // evicted from the kernel table
		if !seen[k] {
			c.End = now
			a.dirtyC[c.ID] = c
			delete(a.udp, k)
		}
	}
}

// udpInbound guesses which side is the server: UDP has no connections.
func (a *Agent) udpInbound(u *probe.UDP) bool {
	l, r := a.listens[u.Laddr.Port()], u.Raddr.Port()
	if u.FirstRx {
		return l || u.Laddr.Port() < r
	}
	return l && r >= 32768 && u.Laddr.Port() < 32768
}

func (a *Agent) handle(e any) {
	switch e := e.(type) {
	case *probe.Proc:
		a.proc(e)
	case *probe.Conn:
		a.tcp(e)
	}
}

// ---- sending ----

const maxRecords = 5000

func (a *Agent) flush() {
	now := time.Now().UnixMilli()
	b := &proto.Batch{Epoch: a.epoch, Host: a.host, Listeners: a.listen, Metrics: a.metrics}
	if n := a.p.Lost(); n > a.lost {
		b.Lost, a.lost = n-a.lost, n
		log.Printf("%d events lost: the kernel buffer was full", b.Lost)
	}
	a.listen, a.metrics = nil, nil
	out := func() {
		b.Version, b.SentAt, b.ID = proto.Version, now, rand.Text()
		a.send.queue(b)
		b = &proto.Batch{Epoch: a.epoch, Host: a.host}
	}
	for id, p := range a.dirtyP {
		b.Procs = append(b.Procs, *p)
		delete(a.dirtyP, id)
		if len(b.Procs) >= maxRecords {
			out()
		}
	}
	for id, c := range a.dirtyC {
		a.account(c)
		b.Conns = append(b.Conns, c.Conn)
		delete(a.dirtyC, id)
		if len(b.Conns) >= maxRecords {
			out()
		}
	}
	for k, f := range a.flows {
		b.Flows = append(b.Flows, *f)
		delete(a.flows, k)
		if len(b.Flows) >= maxRecords {
			out()
		}
	}
	for r := range a.files.dirty {
		b.Files = append(b.Files, *r)
		delete(a.files.dirty, r)
		if len(b.Files) >= maxRecords {
			out()
		}
	}
	a.files.turn(now)
	out() // even if empty: the server sees that the machine is alive
}
