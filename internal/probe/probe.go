// Package probe charge les sondes eBPF et traduit leurs événements.
package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"slices"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

type Kind uint32

const (
	Fork Kind = iota + 1
	Exec
	Exit
	OOM
	TCPOpen
	TCPOwner
	TCPClose
	TCPFail
)

type Proc struct {
	Kind          Kind
	PID, PPID     uint32
	TS            uint64 // ns depuis le démarrage de la machine
	Start, PStart uint64
	UID, LoginUID uint32
	ExitCode      int32
	NetNS         uint32
	Comm, Cgroup  string
	File          string
	Args          []string
	Truncated     bool
}

type Conn struct {
	Kind         Kind
	Err          int32
	TS, SK       uint64
	Tx, Rx       uint64
	Start        uint64
	PStart       uint64
	PID, NetNS   uint32
	Inbound      bool
	Laddr, Raddr netip.AddrPort
	Comm         string
	Inode        uint64 // connexions préexistantes seulement
}

type Bytes struct{ SK, Start, Tx, Rx uint64 }

type UDP struct {
	PID, NetNS   uint32
	Laddr, Raddr netip.AddrPort
	First, Last  uint64
	Tx, Rx       uint64
	PStart       uint64
	FirstRx      bool
	Comm         string
}

// FileOp est ce qu'un programme a fait d'un fichier.
type FileOp uint32

const (
	FileRead FileOp = iota + 1
	FileWrite
	FileCreate
	FileRename
	FileDelete
)

type File struct {
	Op        FileOp
	PID, UID  uint32
	TS, Start uint64
	Comm      string
	Path      string // un « … » en tête : trop long, il manque le début
	Old       string // ancien nom, ou cible d'un lien
}

// Files règle la collecte des accès aux fichiers.
type Files struct {
	Off      bool
	AllReads bool
	// Lectures à signaler : noms de fichiers, et noms de dossiers dont tous
	// les fichiers comptent. L'appelant vérifie ensuite le chemin entier.
	Names, Dirs []string
}

type Probe struct {
	objs   bpfObjects
	links  []link.Link
	reader *ringbuf.Reader
	files  *ringbuf.Reader // nil : pas de collecte des fichiers
	bytes  *link.Iter
	seed   *link.Iter
	// Missing nomme les sondes facultatives que ce noyau refuse.
	Missing []string
}

func Open(files Files) (*Probe, error) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return nil, errors.New("ce noyau n'expose pas BTF (/sys/kernel/btf/vmlinux) : Linux 5.8 ou plus avec CONFIG_DEBUG_INFO_BTF est nécessaire")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("memlock : %w", err)
	}
	spec, err := loadBpf()
	if err != nil {
		return nil, err
	}
	p := &Probe{}

	// Les sondes facultatives sont chargées à part, avec les mêmes tables.
	optional := map[string]*ebpf.ProgramSpec{}
	for _, n := range []string{"on_accept_old", "on_accept", "on_udp_send", "on_udp6_send", "on_udp_recv", "on_oom", "read_existing",
		"on_file_open", "on_path_unlink", "on_unlink", "on_path_rename", "on_rename", "on_path_link", "on_link", "on_path_symlink", "on_symlink"} {
		optional[n] = spec.Programs[n]
		delete(spec.Programs, n)
	}
	if files.Off {
		spec.Maps["file_events"].MaxEntries = uint32(os.Getpagesize())
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("chargement des sondes : %w", err)
	}
	m := coll.Maps
	p.objs.bpfMaps = bpfMaps{Events: m["events"], Live: m["live"], Lost: m["lost"], Scratch: m["scratch"], Udp: m["udp"],
		FileConfig: m["file_config"], FileEvents: m["file_events"], FileNames: m["file_names"], FileScratch: m["file_scratch"], FileWait: m["file_wait"]}
	ok := false
	defer func() {
		if !ok {
			p.Close()
		}
	}()

	if p.reader, err = ringbuf.NewReader(p.objs.Events); err != nil {
		return nil, err
	}
	for _, n := range []string{"on_state", "on_fork", "on_exec", "on_exit"} {
		l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[n]})
		if err != nil {
			return nil, fmt.Errorf("sonde %s : %w", n, err)
		}
		p.links = append(p.links, l)
	}
	if p.bytes, err = link.AttachIter(link.IterOptions{Program: coll.Programs["read_bytes"], Map: p.objs.Live}); err != nil {
		return nil, fmt.Errorf("itérateur des connexions : %w", err)
	}

	load := func(n string) (*ebpf.Program, error) {
		s := optional[n]
		for i := range s.Instructions {
			ins := &s.Instructions[i]
			if ins.IsLoadFromMap() {
				if mp := m[ins.Reference()]; mp != nil {
					if err := ins.AssociateMap(mp); err != nil {
						return nil, err
					}
				}
			}
		}
		return ebpf.NewProgram(s)
	}
	attach := func(n string) error {
		prog, err := load(n)
		if err != nil {
			return err
		}
		defer prog.Close()
		var l link.Link
		if n == "on_oom" {
			l, err = link.Tracepoint("oom", "mark_victim", prog, nil)
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: prog})
		}
		if err == nil {
			p.links = append(p.links, l)
		}
		return err
	}
	if attach("on_accept_old") != nil {
		if err := attach("on_accept"); err != nil {
			p.miss("programme des connexions entrantes", err)
		}
	}
	for _, o := range [][2]string{{"on_udp_send", "échanges UDP émis"}, {"on_udp_recv", "échanges UDP reçus"}, {"on_udp6_send", "échanges UDP IPv6 émis"}, {"on_oom", "processus tués faute de mémoire"}} {
		if err := attach(o[0]); err != nil {
			p.miss(o[1], err)
		}
	}
	prog, err := load("read_existing")
	if err == nil {
		p.seed, err = link.AttachIter(link.IterOptions{Program: prog})
		prog.Close()
	}
	if err != nil {
		p.miss("connexions ouvertes avant l'agent", err)
	}
	if !files.Off {
		if err := p.openFiles(files, attach); err != nil {
			return nil, err
		}
	}
	ok = true
	return p, nil
}

func (p *Probe) openFiles(c Files, attach func(string) error) error {
	for bit, l := range map[uint32][]string{1: c.Names, 2: c.Dirs} {
		for _, n := range l {
			var k bpfFileName
			for i := range min(len(n), len(k.S)-1) { // le noyau coupe de même
				k.S[i] = int8(n[i])
			}
			var v uint32
			p.objs.FileNames.Lookup(&k, &v)
			if err := p.objs.FileNames.Put(&k, v|bit); err != nil {
				return fmt.Errorf("fichiers surveillés en lecture : %w", err)
			}
		}
	}
	conf := bpfFileConf{Self: uint32(os.Getpid())}
	if c.AllReads {
		conf.AllReads = 1
	}
	if err := p.objs.FileConfig.Put(uint32(0), &conf); err != nil {
		return err
	}
	var err error
	if p.files, err = ringbuf.NewReader(p.objs.FileEvents); err != nil {
		return err
	}
	if err := attach("on_file_open"); err != nil {
		p.miss("fichiers ouverts", err)
	}
	for _, o := range [][3]string{{"on_unlink", "on_path_unlink", "fichiers supprimés"}, {"on_rename", "on_path_rename", "fichiers renommés"},
		{"on_link", "on_path_link", "liens physiques créés"}, {"on_symlink", "on_path_symlink", "liens symboliques créés"}} {
		if err := errors.Join(attach(o[0]), attach(o[1])); err != nil {
			p.miss(o[2], err)
		}
	}
	return nil
}

// WakeFiles livre à ReadFile ce qui attend : le noyau ne réveille pas l'agent
// pour chaque accès.
func (p *Probe) WakeFiles() {
	if p.files != nil {
		p.files.Flush()
	}
}

// ReadFile bloque jusqu'à l'accès suivant à un fichier. Il renvoie
// ringbuf.ErrFlushed quand WakeFiles a tout livré.
func (p *Probe) ReadFile(rec *ringbuf.Record) (*File, error) {
	if p.files == nil {
		return nil, ringbuf.ErrClosed
	}
	if err := p.files.ReadInto(rec); err != nil {
		return nil, err
	}
	b := rec.RawSample
	const head = unsafe.Offsetof(bpfFileEvent{}.Paths)
	if len(b) < int(head) {
		return nil, fmt.Errorf("événement fichier de %d octets", len(b))
	}
	var e bpfFileEvent
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&e)), head), b)
	b = b[head:]
	if int(e.Len1)+int(e.Len2) > len(b) {
		return nil, errors.New("événement fichier incomplet")
	}
	f := &File{Op: FileOp(e.Op), PID: e.Pid, UID: e.Uid, TS: e.Ts, Start: e.Start, Comm: cstr(e.Comm[:]), Path: joinPath(b[:e.Len1], e.Cut1 != 0)}
	if e.Len2 > 0 {
		old := b[e.Len1:][:e.Len2]
		if e.Raw2 != 0 {
			f.Old = cstr(old)
		} else {
			f.Old = joinPath(old, e.Cut2 != 0)
		}
	}
	return f, nil
}

// joinPath remet dans l'ordre les noms que le noyau donne du fichier vers la racine.
func joinPath(b []byte, cut bool) string {
	parts := bytes.Split(bytes.TrimSuffix(b, []byte{0}), []byte{0})
	slices.Reverse(parts)
	s := "/" + string(bytes.Join(parts, []byte("/")))
	if cut {
		s = "…" + s
	}
	return s
}

func (p *Probe) miss(what string, err error) {
	log.Printf("sonde facultative refusée par le noyau, %s : %v", what, err)
	p.Missing = append(p.Missing, what)
}

func (p *Probe) Close() {
	if p.reader != nil {
		p.reader.Close()
	}
	if p.files != nil {
		p.files.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	if p.bytes != nil {
		p.bytes.Close()
	}
	if p.seed != nil {
		p.seed.Close()
	}
	for _, m := range []*ebpf.Map{p.objs.Events, p.objs.Live, p.objs.Lost, p.objs.Scratch, p.objs.Udp,
		p.objs.FileConfig, p.objs.FileEvents, p.objs.FileNames, p.objs.FileScratch, p.objs.FileWait} {
		if m != nil {
			m.Close()
		}
	}
}

// Read bloque jusqu'à l'événement suivant : un *Proc ou un *Conn.
func (p *Probe) Read(rec *ringbuf.Record) (any, error) {
	if err := p.reader.ReadInto(rec); err != nil {
		return nil, err
	}
	b := rec.RawSample
	if len(b) < 8 {
		return nil, fmt.Errorf("événement de %d octets", len(b))
	}
	if k := Kind(binary.NativeEndian.Uint32(b)); k >= TCPOpen {
		if len(b) < int(unsafe.Sizeof(bpfConnEvent{})) {
			return nil, fmt.Errorf("événement réseau de %d octets", len(b))
		}
		e := (*bpfConnEvent)(unsafe.Pointer(&b[0]))
		c := conn(&e.C)
		c.Kind, c.Err, c.TS, c.SK, c.Tx, c.Rx = k, e.Err, e.Ts, e.Sk, e.Tx, e.Rx
		return c, nil
	}
	var e bpfProcEvent
	if len(b) < int(unsafe.Offsetof(e.File)) {
		return nil, fmt.Errorf("événement processus de %d octets", len(b))
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&e)), unsafe.Sizeof(e)), b)
	r := &Proc{Kind: Kind(e.Kind), PID: e.Pid, PPID: e.Ppid, TS: e.Ts, Start: e.Start, PStart: e.Pstart,
		UID: e.Uid, LoginUID: e.Loginuid, ExitCode: e.ExitCode, NetNS: e.Netns, Comm: cstr(e.Comm[:]), Cgroup: cstr(e.Cgroup[:])}
	if r.Kind == Exec {
		r.File = cstr(e.File[:])
		n := min(int(e.ArgsLen), len(e.Args)-1)
		r.Truncated = int(e.ArgsLen) > n
		if a := bytes.TrimRight(unsafe.Slice((*byte)(unsafe.Pointer(&e.Args[0])), n), "\x00"); len(a) > 0 {
			for _, s := range bytes.Split(a, []byte{0}) {
				r.Args = append(r.Args, string(s))
			}
		}
	}
	return r, nil
}

// Bytes lit les compteurs de toutes les connexions TCP ouvertes.
func (p *Probe) Bytes() ([]Bytes, error) {
	return readIter[Bytes](p.bytes)
}

// Existing inscrit et renvoie les connexions TCP déjà ouvertes dans l'espace
// réseau du thread appelant.
func (p *Probe) Existing() ([]*Conn, error) {
	if p.seed == nil {
		return nil, nil
	}
	raw, err := readIter[bpfSeed](p.seed)
	out := make([]*Conn, len(raw))
	for i := range raw {
		s := &raw[i]
		out[i] = conn(&s.C)
		out[i].SK, out[i].Inode, out[i].Tx, out[i].Rx = s.Sk, s.Inode, s.Tx, s.Rx
	}
	return out, err
}

func readIter[T any](it *link.Iter) ([]T, error) {
	r, err := it.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var z T
	n := len(b) / int(unsafe.Sizeof(z))
	out := make([]T, n)
	if n > 0 {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&out[0])), n*int(unsafe.Sizeof(z))), b)
	}
	return out, nil
}

// UDP renvoie les échanges UDP en cours et oublie ceux muets depuis idle ns.
func (p *Probe) UDP(now, idle uint64) (out []UDP, err error) {
	var k bpfUdpKey
	var v bpfUdpVal
	var old []bpfUdpKey
	it := p.objs.Udp.Iterate()
	for it.Next(&k, &v) {
		out = append(out, UDP{PID: k.Pid, NetNS: k.Netns, First: v.First, Last: v.Last, Tx: v.Tx, Rx: v.Rx, PStart: v.Pstart,
			FirstRx: v.FirstRx != 0, Comm: cstr(v.Comm[:]),
			Laddr: netip.AddrPortFrom(addr(k.Family, v.Laddr), k.Lport), Raddr: netip.AddrPortFrom(addr(k.Family, k.Raddr), k.Rport)})
		if now > v.Last && now-v.Last > idle {
			old = append(old, k)
		}
	}
	for i := range old {
		p.objs.Udp.Delete(&old[i])
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return out, err
	}
	return out, nil
}

// Lost compte les événements perdus, faute de place, depuis le chargement.
func (p *Probe) Lost() (n uint64) {
	var v []uint64
	if p.objs.Lost.Lookup(uint32(0), &v) == nil {
		for _, x := range v {
			n += x
		}
	}
	return n
}

func conn(c *bpfConn) *Conn {
	return &Conn{Start: c.Start, PStart: c.Pstart, PID: c.Pid, NetNS: c.Netns, Inbound: c.Inbound != 0, Comm: cstr(c.Comm[:]),
		Laddr: netip.AddrPortFrom(addr(c.Family, c.Laddr), c.Lport), Raddr: netip.AddrPortFrom(addr(c.Family, c.Raddr), c.Rport)}
}

func addr(family uint16, a [16]uint8) netip.Addr {
	if family == 2 {
		return netip.AddrFrom4([4]byte(a[:4]))
	}
	return netip.AddrFrom16(a).Unmap()
}

func cstr[T int8 | uint8](s []T) string {
	b := unsafe.Slice((*byte)(unsafe.Pointer(&s[0])), len(s))
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
