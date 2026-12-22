package agent

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// procStat est ce que /proc/PID/stat dit d'un processus.
type procStat struct {
	pid, ppid uint32
	comm      string
	start     uint64 // ns depuis le démarrage, au centième de seconde
}

const tick = 1e7 // USER_HZ vaut 100 sur toutes les architectures visées

func readStat(pid uint32) (procStat, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	i, j := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if err != nil || i < 0 || j < i {
		return procStat{}, false
	}
	f := strings.Fields(string(b[j+1:]))
	if len(f) < 20 {
		return procStat{}, false
	}
	ppid, _ := strconv.ParseUint(f[1], 10, 32)
	start, _ := strconv.ParseUint(f[19], 10, 64)
	return procStat{pid: pid, ppid: uint32(ppid), comm: string(b[i+1 : j]), start: start * tick}, true
}

func pids() (out []uint32) {
	d, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	for _, n := range names {
		if v, err := strconv.ParseUint(n, 10, 32); err == nil {
			out = append(out, uint32(v))
		}
	}
	return out
}

func procArgs(pid uint32) ([]string, bool) {
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/cmdline")
	cut := len(b) > 4095
	if cut {
		b = b[:4095]
	}
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil, false
	}
	return strings.Split(string(b), "\x00"), cut
}

func procUIDs(pid uint32) (uid, login uint32) {
	dir := "/proc/" + strconv.Itoa(int(pid))
	b, _ := os.ReadFile(dir + "/status")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 2 && f[0] == "Uid:" {
			v, _ := strconv.ParseUint(f[2], 10, 32)
			uid = uint32(v)
		}
	}
	login = ^uint32(0)
	if b, err := os.ReadFile(dir + "/loginuid"); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32); err == nil {
			login = uint32(v)
		}
	}
	return uid, login
}

func procCgroup(pid uint32) string {
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/cgroup")
	for _, l := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(l, "0::"); ok {
			return filepath.Base(p)
		}
	}
	return ""
}

func netnsOf(pid string) uint32 {
	s, _ := os.Readlink("/proc/" + pid + "/ns/net")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "net:["), "]")
	v, _ := strconv.ParseUint(s, 10, 32)
	return uint32(v)
}

// socketOwners associe l'inode de chaque socket ouvert à un processus.
func socketOwners() map[uint64]uint32 {
	out := map[uint64]uint32{}
	for _, pid := range pids() {
		dir := "/proc/" + strconv.Itoa(int(pid)) + "/fd/"
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		for _, n := range names {
			l, err := os.Readlink(dir + n)
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino, _ := strconv.ParseUint(l[8:len(l)-1], 10, 64)
			// Un socket hérité appartient aussi aux enfants : on retient le
			// plus ancien des processus, en général le service lui-même.
			if old, ok := out[ino]; !ok || pid < old {
				out[ino] = pid
			}
		}
	}
	return out
}

type listenSock struct {
	proto string
	addr  netip.AddrPort
	inode uint64
}

// listenSockets lit les ports en écoute dans l'espace réseau de pid.
func listenSockets(pid string) (out []listenSock) {
	for _, p := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/" + pid + "/net/" + p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			w := strings.Fields(sc.Text())
			if len(w) < 10 {
				continue
			}
			// 0A : LISTEN. En UDP, 07 et pas d'adresse distante.
			if p[0] == 't' && w[3] != "0A" || p[0] == 'u' && (w[3] != "07" || strings.Trim(w[2], "0:") != "") {
				continue
			}
			a, ok := hexAddr(w[1])
			if !ok || a.Port() == 0 {
				continue
			}
			ino, _ := strconv.ParseUint(w[9], 10, 64)
			out = append(out, listenSock{p[:3], a, ino})
		}
		f.Close()
	}
	return out
}

// hexAddr lit l'écriture de /proc/net/tcp : mots de 32 bits petit-boutistes.
func hexAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || err2 != nil || len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
}

// localAddrs lit les adresses d'un espace réseau sans y entrer.
func localAddrs(pid string) (out []netip.Addr) {
	b, _ := os.ReadFile("/proc/" + pid + "/net/fib_trie")
	var last string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if s, ok := strings.CutPrefix(l, "|-- "); ok {
			last = s
		} else if l == "/32 host LOCAL" {
			if a, err := netip.ParseAddr(last); err == nil {
				out = append(out, a)
			}
		}
	}
	b, _ = os.ReadFile("/proc/" + pid + "/net/if_inet6")
	for _, l := range strings.Split(string(b), "\n") {
		if len(l) < 32 {
			continue
		}
		if h, err := hex.DecodeString(l[:32]); err == nil {
			a, _ := netip.AddrFromSlice(h)
			out = append(out, a)
		}
	}
	return out
}

func usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && !a.IsMulticast()
}

func osName() string {
	b, _ := os.ReadFile("/etc/os-release")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "Linux"
}

func meminfo() (total, avail int64) {
	b, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 {
			v, _ := strconv.ParseInt(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				total = v
			case "MemAvailable:":
				avail = v
			}
		}
	}
	return total, avail
}

// cpuTimes renvoie les temps occupé et total depuis le démarrage.
func cpuTimes() (busy, total uint64) {
	b, _ := os.ReadFile("/proc/stat")
	l, _, _ := strings.Cut(string(b), "\n")
	for i, s := range strings.Fields(l) {
		if i == 0 || i > 8 { // guest est déjà compté dans user
			continue
		}
		v, _ := strconv.ParseUint(s, 10, 64)
		total += v
		if i != 4 && i != 5 { // idle, iowait
			busy += v
		}
	}
	return busy, total
}

func loadavg() float64 {
	b, _ := os.ReadFile("/proc/loadavg")
	s, _, _ := strings.Cut(string(b), " ")
	v, _ := strconv.ParseFloat(s, 64)
	return v
}
