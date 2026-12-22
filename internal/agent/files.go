package agent

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"boitenoire/internal/probe"
	"boitenoire/internal/proto"
)

// DefaultReads : les fichiers dont la simple lecture mérite d'être gardée.
var DefaultReads = []string{
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/ssh_host_*_key", "/etc/ssl/private/*", "/etc/krb5.keytab",
	"/root/.ssh/id_*", "/root/.ssh/authorized_keys", "/home/*/.ssh/id_*", "/home/*/.ssh/authorized_keys",
	"/root/.aws/credentials", "/home/*/.aws/credentials", "/root/.kube/config", "/home/*/.kube/config",
	"/root/.netrc", "/home/*/.netrc", "/root/.git-credentials", "/home/*/.git-credentials",
	"/etc/boitenoire/*",
}

// defaultIgnore : ce que systemd et udev réécrivent sans cesse pour eux-mêmes.
// /run/systemd/system, où l'on peut installer un service, n'en fait pas partie.
var defaultIgnore = []string{
	"/run/systemd/units/", "/run/systemd/journal/", "/run/systemd/users/", "/run/systemd/sessions/", "/run/systemd/netif/",
	"/run/user/*/systemd/units/", "/run/udev/data/",
}

// FileConfig règle la collecte des accès aux fichiers.
type FileConfig struct {
	Off, AllReads bool
	Reads         []string // motifs de chemins ; * vaut pour une partie d'un nom
	Ignore        []string // motifs à ne pas garder ; un « / » final prend tout le dossier
}

// ParseFiles lit BN_FILES, BN_FILES_READ et BN_FILES_IGNORE. Les motifs sont
// séparés par « : ».
func ParseFiles(mode, reads, ignore string) (c FileConfig, err error) {
	switch mode {
	case "", "1":
	case "0":
		c.Off = true
	case "all":
		c.AllReads = true
	default:
		return c, fmt.Errorf("BN_FILES : %q inconnu (0, 1 ou all)", mode)
	}
	list := func(name, s string) (out []string, err error) {
		for _, p := range strings.Split(s, ":") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			if _, err := path.Match(p, ""); err != nil || p[0] != '/' {
				return nil, fmt.Errorf("%s : %q n'est pas un chemin complet", name, p)
			}
			out = append(out, p)
		}
		return out, nil
	}
	more, add := strings.CutPrefix(strings.TrimSpace(reads), "+")
	if c.Reads, err = list("BN_FILES_READ", more); err != nil {
		return c, err
	}
	if add || strings.TrimSpace(reads) == "" {
		c.Reads = append(c.Reads, DefaultReads...)
	}
	for i, p := range c.Reads {
		if strings.HasSuffix(p, "/") {
			p += "*"
			c.Reads[i] = p
		}
		if _, _, ok := watchName(p); !ok {
			return c, fmt.Errorf("BN_FILES_READ : dans %q, le nom du fichier ou celui de son dossier doit être écrit sans *", p)
		}
	}
	c.Ignore, err = list("BN_FILES_IGNORE", ignore)
	c.Ignore = append(c.Ignore, defaultIgnore...)
	return c, err
}

// watchName tire d'un motif le nom que le noyau peut chercher d'un coup : celui
// du fichier, à défaut celui de son dossier.
func watchName(p string) (name string, dir, ok bool) {
	literal := func(s string) bool { return s != "/" && !strings.ContainsAny(s, `*?[\`) }
	if n := path.Base(p); literal(n) {
		return n, false, true
	}
	n := path.Base(path.Dir(p))
	return n, true, literal(n)
}

func (c *FileConfig) probe() probe.Files {
	f := probe.Files{Off: c.Off, AllReads: c.AllReads}
	for _, p := range c.Reads {
		if n, dir, _ := watchName(p); dir {
			f.Dirs = append(f.Dirs, n)
		} else {
			f.Names = append(f.Names, n)
		}
	}
	return f
}

func (c *FileConfig) mode() string {
	switch {
	case c.Off:
		return "off"
	case c.AllReads:
		return "all"
	}
	return "writes"
}

// watched évite presque toujours de comparer les motifs : le nom suffit.
func (f *files) watched(p string) bool {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return false
	}
	dir := p[:i]
	for _, m := range slices.Concat(f.names[p[i+1:]], f.inDir[dir[strings.LastIndexByte(dir, '/')+1:]]) {
		if ok, _ := path.Match(m, p); ok {
			return true
		}
	}
	return false
}

func (c *FileConfig) ignored(p string) bool {
	for _, m := range c.Ignore {
		q := p
		if d, ok := strings.CutSuffix(m, "/"); ok { // le même nombre de dossiers en tête
			i, n := 0, strings.Count(m, "/")
			for ; i < len(p); i++ {
				if p[i] == '/' {
					if n--; n == 0 {
						break
					}
				}
			}
			if n > 0 {
				continue
			}
			m, q = d, p[:i]
		}
		if ok, _ := path.Match(m, q); ok {
			return true
		}
	}
	return false
}

// ---- regroupement ----

const (
	// Les accès répétés d'un processus à un fichier font une ligne par tranche.
	fileSpan = 5 * 60 * 1000
	// Au-delà, les fichiers d'un dossier, ou d'un processus, sont réunis par
	// dossier : une installation ou une compilation en touche des milliers.
	filesPerDir  = 100
	filesPerProc = 1000
	filesMax     = 100000 // lignes en mémoire
)

type fileKey struct {
	proc          int64
	op, path, old string
}

type files struct {
	cfg   FileConfig
	names map[string][]string // motifs de lecture, par nom de fichier
	inDir map[string][]string // ou par nom de dossier
	since int64
	rows  map[fileKey]*proto.File
	dirs  map[fileKey]int // fichiers cités, par dossier
	procs map[int64]int
	dirty map[*proto.File]bool
}

func newFiles(c FileConfig) *files {
	f := &files{cfg: c, names: map[string][]string{}, inDir: map[string][]string{}, dirty: map[*proto.File]bool{}}
	for _, p := range c.Reads {
		if n, dir, _ := watchName(p); dir {
			f.inDir[n] = append(f.inDir[n], p)
		} else {
			f.names[n] = append(f.names[n], p)
		}
	}
	return f
}

// turn commence une nouvelle tranche quand la précédente est finie.
func (f *files) turn(now int64) {
	if f.rows == nil || now-f.since >= fileSpan || now < f.since || len(f.rows) > filesMax {
		f.since, f.rows, f.dirs, f.procs = now, map[fileKey]*proto.File{}, map[fileKey]int{}, map[int64]int{}
	}
}

var fileOps = map[probe.FileOp]string{probe.FileRead: "read", probe.FileWrite: "write", probe.FileCreate: "create", probe.FileRename: "rename", probe.FileDelete: "delete"}

func (a *Agent) file(e *probe.File) {
	f := a.files
	c := &f.cfg
	p := strings.ToValidUTF8(e.Path, "?")
	watched := f.watched(p) || e.Old != "" && f.watched(e.Old)
	switch {
	case e.Op == probe.FileRead && !watched && !c.AllReads:
		return // même nom qu'un fichier surveillé, mais ailleurs
	case strings.HasPrefix(p, "/proc/") && !strings.HasPrefix(p, "/proc/sys/"):
		return
	case !watched && c.ignored(p) && (e.Old == "" || c.ignored(e.Old)):
		return
	}
	id := a.procID(e.PID, e.Start)
	if strings.HasPrefix(p, "/var/lib/boitenoire/") {
		// La base du serveur, quand il est sur la même machine. Un autre
		// programme qui y touche est gardé.
		if q := a.procs[id]; q != nil && filepath.Base(q.Exe) == "bn-server" {
			return
		}
	}
	f.turn(a.ms(e.TS))
	k := fileKey{id, fileOps[e.Op], p, strings.ToValidUTF8(e.Old, "?")}
	r := f.rows[k]
	if r == nil {
		// Ce qui touche à la configuration du système est toujours cité.
		if !watched && !strings.HasPrefix(p, "/etc/") {
			dir := fileKey{proc: id, op: k.op, path: p[:strings.LastIndexByte(p, '/')+1]}
			if f.dirs[dir] >= filesPerDir || f.procs[id] >= filesPerProc {
				k = dir
				r = f.rows[k]
			} else {
				f.dirs[dir]++
				f.procs[id]++
			}
		}
	}
	at := a.ms(e.TS)
	if r == nil {
		r = &proto.File{ID: a.id("f", f.since, k), Proc: id, PID: e.PID, User: a.user(e.UID), Comm: strings.ToValidUTF8(e.Comm, "?"), Op: k.op, Path: k.path, Old: k.old, Start: at}
		f.rows[k] = r
	}
	r.Start, r.End, r.Count = min(r.Start, at), max(r.End, at), r.Count+1
	f.dirty[r] = true
}
