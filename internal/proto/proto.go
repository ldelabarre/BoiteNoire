// Package proto décrit ce que l'agent envoie au serveur.
//
// Toutes les dates sont en millisecondes Unix. Procs, Conns et Files portent un état
// complet, que le serveur fusionne par identifiant ; Flows et Lost sont des
// incréments, que le serveur n'applique qu'une fois par lot (Batch.ID).
package proto

const Version = 1

// MaxBody borne la taille d'un lot décompressé.
const MaxBody = 64 << 20

type Batch struct {
	Version   int        `json:"v"`
	ID        string     `json:"id"`
	SentAt    int64      `json:"sent"`
	Epoch     int64      `json:"epoch"` // démarrage de l'agent : un nouveau clôt ce que l'ancien a laissé ouvert
	Host      Host       `json:"host"`
	Procs     []Proc     `json:"procs,omitempty"`
	Conns     []Conn     `json:"conns,omitempty"`
	Flows     []Flow     `json:"flows,omitempty"`
	Listeners []Listener `json:"listeners,omitempty"`
	Metrics   []Metric   `json:"metrics,omitempty"`
	Files     []File     `json:"files,omitempty"`
	Lost      uint64     `json:"lost,omitempty"` // événements perdus depuis le lot précédent
}

type Host struct {
	MachineID string   `json:"machine_id"` // condensat de /etc/machine-id
	Name      string   `json:"name"`
	OS        string   `json:"os"`
	Kernel    string   `json:"kernel"`
	CPUs      int      `json:"cpus"`
	MemKB     int64    `json:"mem_kb"`
	Boot      int64    `json:"boot"`
	Agent     string   `json:"agent"`
	Missing   []string `json:"missing,omitempty"` // ce que le noyau ne permet pas de collecter
	Files     string   `json:"files,omitempty"`   // collecte des fichiers : off, writes, all ; vide avant qu'elle existe
	Addrs     []string `json:"addrs"`             // sans les adresses de bouclage
}

type Proc struct {
	ID     int64  `json:"id"` // 53 bits, exact en JavaScript
	Parent int64  `json:"parent,omitempty"`
	PID    uint32 `json:"pid"`
	PPID   uint32 `json:"ppid"`
	User   string `json:"user"`
	Login  string `json:"login,omitempty"` // utilisateur de la session d'origine (sudo, su)
	Comm   string `json:"comm"`
	Exe    string `json:"exe,omitempty"`
	Cmd    string `json:"cmd,omitempty"`
	Unit   string `json:"unit,omitempty"` // service systemd ou conteneur
	Start  int64  `json:"start"`
	End    int64  `json:"end,omitempty"`
	Exec   bool   `json:"exec,omitempty"` // a lancé un programme (sinon simple fork)
	Code   int    `json:"code,omitempty"`
	Signal int    `json:"signal,omitempty"`
	OOM    bool   `json:"oom,omitempty"`
}

// File réunit les accès de même nature d'un processus à un fichier, sur
// quelques minutes. Un Path qui finit par « / » réunit de même tous les autres
// fichiers d'un dossier, quand le processus en touche trop pour les citer.
type File struct {
	ID    int64  `json:"id"`
	Proc  int64  `json:"proc"`
	PID   uint32 `json:"pid"`
	User  string `json:"user"`
	Comm  string `json:"comm"`
	Op    string `json:"op"` // read, write, create, rename, delete
	Path  string `json:"path"`
	Old   string `json:"old,omitempty"` // rename : ancien nom ; create : cible du lien
	Start int64  `json:"start"`
	End   int64  `json:"end"`
	Count int64  `json:"count"`
}

type Conn struct {
	ID       int64  `json:"id"`
	Proto    string `json:"proto"` // tcp, udp
	In       bool   `json:"in,omitempty"`
	LAddr    string `json:"laddr"`
	LPort    uint16 `json:"lport"`
	RAddr    string `json:"raddr"`
	RPort    uint16 `json:"rport"`
	PID      uint32 `json:"pid,omitempty"`
	Proc     int64  `json:"proc,omitempty"`
	Comm     string `json:"comm,omitempty"`
	Start    int64  `json:"start"`
	End      int64  `json:"end,omitempty"`
	Failed   bool   `json:"failed,omitempty"`
	Err      string `json:"err,omitempty"`
	Tx       int64  `json:"tx,omitempty"`
	Rx       int64  `json:"rx,omitempty"`
	Existing bool   `json:"existing,omitempty"` // déjà ouverte au démarrage de l'agent
}

// Flow cumule les échanges d'une minute. Port est celui du service : distant
// pour une connexion sortante, local pour une entrante.
type Flow struct {
	Minute int64  `json:"min"`
	In     bool   `json:"in,omitempty"`
	Proto  string `json:"proto"`
	RAddr  string `json:"raddr"`
	Port   uint16 `json:"port"`
	Comm   string `json:"comm,omitempty"`
	Conns  int64  `json:"conns,omitempty"`
	Fails  int64  `json:"fails,omitempty"`
	Tx     int64  `json:"tx,omitempty"`
	Rx     int64  `json:"rx,omitempty"`
}

type Listener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  uint16 `json:"port"`
	PID   uint32 `json:"pid,omitempty"`
	Proc  int64  `json:"proc,omitempty"`
	Comm  string `json:"comm,omitempty"`
	Seen  int64  `json:"seen"`
}

type Metric struct {
	TS     int64   `json:"ts"`
	CPU    float64 `json:"cpu"` // % de la machine entière
	MemPct float64 `json:"mem"`
	Load   float64 `json:"load"`
}
