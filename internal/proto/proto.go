// Package proto describes what the agent sends to the server.
//
// All dates are in Unix milliseconds. Procs, Conns and Files carry a complete
// state, which the server merges by identifier; Flows and Lost are increments,
// which the server applies only once per batch (Batch.ID).
package proto

const Version = 1

// MaxBody caps the size of an uncompressed batch.
const MaxBody = 64 << 20

type Batch struct {
	Version   int        `json:"v"`
	ID        string     `json:"id"`
	SentAt    int64      `json:"sent"`
	Epoch     int64      `json:"epoch"` // agent start time: a new one closes what the old one left open
	Host      Host       `json:"host"`
	Procs     []Proc     `json:"procs,omitempty"`
	Conns     []Conn     `json:"conns,omitempty"`
	Flows     []Flow     `json:"flows,omitempty"`
	Listeners []Listener `json:"listeners,omitempty"`
	Metrics   []Metric   `json:"metrics,omitempty"`
	Files     []File     `json:"files,omitempty"`
	Lost      uint64     `json:"lost,omitempty"` // events lost since the previous batch
}

type Host struct {
	MachineID string   `json:"machine_id"` // hash of /etc/machine-id
	Name      string   `json:"name"`
	OS        string   `json:"os"`
	Kernel    string   `json:"kernel"`
	CPUs      int      `json:"cpus"`
	MemKB     int64    `json:"mem_kb"`
	Boot      int64    `json:"boot"`
	Agent     string   `json:"agent"`
	Missing   []string `json:"missing,omitempty"` // what the kernel does not support collecting
	Files     string   `json:"files,omitempty"`   // file collection: off, writes, all; empty before it existed
	Protect   string   `json:"protect,omitempty"` // eBPF protections: on, off, none (the kernel cannot); empty before they existed
	Addrs     []string `json:"addrs"`             // without loopback addresses
}

type Proc struct {
	ID     int64  `json:"id"` // 53 bits, exact in JavaScript
	Parent int64  `json:"parent,omitempty"`
	PID    uint32 `json:"pid"`
	PPID   uint32 `json:"ppid"`
	User   string `json:"user"`
	Login  string `json:"login,omitempty"` // user of the original session (sudo, su)
	Comm   string `json:"comm"`
	Exe    string `json:"exe,omitempty"`
	Real   string `json:"real,omitempty"` // Exe as an absolute path, symbolic links resolved
	Bin    string `json:"bin,omitempty"`  // program actually running: for a script, its interpreter
	Cmd    string `json:"cmd,omitempty"`
	Unit   string `json:"unit,omitempty"` // systemd service or container
	Start  int64  `json:"start"`
	End    int64  `json:"end,omitempty"`
	Exec   bool   `json:"exec,omitempty"` // launched a program (otherwise a plain fork)
	Code   int    `json:"code,omitempty"`
	Signal int    `json:"signal,omitempty"`
	OOM    bool   `json:"oom,omitempty"`
}

// File groups the accesses of the same kind by a process to a file, over a few
// minutes. A Path ending in "/" likewise groups all the other files of a
// directory, when the process touches too many to list them.
type File struct {
	ID    int64  `json:"id"`
	Proc  int64  `json:"proc"`
	PID   uint32 `json:"pid"`
	User  string `json:"user"`
	Comm  string `json:"comm"`
	Op    string `json:"op"` // read, write, create, rename, delete
	Path  string `json:"path"`
	Old   string `json:"old,omitempty"` // rename: old name; create: link target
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
	Existing bool   `json:"existing,omitempty"` // already open when the agent started
}

// Flow accumulates the traffic of one minute. Port is that of the service: remote
// for an outbound connection, local for an inbound one.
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
	CPU    float64 `json:"cpu"` // % of the whole machine
	MemPct float64 `json:"mem"`
	Load   float64 `json:"load"`
}

// ---- eBPF protections ----
// The agent asks for its protections at regular intervals, and says at the same
// time what it is doing with those it knows. The server never contacts it.

type ProtectReport struct {
	Version   int          `json:"v"`
	MachineID string       `json:"machine_id"`
	Known     []Protection `json:"known"`
}

// Protection is the state of a protection on the machine.
type Protection struct {
	ID      int64  `json:"id"`
	Error   string `json:"error,omitempty"` // refused by the agent or the kernel; empty: in force
	Since   int64  `json:"since"`           // when it was loaded: Blocked starts again from zero
	Blocked uint64 `json:"blocked,omitempty"`
	Last    int64  `json:"last,omitempty"` // last operation refused
}

// ProtectOrders lists all the protections wanted on the machine: the agent
// removes the others.
type ProtectOrders struct {
	Wanted []ProtectOrder `json:"wanted"`
}

type ProtectOrder struct {
	ID     int64  `json:"id"`
	Left   int64  `json:"left"`             // ms before it expires; 0: permanent
	Object []byte `json:"object,omitempty"` // compiled program, unless the agent already knows it
}
