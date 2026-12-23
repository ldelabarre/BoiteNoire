package protect

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Supported says why this kernel cannot apply protections; nil: it can.
func Supported() error {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err == nil && !strings.Contains(","+strings.TrimSpace(string(b))+",", ",bpf,") {
		return errors.New("the BPF LSM is not enabled on this kernel")
	}
	return nil // unreadable: loading will tell
}

// Active is a protection in force. It lasts until Close, or until the process
// that loaded it ends.
type Active struct {
	coll  *ebpf.Collection
	links []link.Link
}

// Load checks a compiled protection and puts it in force.
func Load(obj []byte) (*Active, error) {
	spec, err := Check(obj)
	if err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("memlock: %w", err)
	}
	if err := spec.Variables["agent_pid"].Set(uint32(os.Getpid())); err != nil {
		return nil, err
	}
	a := &Active{}
	if a.coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("the kernel refuses the program: %w", err)
	}
	for name, p := range a.coll.Programs {
		l, err := link.AttachLSM(link.LSMOptions{Program: p})
		if err != nil {
			a.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		a.links = append(a.links, l)
	}
	return a, nil
}

// Blocked returns the number of operations refused, and when the last one was,
// in ns since the machine booted.
func (a *Active) Blocked() (count, last uint64) {
	var v struct{ Count, Last uint64 }
	a.coll.Maps["blocked"].Lookup(uint32(0), &v)
	return v.Count, v.Last
}

func (a *Active) Close() {
	for _, l := range a.links {
		l.Close()
	}
	a.coll.Close()
}
