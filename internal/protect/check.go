// Package protect builds, checks and loads the eBPF protections: small programs
// that make the kernel refuse an operation.
package protect

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// MaxObject caps the size of a compiled protection.
const MaxObject = 1 << 20

// Hooks says what each hook refuses. A protection can use no other.
var Hooks = map[string]string{
	"bprm_check_security": "program launches",
	"file_open":           "file openings",
	"socket_connect":      "outbound connections",
	"socket_sendmsg":      "UDP messages",
	"inet_conn_request":   "inbound connections",
}

// What a protection needs to recognise an operation: reading, never acting.
var helpers = map[asm.BuiltinFunc]bool{
	asm.FnMapLookupElem:      true,
	asm.FnProbeReadKernel:    true,
	asm.FnProbeReadKernelStr: true,
	asm.FnGetCurrentPidTgid:  true,
	asm.FnGetCurrentUidGid:   true,
	asm.FnGetCurrentTask:     true,
	asm.FnGetCurrentComm:     true,
	asm.FnKtimeGetBootNs:     true,
}

// Check reads a compiled protection and makes sure it can only refuse
// operations. The agent trusts nothing else: neither the server nor the model.
func Check(obj []byte) (*ebpf.CollectionSpec, error) {
	if len(obj) > MaxObject {
		return nil, errors.New("the program is too large")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return nil, fmt.Errorf("unreadable program: %w", err)
	}
	if len(spec.Programs) == 0 {
		return nil, errors.New("nothing is blocked: use BLOCK_EXEC, BLOCK_OPEN, BLOCK_CONNECT or BLOCK_ACCEPT")
	}
	seen := map[string]bool{}
	for name, p := range spec.Programs {
		if p.Type != ebpf.LSM || p.AttachType != ebpf.AttachLSMMac || p.Flags != 0 || Hooks[p.AttachTo] == "" {
			return nil, fmt.Errorf("%s: a protection cannot attach to %q", name, p.SectionName)
		}
		if seen[p.AttachTo] {
			return nil, fmt.Errorf("%s: two programs on the same hook", name)
		}
		seen[p.AttachTo] = true
		for i := range p.Instructions {
			switch ins := &p.Instructions[i]; {
			case ins.IsKfuncCall():
				return nil, fmt.Errorf("%s: a protection cannot call kernel functions", name)
			case ins.IsBuiltinCall() && !helpers[asm.BuiltinFunc(ins.Constant)]:
				return nil, fmt.Errorf("%s: a protection cannot call %v", name, asm.BuiltinFunc(ins.Constant))
			}
		}
	}
	for name, m := range spec.Maps {
		data := strings.HasPrefix(name, ".rodata") || name == ".bss" || name == ".data"
		if !data && name != "blocked" && name != "paths" || m.Type != ebpf.Array && m.Type != ebpf.PerCPUArray ||
			m.Pinning != ebpf.PinNone || m.InnerMap != nil || uint64(m.MaxEntries)*uint64(m.ValueSize) > MaxObject {
			return nil, fmt.Errorf("a protection cannot use the map %q", name)
		}
	}
	if spec.Maps["blocked"] == nil || spec.Variables["agent_pid"] == nil {
		return nil, errors.New("this program was not built by bn-server")
	}
	return spec, nil
}
