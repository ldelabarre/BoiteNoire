package protect

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func compile(t *testing.T, src string) ([]byte, error) {
	t.Helper()
	if err := Compiler(); err != nil {
		t.Skip(err)
	}
	return Compile(context.Background(), src)
}

const everyHook = `// all the hooks
BLOCK_EXEC(program)
{
	if (path_is(program, "/tmp/#evil") && current_is("/usr/bin/bash"))
		return DENY;
	if (path_under(program, "/tmp/x/") || name_is(program, "miner"))
		return DENY;
	return ALLOW;
}
BLOCK_OPEN(file)
{
	return path_is(file, "/etc/shadow") && uid() != 0 && for_writing(file) ? DENY : ALLOW;
}
BLOCK_CONNECT(remote)
{
	if (remote_is(remote, IP4(203, 0, 113, 9)) && remote_port(remote) == 4444)
		return DENY;
	return remote_is(remote, IP6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)) ? DENY : ALLOW;
}
BLOCK_ACCEPT(remote)
{
	return remote_is(remote, IP4(203, 0, 113, 9)) && local_port(remote) == 22 ? DENY : ALLOW;
}
`

func TestCompile(t *testing.T) {
	obj, err := compile(t, everyHook)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := Check(obj)
	if err != nil || len(spec.Programs) != len(Hooks) {
		t.Fatalf("%v, %v", spec, err)
	}
	if p := Paths(everyHook); !slices.Equal(p, []string{"/tmp/#evil", "/usr/bin/bash", "/tmp/x/", "/etc/shadow"}) {
		t.Errorf("paths: %q", p)
	}
}

func TestSourceErrors(t *testing.T) {
	const ok = "BLOCK_EXEC(p) { return DENY; }\n"
	for src, want := range map[string]string{
		"":                         "nothing is blocked",
		"// BLOCK_EXEC(p) {}":      "nothing is blocked",
		ok + `#include "/etc/x"`:   "not allowed",
		ok + "/* */ #include </x>": "not allowed",
		ok + "%:include </x>":      "not allowed",
		ok + "// \\\n#define x":    "backslash",
		ok + "int x \\\n;":         "not allowed",
		ok + `SEC("kprobe/x") int f(void *c) { return 0; }`:        "not allowed",
		ok + `__attribute__((section("x"))) int f() { return 0; }`: "not allowed",
		ok + `[ [gnu::section("x")]] int f() { return 0; }`:        "not allowed",
		ok + `/* open`:                                              "not closed",
		ok + `char *x = "a;`:                                        "not closed",
		"BLOCK_EXEC(p) { return nothing(p); }":                      "nothing",
		"BLOCK_EXEC(p) { return path_under(p, \"/tmp\"); }":         "must end with /",
		"BLOCK_EXEC(p) { return name_is(p, \"\"); }":                "empty or too long",
		"BLOCK_EXEC(p) { bpf_send_signal(9); return DENY; }":        "cannot call",
		"BLOCK_EXEC(p) { bpf_override_return(0, 1); return DENY; }": "cannot call",
	} {
		_, err := compile(t, src)
		if e, ok := errors.AsType[ErrSource](err); !ok || !strings.Contains(string(e), want) {
			t.Errorf("%q: got %v, want %q", src, err, want)
		}
	}
}

func TestCheckRefusesOthers(t *testing.T) {
	if _, err := Check([]byte("not an ELF file")); err == nil {
		t.Error("anything goes")
	}
	if _, err := Check(make([]byte, MaxObject+1)); err == nil {
		t.Error("no size limit")
	}
}
