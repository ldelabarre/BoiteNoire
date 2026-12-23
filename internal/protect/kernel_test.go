package protect

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests really load protections into the kernel: they need root, and only
// refuse what they create themselves.
func load(t *testing.T, src string) *Active {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required")
	}
	if err := Supported(); err != nil {
		t.Skip(err)
	}
	obj, err := compile(t, src)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Load(obj)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	t.Cleanup(a.Close)
	return a
}

func blocked(t *testing.T, a *Active, want uint64) {
	t.Helper()
	if n, last := a.Blocked(); n != want || (n > 0) != (last > 0) {
		t.Errorf("%d operations refused (last: %d), want %d", n, last, want)
	}
}

// sh runs a command in another process: this one, like the agent, is spared.
func sh(cmd string) error {
	b, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(b)) + ": " + err.Error())
	}
	return nil
}

func program(t *testing.T, name string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKernelLoadsEveryHook(t *testing.T) { load(t, everyHook) }

func TestKernelExec(t *testing.T) {
	p := program(t, "bn-evil")
	other := program(t, "bn-good")
	a := load(t, `BLOCK_EXEC(program) { return path_is(program, "`+p+`") ? DENY : ALLOW; }`)
	if err := sh(p); err == nil {
		t.Error("the program still runs")
	}
	if err := sh("cd " + filepath.Dir(p) + " && ./bn-evil"); err == nil {
		t.Error("it runs from a relative path")
	}
	if err := sh(other + " && /usr/bin/true"); err != nil {
		t.Errorf("other programs are blocked: %v", err)
	}
	blocked(t, a, 2)
	a.Close()
	if err := sh(p); err != nil {
		t.Errorf("still blocked after removal: %v", err)
	}
}

func TestKernelExecLauncher(t *testing.T) {
	p := program(t, "bn-evil")
	shell, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	a := load(t, `BLOCK_EXEC(program) { return name_is(program, "bn-evil") && current_is("`+shell+`") ? DENY : ALLOW; }`)
	if err := sh(p); err == nil {
		t.Error("the shell still launches it")
	}
	if err := sh("env " + p); err != nil {
		t.Errorf("blocked for another launcher: %v", err)
	}
	if err := exec.Command(p).Run(); err != nil {
		t.Errorf("blocked for another launcher: %v", err)
	}
	blocked(t, a, 1)
	b := load(t, `BLOCK_EXEC(program) { return path_under(program, "`+filepath.Dir(p)+`/") && uid() == 0 ? DENY : ALLOW; }`)
	if err := sh("env " + p); err == nil {
		t.Error("the directory is not covered")
	}
	blocked(t, b, 1)
}

func TestKernelOpen(t *testing.T) {
	p := program(t, "secret")
	a := load(t, `BLOCK_OPEN(file) { return path_is(file, "`+p+`") && for_writing(file) ? DENY : ALLOW; }`)
	if err := sh("cat " + p + " >/dev/null"); err != nil {
		t.Errorf("reading is blocked: %v", err)
	}
	if err := sh("echo x >>" + p); err == nil {
		t.Error("writing is not blocked")
	}
	if f, err := os.OpenFile(p, os.O_WRONLY, 0); err != nil {
		t.Errorf("the agent itself is blocked: %v", err)
	} else {
		f.Close()
	}
	blocked(t, a, 1)
}

// dial connects from another process: this test, run again by TestMain.
func dial(t *testing.T, network, addr string) error {
	t.Helper()
	c := exec.Command("/proc/self/exe")
	c.Env = append(os.Environ(), "BN_DIAL="+network+" "+addr)
	b, err := c.CombinedOutput()
	if err != nil {
		return errors.New(string(b))
	}
	return nil
}

func TestMain(m *testing.M) {
	if s := os.Getenv("BN_DIAL"); s != "" {
		network, addr, _ := strings.Cut(s, " ")
		var err error
		if to, ok := strings.CutPrefix(network, "sendto"); ok {
			err = sendTo("udp"+to, addr)
		} else {
			var c net.Conn
			if c, err = net.DialTimeout(network, addr, time.Second); err == nil {
				_, err = c.Write([]byte("x"))
				c.Close()
			}
		}
		if err != nil {
			io.WriteString(os.Stderr, err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func sendTo(network, addr string) error {
	to, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP(network, nil)
	if err != nil {
		return err
	}
	_, err = c.WriteTo([]byte("x"), to)
	return err
}

func listen(t *testing.T, addr string) string {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestKernelConnect(t *testing.T) {
	port, port6 := listen(t, "127.0.0.1:0"), listen(t, "[::1]:0")
	a := load(t, `BLOCK_CONNECT(remote) {
		if (remote_is(remote, IP4(127, 0, 0, 1)) && remote_port(remote) == `+port+`)
			return DENY;
		return remote_is(remote, IP6(0, 0, 0, 0, 0, 0, 0, 1)) && remote_port(remote) == `+port6+` ? DENY : ALLOW;
	}`)
	for _, c := range [][2]string{{"tcp4", "127.0.0.1:" + port}, {"tcp6", "[::1]:" + port6},
		{"udp4", "127.0.0.1:" + port}, {"sendto4", "127.0.0.1:" + port}, {"sendto6", "[::1]:" + port6}} {
		if err := dial(t, c[0], c[1]); err == nil {
			t.Errorf("%v still goes through", c)
		} else if !strings.Contains(err.Error(), syscall.EPERM.Error()) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if err := dial(t, "tcp4", "127.0.0.1:"+listen(t, "127.0.0.1:0")); err != nil {
		t.Errorf("another port is blocked: %v", err)
	}
	blocked(t, a, 5)
}

func TestKernelAccept(t *testing.T) {
	port, port6, free := listen(t, "127.0.0.1:0"), listen(t, "[::1]:0"), listen(t, "127.0.0.1:0")
	a := load(t, `BLOCK_ACCEPT(remote) {
		if (remote_is(remote, IP4(127, 0, 0, 1)) && local_port(remote) == `+port+`)
			return DENY;
		return remote_is(remote, IP6(0, 0, 0, 0, 0, 0, 0, 1)) && local_port(remote) == `+port6+` ? DENY : ALLOW;
	}`)
	if dial(t, "tcp4", "127.0.0.1:"+port) == nil || dial(t, "tcp6", "[::1]:"+port6) == nil {
		t.Error("the connection is still accepted")
	}
	if err := dial(t, "tcp4", "127.0.0.1:"+free); err != nil {
		t.Errorf("another port is blocked: %v", err)
	}
	if n, _ := a.Blocked(); n < 2 { // each SYN sent again counts
		t.Errorf("%d operations refused", n)
	}
}
