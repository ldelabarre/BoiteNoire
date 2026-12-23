package protect

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed protect.bpf.h
var header []byte

// MaxSource caps the text of a protection.
const MaxSource = 64 << 10

// ErrSource: the text of the protection is at fault, and the message says why.
type ErrSource string

func (e ErrSource) Error() string { return string(e) }

// Compiler says why protections cannot be compiled here; nil: they can.
func Compiler() error {
	if _, err := exec.LookPath("clang"); err != nil {
		return errors.New("clang is not installed on the server")
	}
	if _, err := os.Stat("/usr/include/bpf/bpf_helpers.h"); err != nil {
		return errors.New("libbpf-dev is not installed on the server")
	}
	return nil
}

// What would step out of the frame set by protect.bpf.h: read a file of the
// server, or attach elsewhere without sparing the agent.
var forbidden = regexp.MustCompile(`#|%:|<:|\?\?|\\|\[\s*\[|\b(asm|__asm|__asm__|_Pragma|__pragma|__attribute|__attribute__|__declspec|SEC|BPF_PROG|LICENSE|agent_pid|blocked)\b`)

var blocks = regexp.MustCompile(`\bBLOCK_(EXEC|OPEN|CONNECT|ACCEPT)\b`)

func checkSource(src string) error {
	if len(src) > MaxSource {
		return ErrSource("the text is too long")
	}
	code, _, err := split(src)
	if err != nil {
		return err
	}
	if m := forbidden.FindString(code); m != "" {
		return ErrSource(fmt.Sprintf("%q is not allowed in a protection: use only the BLOCK_* macros and their helpers", m))
	}
	if !blocks.MatchString(code) {
		return ErrSource("nothing is blocked: use BLOCK_EXEC, BLOCK_OPEN, BLOCK_CONNECT or BLOCK_ACCEPT")
	}
	return nil
}

// split separates the code, without its comments, from the texts it contains.
func split(src string) (code string, texts []string, err error) {
	var b strings.Builder
	for i := 0; i < len(src); {
		switch {
		case strings.HasPrefix(src[i:], "//"):
			j := strings.IndexByte(src[i:], '\n')
			if j < 0 {
				j = len(src) - i
			}
			// A final backslash would continue the comment on the next line for
			// clang, not for us.
			if strings.HasSuffix(strings.TrimRight(src[i:i+j], " \t\r\f\v"), `\`) {
				return "", nil, ErrSource("a comment cannot end with a backslash")
			}
			i += j
		case strings.HasPrefix(src[i:], "/*"):
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return "", nil, ErrSource("a comment is not closed")
			}
			b.WriteByte(' ')
			i += j + 4
		case src[i] == '"' || src[i] == '\'':
			j := i + 1
			for j < len(src) && src[j] != src[i] && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(src) || src[j] != src[i] {
				return "", nil, ErrSource("a text is not closed")
			}
			if src[i] == '"' {
				texts = append(texts, src[i+1:j])
			}
			b.WriteString(" 0 ")
			i = j + 1
		default:
			b.WriteByte(src[i])
			i++
		}
	}
	return b.String(), texts, nil
}

// Paths returns the absolute paths written in a protection.
func Paths(src string) (out []string) {
	_, texts, _ := split(src)
	for _, t := range texts {
		if strings.HasPrefix(t, "/") && len(t) > 1 {
			out = append(out, t)
		}
	}
	return out
}

const compileMax = 30 * time.Second

// Compile turns the text of a protection into a program that passes Check.
func Compile(ctx context.Context, src string) ([]byte, error) {
	if err := checkSource(src); err != nil {
		return nil, err
	}
	if err := Compiler(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "bn-protect-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "frame.h"), header, 0o600), os.WriteFile(filepath.Join(dir, "protection.c"), []byte(src), 0o600)); err != nil {
		return nil, err
	}
	short, cancel := context.WithTimeout(ctx, compileMax)
	defer cancel()
	cmd := exec.CommandContext(short, "clang", "-target", "bpf", "-mcpu=v2", "-O2", "-g", "-Wall", "-Werror=implicit-function-declaration", "-Werror=return-type",
		"-fno-caret-diagnostics", "-ferror-limit=8", "-nostdinc", "-isystem", "/usr/include", "-include", "frame.h", "-c", "protection.c", "-o", "protection.o")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + dir, "LC_ALL=C"}
	var msg bytes.Buffer
	cmd.Stdout, cmd.Stderr = &msg, &msg
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if short.Err() != nil {
			return nil, fmt.Errorf("compiling: %w", short.Err())
		}
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			return nil, fmt.Errorf("clang: %w", err)
		}
		return nil, ErrSource(strings.TrimSpace(msg.String()[:min(msg.Len(), 4000)]))
	}
	obj, err := os.ReadFile(filepath.Join(dir, "protection.o"))
	if err != nil {
		return nil, err
	}
	if _, err := Check(obj); err != nil {
		return nil, ErrSource(err.Error())
	}
	return obj, nil
}
