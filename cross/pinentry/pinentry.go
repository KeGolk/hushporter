//go:build !windows

// Package pinentry asks the user for the master password, a value, or a yes,
// through the system's pinentry program (GnuPG's prompt: GNOME, Qt, GTK or a
// terminal). What the user types goes from pinentry to this process over a
// pipe; it never reaches the agent, a log, an argument or the environment.
//
// The program must be one only root can change: an agent that could put its
// own "pinentry" first would get the password. So no PATH lookup; fixed
// paths only, each checked.
package pinentry

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hushporter-cross/internal/rootonly"
)

// candidates are tried in order; the first that is there and only root can
// change is used. Tests in this package replace it.
var candidates = []string{"/usr/bin/pinentry", "/usr/bin/pinentry-gnome3", "/usr/bin/pinentry-qt", "/usr/bin/pinentry-gtk-2", "/usr/bin/pinentry-curses"}

// passEnv lists what pinentry needs to reach the user's screen or terminal.
var passEnv = []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "GPG_TTY"}

// ErrCanceled is the user closing the prompt or saying no.
var ErrCanceled = errors.New("canceled")

const timeout = 2 * time.Minute

func program() (string, error) {
	list := candidates
	// The user may name another pinentry; it is held to the same root-only rule.
	if t := os.Getenv("HUSHPORTER_PINENTRY"); t != "" {
		list = []string{t}
	}
	for _, c := range list {
		real, err := filepath.EvalSymlinks(c)
		if err == nil && rootonly.Check(c) && rootonly.Check(real) {
			return real, nil
		}
	}
	return "", errors.New("no pinentry that only root can change (install pinentry-gnome3 or pinentry-qt)")
}

type session struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func start(title string) (*session, error) {
	bin, err := program()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("cannot start pinentry")
	}
	s := &session{cmd, in, bufio.NewReaderSize(out, 64*1024)}
	timer := time.AfterFunc(timeout, func() { cmd.Process.Kill() })
	go func() { cmd.Wait(); timer.Stop() }()
	if _, err := s.reply(); err != nil {
		s.close()
		return nil, err
	}
	// Do not send OPTION allow-external-password-cache (leaving external cache disabled by default).
	if _, err := s.do("SETTITLE " + escape(title)); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *session) close() {
	s.in.Write([]byte("BYE\n"))
	s.in.Close()
	s.cmd.Process.Kill()
}

// do sends one command and reads to its OK or ERR. Data lines are decoded
// into a new buffer the caller owns.
func (s *session) do(cmd string) ([]byte, error) {
	if _, err := io.WriteString(s.in, cmd+"\n"); err != nil {
		return nil, errors.New("pinentry went away")
	}
	return s.reply()
}

func (s *session) reply() ([]byte, error) {
	var data []byte
	for {
		line, err := s.out.ReadSlice('\n')
		if err != nil {
			clear(data)
			return nil, errors.New("pinentry went away")
		}
		line = line[:len(line)-1]
		switch {
		case len(line) >= 2 && string(line[:2]) == "OK":
			return data, nil
		case len(line) >= 3 && string(line[:3]) == "ERR":
			// Canceled, not confirmed or any other error: no answer.
			clear(data)
			return nil, ErrCanceled
		case len(line) >= 2 && string(line[:2]) == "D ":
			data, err = unescape(data, line[2:])
			if err != nil {
				clear(data)
				return nil, err
			}
		}
		clear(line)
	}
}

// escape strips unsafe control, ANSI escape, bidi override, and Unicode separator
// runes before percent-encoding what Assuan does not allow (`CRIT-03`).
func escape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '%':
			b.WriteString("%25")
		case r == '\r':
			b.WriteString("%0D")
		case r == '\n':
			b.WriteString("%0A")
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// Strip NUL, ESC, and other C0/DEL control bytes.
		case r >= 0x80 && r <= 0x9f:
			// Strip C1 control runes.
		case r == 0x2028 || r == 0x2029 || r == 0x061c || r == 0x200e || r == 0x200f ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			// Strip Unicode line/paragraph separators and bidi overrides.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unescape(dst, src []byte) ([]byte, error) {
	for i := 0; i < len(src); i++ {
		if src[i] != '%' {
			dst = append(dst, src[i])
			continue
		}
		if i+2 >= len(src) {
			return dst, errors.New("pinentry sent a broken escape")
		}
		n, err := strconv.ParseUint(string(src[i+1:i+3]), 16, 8)
		if err != nil {
			return dst, errors.New("pinentry sent a broken escape")
		}
		dst = append(dst, byte(n))
		i += 2
	}
	return dst, nil
}

// GetPin asks for a secret. The caller clears the result when done.
func GetPin(title, desc, prompt string) ([]byte, error) {
	s, err := start(title)
	if err != nil {
		return nil, err
	}
	defer s.close()
	for _, c := range []string{"SETDESC " + escape(desc), "SETPROMPT " + escape(prompt)} {
		if _, err := s.do(c); err != nil {
			return nil, err
		}
	}
	pin, err := s.do("GETPIN")
	if err != nil {
		return nil, err
	}
	if len(pin) == 0 {
		return nil, ErrCanceled
	}
	return pin, nil
}

// Confirm asks a yes or no question; only an explicit yes is true.
func Confirm(title, desc string) (bool, error) {
	s, err := start(title)
	if err != nil {
		return false, err
	}
	defer s.close()
	if _, err := s.do("SETDESC " + escape(desc)); err != nil {
		return false, err
	}
	if _, err := s.do("CONFIRM"); err != nil {
		if err == ErrCanceled {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
