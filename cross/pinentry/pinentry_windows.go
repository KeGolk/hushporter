//go:build windows

package pinentry

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"hushporter-cross/internal/rootonly"
)

var ErrCanceled = errors.New("canceled")

const timeout = 2 * time.Minute

var (
	user32DLL     = syscall.NewLazyDLL("user32.dll")
	creduiDLL     = syscall.NewLazyDLL("credui.dll")
	ole32DLL      = syscall.NewLazyDLL("ole32.dll")
	messageBoxW   = user32DLL.NewProc("MessageBoxW")
	credUIPrompt  = creduiDLL.NewProc("CredUIPromptForWindowsCredentialsW")
	credUnpack    = creduiDLL.NewProc("CredUnPackAuthenticationBufferW")
	coTaskMemFree = ole32DLL.NewProc("CoTaskMemFree")
)

type credUIInfo struct {
	cbSize         uint32
	hwndParent     uintptr
	pszMessageText *uint16
	pszCaptionText *uint16
	hbmBanner      uintptr
}

func gpgCandidates() []string {
	var out []string
	if env := os.Getenv("HUSHPORTER_PINENTRY"); env != "" {
		return []string{env}
	}
	for _, root := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if root == "" {
			continue
		}
		out = append(out,
			filepath.Join(root, "GnuPG", "bin", "pinentry-w32.exe"),
			filepath.Join(root, "GnuPG", "bin", "pinentry.exe"),
			filepath.Join(root, "Gpg4win", "bin", "pinentry.exe"),
		)
	}
	return out
}

func findGpgPinentry() string {
	for _, c := range gpgCandidates() {
		real, err := filepath.EvalSymlinks(c)
		if err == nil && rootonly.Check(c) && rootonly.Check(real) {
			return real
		}
	}
	return ""
}

// GetPin prompts the user via administrator-owned Gpg4win pinentry if installed,
// or natively via Windows Security (CredUIPromptForWindowsCredentialsW).
func GetPin(title, desc, prompt string) ([]byte, error) {
	if bin := findGpgPinentry(); bin != "" {
		return getPinAssuan(bin, title, desc, prompt)
	}
	return getPinCredUI(title, desc+"\r\n\r\n"+prompt)
}

// Confirm asks a yes/no approval question via administrator-owned pinentry or
// native Win32 topmost MessageBoxW.
func Confirm(title, desc string) (bool, error) {
	if bin := findGpgPinentry(); bin != "" {
		return confirmAssuan(bin, title, desc)
	}
	const (
		mbYesNo         = 0x00000004
		mbIconWarning   = 0x00000030
		mbTopmost       = 0x00040000
		mbSetForeground = 0x00010000
		idYes           = 6
	)
	tPtr, _ := syscall.UTF16PtrFromString(title)
	dPtr, _ := syscall.UTF16PtrFromString(desc)
	ret, _, _ := messageBoxW.Call(0, uintptr(unsafe.Pointer(dPtr)), uintptr(unsafe.Pointer(tPtr)), uintptr(mbYesNo|mbIconWarning|mbTopmost|mbSetForeground))
	return ret == idYes, nil
}

func getPinCredUI(title, message string) ([]byte, error) {
	const credUIGeneric = 0x00000001
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(message)
	info := credUIInfo{
		cbSize:         uint32(unsafe.Sizeof(credUIInfo{})),
		pszMessageText: mPtr,
		pszCaptionText: tPtr,
	}
	var authPkg uint32
	var outBuf uintptr
	var outSize uint32
	var save int32
	r, _, _ := credUIPrompt.Call(
		uintptr(unsafe.Pointer(&info)),
		0,
		uintptr(unsafe.Pointer(&authPkg)),
		0, 0,
		uintptr(unsafe.Pointer(&outBuf)),
		uintptr(unsafe.Pointer(&outSize)),
		uintptr(unsafe.Pointer(&save)),
		uintptr(credUIGeneric),
	)
	if r == 1223 { // ERROR_CANCELLED
		return nil, ErrCanceled
	}
	if r != 0 || outBuf == 0 {
		return nil, errors.New("Windows security prompt failed")
	}
	defer coTaskMemFree.Call(outBuf)

	userLen := uint32(128)
	domLen := uint32(128)
	pwLen := uint32(512)
	userBuf := make([]uint16, userLen)
	domBuf := make([]uint16, domLen)
	pwBuf := make([]uint16, pwLen)
	ok, _, _ := credUnpack.Call(
		0,
		outBuf,
		uintptr(outSize),
		uintptr(unsafe.Pointer(&userBuf[0])), uintptr(unsafe.Pointer(&userLen)),
		uintptr(unsafe.Pointer(&domBuf[0])), uintptr(unsafe.Pointer(&domLen)),
		uintptr(unsafe.Pointer(&pwBuf[0])), uintptr(unsafe.Pointer(&pwLen)),
	)
	defer func() {
		for i := range pwBuf {
			pwBuf[i] = 0
		}
	}()
	if ok == 0 {
		return nil, errors.New("could not unpack Windows credential buffer")
	}
	pw := syscall.UTF16ToString(pwBuf)
	if pw == "" {
		return nil, ErrCanceled
	}
	res := []byte(pw)
	return res, nil
}

func startAssuan(bin, title string) (*exec.Cmd, io.WriteCloser, *bufio.Reader, error) {
	cmd := exec.Command(bin)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	br := bufio.NewReader(out)
	timer := time.AfterFunc(timeout, func() { _ = cmd.Process.Kill() })
	go func() { _ = cmd.Wait(); timer.Stop() }()
	if _, err := readAssuan(br); err != nil {
		in.Close()
		_ = cmd.Process.Kill()
		return nil, nil, nil, err
	}
	if _, err := doAssuan(in, br, "SETTITLE "+escapeAssuan(title)); err != nil {
		in.Close()
		_ = cmd.Process.Kill()
		return nil, nil, nil, err
	}
	return cmd, in, br, nil
}

func doAssuan(in io.WriteCloser, br *bufio.Reader, line string) ([]byte, error) {
	if _, err := io.WriteString(in, line+"\n"); err != nil {
		return nil, errors.New("pinentry went away")
	}
	return readAssuan(br)
}

func readAssuan(br *bufio.Reader) ([]byte, error) {
	var data []byte
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			clear(data)
			return nil, errors.New("pinentry went away")
		}
		line = bytes.TrimRight(line, "\r\n")
		switch {
		case bytes.HasPrefix(line, []byte("OK")):
			return data, nil
		case bytes.HasPrefix(line, []byte("ERR")):
			clear(data)
			return nil, ErrCanceled
		case bytes.HasPrefix(line, []byte("D ")):
			data, err = unescapeAssuan(data, line[2:])
			if err != nil {
				clear(data)
				return nil, err
			}
		}
		clear(line)
	}
}

func escapeAssuan(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func unescapeAssuan(dst, src []byte) ([]byte, error) {
	for i := 0; i < len(src); i++ {
		if src[i] != '%' {
			dst = append(dst, src[i])
			continue
		}
		if i+2 >= len(src) {
			return dst, errors.New("broken escape")
		}
		n, err := strconv.ParseUint(string(src[i+1:i+3]), 16, 8)
		if err != nil {
			return dst, errors.New("broken escape")
		}
		dst = append(dst, byte(n))
		i += 2
	}
	return dst, nil
}

func getPinAssuan(bin, title, desc, prompt string) ([]byte, error) {
	cmd, in, br, err := startAssuan(bin, title)
	if err != nil {
		return nil, err
	}
	defer func() { _, _ = io.WriteString(in, "BYE\n"); _ = in.Close(); _ = cmd.Process.Kill() }()
	if _, err := doAssuan(in, br, "SETDESC "+escapeAssuan(desc)); err != nil {
		return nil, err
	}
	if _, err := doAssuan(in, br, "SETPROMPT "+escapeAssuan(prompt)); err != nil {
		return nil, err
	}
	pin, err := doAssuan(in, br, "GETPIN")
	if err != nil {
		return nil, err
	}
	if len(pin) == 0 {
		return nil, ErrCanceled
	}
	return pin, nil
}

func confirmAssuan(bin, title, desc string) (bool, error) {
	cmd, in, br, err := startAssuan(bin, title)
	if err != nil {
		return false, err
	}
	defer func() { _, _ = io.WriteString(in, "BYE\n"); _ = in.Close(); _ = cmd.Process.Kill() }()
	if _, err := doAssuan(in, br, "SETDESC "+escapeAssuan(desc)); err != nil {
		return false, err
	}
	if _, err := doAssuan(in, br, "CONFIRM"); err != nil {
		if err == ErrCanceled {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
