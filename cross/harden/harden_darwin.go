//go:build darwin

package harden

import (
	"errors"
	"sync/atomic"
	"syscall"
)

var hardened atomic.Bool

// Process turns core dumps off via RLIMIT_CORE = 0 and blocks debugger attachment
// on macOS via ptrace(PT_DENY_ATTACH) before a vault opens.
func Process() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return errors.New("cannot turn core files off")
	}
	// PT_DENY_ATTACH (31) prevents ptrace from reading unlocked vault memory on macOS.
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, 31, 0, 0, 0, 0, 0)
	if errno != 0 && errno != syscall.ENOTSUP {
		return errors.New("cannot block debugger attachment")
	}
	hardened.Store(true)
	return nil
}

// Dumpable reports whether Process hardening has been applied yet.
func Dumpable() bool { return !hardened.Load() }
