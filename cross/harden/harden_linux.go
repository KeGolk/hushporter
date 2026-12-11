// Package harden closes the ways another process of the same user could read
// the gate's memory, where the values are once the vault is open: ptrace,
// /proc/PID/mem, and a core file.
package harden

import (
	"errors"
	"syscall"
)

const (
	prSetDumpable = 4
	prGetDumpable = 3
)

// Process makes this process not dumpable (the kernel then refuses ptrace and
// /proc/PID/mem to other processes of the same user, and writes no core) and
// sets the core size limit to zero. Call it before the vault opens.
func Process() error {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return errors.New("cannot make the process not dumpable")
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return errors.New("cannot turn core files off")
	}
	return nil
}

// Dumpable says whether the process is still dumpable.
func Dumpable() bool {
	r, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	return r != 0
}
