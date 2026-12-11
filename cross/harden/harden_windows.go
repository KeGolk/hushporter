//go:build windows

package harden

import (
	"sync/atomic"
	"syscall"
)

var (
	kernel32DLL  = syscall.NewLazyDLL("kernel32.dll")
	werDLL       = syscall.NewLazyDLL("wer.dll")
	setErrorMode = kernel32DLL.NewProc("SetErrorMode")
	werSetFlags  = werDLL.NewProc("WerSetFlags")
	hardened     atomic.Bool
)

// Process disables Windows Error Reporting crash dumps and critical error dialogs
// before an unlocked vault opens in memory.
func Process() error {
	const (
		semFailCriticalErrors  = 0x0001
		semNoGPFaultErrorBox   = 0x0002
		werFaultReportingNoUI  = 0x0020
		werFaultReportingDisable = 0x0008
	)
	setErrorMode.Call(uintptr(semFailCriticalErrors | semNoGPFaultErrorBox))
	werSetFlags.Call(uintptr(werFaultReportingNoUI | werFaultReportingDisable))
	hardened.Store(true)
	return nil
}

// Dumpable reports whether Process hardening has been applied yet.
func Dumpable() bool { return !hardened.Load() }
