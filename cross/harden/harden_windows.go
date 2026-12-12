//go:build windows

package harden

import (
	"fmt"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32DLL         = windows.NewLazySystemDLL("kernel32.dll")
	werDLL              = windows.NewLazySystemDLL("wer.dll")
	setErrorMode        = kernel32DLL.NewProc("SetErrorMode")
	setMitigationPolicy = kernel32DLL.NewProc("SetProcessMitigationPolicy")
	werSetFlags         = werDLL.NewProc("WerSetFlags")
	hardened            atomic.Bool
)

// Process disables Windows Error Reporting heap dumps and crash UI, restricts the
// process DACL against same-user memory reads, and enables process mitigations
// before an unlocked vault opens in memory (`CRIT-03`).
func Process() error {
	const (
		semFailCriticalErrors = 0x0001
		semNoGPFaultErrorBox  = 0x0002
		// WER_FAULT_REPORTING_FLAG_NOHEAP (0x0001) | WER_FAULT_REPORTING_NO_UI (0x0020).
		// Note: 0x0008 is WER_FAULT_REPORTING_FLAG_QUEUE_UPLOAD and MUST NOT be set!
		werFaultReportingNoHeap = 0x0001
		werFaultReportingNoUI   = 0x0020
	)
	setErrorMode.Call(uintptr(semFailCriticalErrors | semNoGPFaultErrorBox))
	if hr, _, _ := werSetFlags.Call(uintptr(werFaultReportingNoHeap | werFaultReportingNoUI)); hr != 0 {
		return fmt.Errorf("WerSetFlags failed: 0x%x", hr)
	}
	if err := restrictProcessDACL(); err != nil {
		return err
	}
	applyProcessMitigations()
	hardened.Store(true)
	return nil
}

// restrictProcessDACL strips PROCESS_VM_READ / PROCESS_VM_WRITE / PROCESS_DUP_HANDLE
// from same-user processes while preserving SYSTEM access and self termination/query.
func restrictProcessDACL() error {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("GetTokenUser: %w", err)
	}
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("WinLocalSystemSid: %w", err)
	}
	const userRights = windows.PROCESS_TERMINATE | windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: userRights,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(tu.User.Sid),
			},
		},
		{
			AccessPermissions: windows.PROCESS_ALL_ACCESS,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sysSID),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("ACLFromEntries: %w", err)
	}
	const flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	if err := windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, flags, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("SetSecurityInfo: %w", err)
	}
	return nil
}

// applyProcessMitigations applies defense-in-depth Win32 mitigations where supported.
func applyProcessMitigations() {
	if setMitigationPolicy.Find() != nil {
		return
	}
	// ProcessExtensionPointDisablePolicy (6): DisableExtensionPoints = bit 0
	var extDisable uint32 = 1
	_, _, _ = setMitigationPolicy.Call(6, uintptr(unsafe.Pointer(&extDisable)), unsafe.Sizeof(extDisable))
	// ProcessImageLoadPolicy (10): NoRemoteImages (bit 0) | NoLowMandatoryLabelImages (bit 1) | PreferSystem32Images (bit 2)
	var imgLoad uint32 = 0x7
	_, _, _ = setMitigationPolicy.Call(10, uintptr(unsafe.Pointer(&imgLoad)), unsafe.Sizeof(imgLoad))
}

// Dumpable reports whether Process hardening has been applied yet.
func Dumpable() bool { return !hardened.Load() }
