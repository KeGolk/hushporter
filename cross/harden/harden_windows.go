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
	setErrorMode        = kernel32DLL.NewProc("SetErrorMode")
	setMitigationPolicy = kernel32DLL.NewProc("SetProcessMitigationPolicy")
	werSetFlags         = kernel32DLL.NewProc("WerSetFlags") // kernel32, not wer.dll (1.0.0 panicked here)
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
	// A missing export fails closed with an error; LazyProc.Call would panic.
	for _, p := range []*windows.LazyProc{setErrorMode, werSetFlags, setMitigationPolicy} {
		if err := p.Find(); err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
	}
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

// restrictProcessDACL sets the protected DACL of processACEs: same-user
// processes lose PROCESS_VM_READ, VM_WRITE, DUP_HANDLE, and (through OWNER
// RIGHTS) the owner's implicit READ_CONTROL and WRITE_DAC. SYSTEM keeps all.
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
	ownerSID, err := windows.CreateWellKnownSid(windows.WinCreatorOwnerRightsSid)
	if err != nil {
		return fmt.Errorf("WinCreatorOwnerRightsSid: %w", err)
	}
	var entries []windows.EXPLICIT_ACCESS
	for _, a := range processACEs() {
		sid, typ := tu.User.Sid, windows.TRUSTEE_TYPE(windows.TRUSTEE_IS_USER)
		switch a.SID {
		case sidOwnerRights:
			sid, typ = ownerSID, windows.TRUSTEE_IS_WELL_KNOWN_GROUP
		case sidLocalSystem:
			sid, typ = sysSID, windows.TRUSTEE_IS_WELL_KNOWN_GROUP
		}
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.ACCESS_MASK(a.Rights),
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  typ,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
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
