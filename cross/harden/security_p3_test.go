package harden

import (
	"errors"
	"testing"
)

// RT-06: the Windows process DACL must leave no same-user principal able to
// read memory or rewrite the DACL. OWNER RIGHTS (S-1-3-4) replaces the owner's
// implicit READ_CONTROL and WRITE_DAC with only SYNCHRONIZE and
// PROCESS_QUERY_LIMITED_INFORMATION.
func TestRT06ProcessDACLOwnerRights(t *testing.T) {
	aces := processACEs()
	var owner *aceSpec
	for i := range aces {
		if aces[i].SID == sidOwnerRights {
			owner = &aces[i]
		}
	}
	if owner == nil {
		t.Fatal("RT-06: no OWNER RIGHTS (S-1-3-4) ACE; the owner keeps implicit READ_CONTROL and WRITE_DAC")
	}
	if owner.Rights != accessSynchronize|accessQueryLimited {
		t.Fatalf("RT-06: OWNER RIGHTS grants %#x, want only SYNCHRONIZE|QUERY_LIMITED (%#x)", owner.Rights, accessSynchronize|accessQueryLimited)
	}
	const dangerous = accessVMRead | accessVMWrite | accessVMOperation | accessDupHandle | accessCreateThread |
		accessReadControl | accessWriteDAC | accessWriteOwner
	for _, a := range aces {
		if a.SID == sidLocalSystem {
			continue
		}
		if a.Rights&dangerous != 0 {
			t.Errorf("RT-06: ACE for %s grants %#x (includes %#x)", a.SID, a.Rights, a.Rights&dangerous)
		}
	}
}

// RT-06: doctor reports hardening only when it actually took effect.
func TestRT06CapableFromWhatSucceeded(t *testing.T) {
	if ok, _ := Capable(nil, false); !ok {
		t.Error("hardening that succeeded was reported as not capable")
	}
	if ok, why := Capable(errors.New("SetSecurityInfo: access denied"), true); ok || why == "" {
		t.Error("RT-06: a failed hardening was reported as capable")
	}
	if ok, why := Capable(nil, true); ok || why == "" {
		t.Error("RT-06: a process still dumpable was reported as capable")
	}
}
