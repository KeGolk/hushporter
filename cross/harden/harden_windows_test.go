//go:build windows

package harden

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Process runs on a real Windows machine: every name it calls must resolve (1.0.0 looked WerSetFlags up in
// wer.dll, where it does not exist, and panicked on every unlock), and it must leave the process hardened.
func TestProcessHardensOnWindows(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Process panicked: %v", r)
		}
	}()
	if err := Process(); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if Dumpable() {
		t.Fatal("Process returned nil but the process is still marked dumpable")
	}
	if ok, why := Capable(nil, Dumpable()); !ok {
		t.Fatalf("Capable after Process: %s", why)
	}
}

// A child of the test binary hardens itself (or, for the control, does not) and waits; this process, the same
// user, then asks Windows for handles to it. Hardened: no VM_READ, no WRITE_DAC, no READ_CONTROL. Control: VM_READ
// opens, so a refusal means the DACL, not a test that cannot open anything.
func TestHardenedProcessRefusesSameUserReads(t *testing.T) {
	if os.Getenv("HP_HARDEN_CHILD") != "" {
		return
	}
	open := func(harden bool) (*exec.Cmd, uint32) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHardenChildWaits$")
		cmd.Env = append(os.Environ(), "HP_HARDEN_CHILD=1")
		if harden {
			cmd.Env = append(cmd.Env, "HP_HARDEN_DO=1")
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "ready") {
			cmd.Process.Kill()
			t.Fatalf("child did not get ready: %q %v", line, err)
		}
		return cmd, uint32(cmd.Process.Pid)
	}
	try := func(pid, access uint32) error {
		h, err := windows.OpenProcess(access, false, pid)
		if err == nil {
			windows.CloseHandle(h)
		}
		return err
	}
	// An elevated shell (SSH as an administrator) holds SeDebugPrivilege, which passes any DACL (a stated residual).
	// Drop it from this process so it asks the way an ordinary same-user process does.
	dropDebugPrivilege(t)
	ctl, cpid := open(false)
	defer ctl.Process.Kill()
	if err := try(cpid, windows.PROCESS_VM_READ); err != nil {
		t.Fatalf("control: an unhardened child did not open for VM_READ: %v", err)
	}
	hc, hpid := open(true)
	defer hc.Process.Kill()
	for name, access := range map[string]uint32{"VM_READ": windows.PROCESS_VM_READ, "VM_WRITE": windows.PROCESS_VM_WRITE,
		"DUP_HANDLE": windows.PROCESS_DUP_HANDLE, "WRITE_DAC": windows.WRITE_DAC, "READ_CONTROL": windows.READ_CONTROL} {
		if err := try(hpid, access); err != windows.ERROR_ACCESS_DENIED {
			t.Errorf("hardened child: %s gave %v, want access denied", name, err)
		}
	}
	if err := try(hpid, windows.SYNCHRONIZE); err != nil {
		t.Errorf("hardened child: SYNCHRONIZE should still open: %v", err)
	}
}

func TestHardenChildWaits(t *testing.T) {
	if os.Getenv("HP_HARDEN_CHILD") == "" {
		t.Skip("child half of TestHardenedProcessRefusesSameUserReads")
	}
	if os.Getenv("HP_HARDEN_DO") != "" {
		if err := Process(); err != nil {
			fmt.Println("error", err)
			return
		}
	}
	fmt.Println("ready")
	time.Sleep(30 * time.Second)
}

func dropDebugPrivilege(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid); err != nil {
		t.Fatal(err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_REMOVED}
	err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	if err != nil && err != windows.ERROR_NOT_ALL_ASSIGNED {
		t.Fatal(err)
	}
}
