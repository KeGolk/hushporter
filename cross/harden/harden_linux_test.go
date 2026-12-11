package harden

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// The check runs in a child, so the test process itself stays as it was.
func TestProcessIsNotDumpable(t *testing.T) {
	if os.Getenv("HARDEN_CHILD") == "1" {
		if !Dumpable() {
			os.Stdout.WriteString("dumpable before: no\n")
		}
		if err := Process(); err != nil {
			os.Stdout.WriteString("error\n")
			return
		}
		var r syscall.Rlimit
		syscall.Getrlimit(syscall.RLIMIT_CORE, &r)
		if !Dumpable() && r.Cur == 0 {
			os.Stdout.WriteString("hardened\n")
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessIsNotDumpable$")
	cmd.Env = append(os.Environ(), "HARDEN_CHILD=1")
	out, _ := cmd.Output()
	if strings.Contains(string(out), "dumpable before: no") {
		t.Fatal("control: the child was not dumpable to start with")
	}
	if !strings.Contains(string(out), "hardened") {
		t.Fatalf("the child is still dumpable or keeps core files: %q", out)
	}
}
