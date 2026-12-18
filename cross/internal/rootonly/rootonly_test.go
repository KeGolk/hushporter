//go:build !windows

package rootonly

import (
	"os"
	"testing"
	"time"
)

func TestCRIT03RelativePathDoesNotInfiniteLoop(t *testing.T) {
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(orig)
	if err := os.Chdir("/"); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		// On v1.0.0, from "/", relative "usr/bin" walks up to "." (root-owned "/") and loops forever.
		done <- Check("usr/bin")
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("CRIT-03: relative path must never pass rootonly.Check")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("CRIT-03: rootonly.Check hung in infinite loop on relative path!")
	}
}
