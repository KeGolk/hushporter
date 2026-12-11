//go:build !windows

package pinentry

// A fake pinentry (a shell script) answers as GnuPG's does. Secrets are random
// and never printed.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"hushporter-cross/internal/rootonly"
)

// fake writes a pinentry script that answers GETPIN with pin (escaped as
// given) and CONFIRM with confirm, and logs what it was asked to log.
func fake(t *testing.T, dir, pinLine, confirm string) string {
	p := filepath.Join(dir, "pinentry")
	script := `#!/bin/sh
echo "OK Pleased to meet you"
while IFS= read -r line; do
  echo "$line" | cut -c1-8 >> "` + filepath.Join(dir, "asked") + `"
  case "$line" in
    GETPIN) echo "D ` + pinLine + `"; echo OK ;;
    CONFIRM) echo "` + confirm + `" ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
`
	os.WriteFile(p, []byte(script), 0o755)
	return p
}

func rootDir(t *testing.T) string {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux for a root-owned fake pinentry")
	}
	d, err := os.MkdirTemp("/root", "hp-pin-")
	if err != nil || !rootonly.Check(d) {
		t.Skip("no root-only directory here")
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func use(t *testing.T, p string) {
	old := candidates
	candidates = []string{p}
	t.Cleanup(func() { candidates = old })
}

func TestGetPinReadsTheAnswerAndDecodesIt(t *testing.T) {
	d := rootDir(t)
	b := make([]byte, 12)
	rand.Read(b)
	pin := hex.EncodeToString(b)
	// The answer holds an escaped percent sign and an escaped newline.
	use(t, fake(t, d, pin+"%25x%0Ay", "OK"))
	got, err := GetPin("Hushporter", "Unlock the vault", "Master password")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte(pin+"%x\ny")) {
		t.Fatal("the answer did not come back as typed")
	}
	asked, _ := os.ReadFile(filepath.Join(d, "asked"))
	if !bytes.Contains(asked, []byte("GETPIN")) || !bytes.Contains(asked, []byte("SETDESC")) {
		t.Fatal("pinentry was not asked as it should be")
	}
}

func TestConfirmIsTrueOnlyOnYes(t *testing.T) {
	d := rootDir(t)
	use(t, fake(t, d, "x", "OK"))
	if ok, err := Confirm("Hushporter", "Allow?"); !ok || err != nil {
		t.Fatalf("yes: %v %v", ok, err)
	}
	use(t, fake(t, d, "x", "ERR 83886194 Operation cancelled <Pinentry>"))
	if ok, _ := Confirm("Hushporter", "Allow?"); ok {
		t.Fatal("a cancel counted as yes")
	}
}

func TestAPinentryOthersCanChangeIsNeverRun(t *testing.T) {
	d := t.TempDir() // under /tmp, which anyone can write
	marker := filepath.Join(d, "ran")
	p := filepath.Join(d, "pinentry")
	os.WriteFile(p, []byte("#!/bin/sh\ntouch "+marker+"\necho OK\n"), 0o755)
	use(t, p)
	if _, err := GetPin("Hushporter", "x", "y"); err == nil {
		t.Fatal("a pinentry under a directory anyone can write was used")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("it ran")
	}
}

func TestPinentryGetsAClearedEnvironment(t *testing.T) {
	d := rootDir(t)
	p := filepath.Join(d, "pinentry")
	out := filepath.Join(d, "env")
	os.WriteFile(p, []byte("#!/bin/sh\nenv > "+out+"\necho OK\nwhile read -r l; do echo OK; done\n"), 0o755)
	use(t, p)
	t.Setenv("HUSHPORTER_TEST_SECRET_NAME", "x")
	t.Setenv("DISPLAY", ":7")
	Confirm("Hushporter", "x")
	env, _ := os.ReadFile(out)
	if bytes.Contains(env, []byte("HUSHPORTER_TEST_SECRET_NAME")) || !bytes.Contains(env, []byte("DISPLAY=:7")) {
		t.Fatal("pinentry got the gate's whole environment, or not the display")
	}
}
