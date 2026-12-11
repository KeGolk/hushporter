package gate

// End to end on Linux as root: a fake pinentry (root-owned) confirms the
// policy and types the password and the value; the gate command makes the
// vault, then serves it. A planted value must reach nothing but the vault
// (sealed) and the swap point's memory: not the vault file in the clear, the
// receipts, the command's output, or the manifest. Values are never printed.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hushporter-cross/internal/rootonly"
)

func TestGateCommandMakesAndServesTheVault(t *testing.T) {
	d := rootDir(t)
	b := make([]byte, 16)
	rand.Read(b)
	pw := hex.EncodeToString(b)
	rand.Read(b)
	val := "pv_" + hex.EncodeToString(b)
	// The fake pinentry answers GETPIN with the password, except when the
	// prompt names API_KEY, and says yes to every CONFIRM.
	pin := filepath.Join(d, "pinentry")
	os.WriteFile(pin, []byte(`#!/bin/sh
echo "OK hi"
p=""
while IFS= read -r line; do
  case "$line" in
    "SETPROMPT API_KEY") p=v; echo OK ;;
    GETPIN) if [ "$p" = v ]; then echo "D `+val+`"; else echo "D `+pw+`"; fi; p=""; echo OK ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
`), 0o755)
	bin := filepath.Join(d, "hushporter-gate")
	if out, err := exec.Command("go", "build", "-o", bin, "../cmd/hushporter-gate").CombinedOutput(); err != nil {
		t.Fatalf("build: %s", out)
	}
	receipts := filepath.Join(d, "receipts.jsonl")
	policy := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(policy, []byte(`{"stand_in_policy": 1, "audience": "http://127.0.0.1:18899", "receipts": {"path": "`+receipts+`"},
		"keys": [{"name": "API_KEY", "locations": ["https://api.example.com"]}]}`), 0o644)
	env := []string{"PATH=/usr/bin:/bin", "XDG_DATA_HOME=" + d, "HUSHPORTER_PINENTRY=" + pin}
	var outs bytes.Buffer
	init := exec.Command(bin, "init", "--policy", policy)
	init.Env, init.Stdout, init.Stderr = env, &outs, &outs
	if err := init.Run(); err != nil {
		t.Fatalf("init failed: %s", outs.String())
	}
	vaultFile := filepath.Join(d, "hushporter", "vault")
	sealed, _ := os.ReadFile(vaultFile)
	serve := exec.Command(bin, "serve", "--port", "18899")
	serve.Env = env
	stderr := &bytes.Buffer{}
	serve.Stderr = stderr
	so, _ := serve.StdoutPipe()
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(so).ReadString('\n')
	outs.WriteString(line)
	if !strings.HasPrefix(line, "listening http://127.0.0.1:18899") {
		serve.Process.Kill()
		serve.Wait()
		t.Fatalf("serve did not start: %q %s", line, stderr.String())
	}
	resp, err := http.Get("http://127.0.0.1:18899/.well-known/stand-in")
	var man []byte
	if err == nil {
		man, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	r2, _ := http.Get("http://127.0.0.1:18899/evil.example/x")
	if r2 != nil {
		r2.Body.Close()
	}
	serve.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { serve.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		serve.Process.Kill()
	}
	outs.Write(stderr.Bytes())
	logs, _ := os.ReadFile(receipts)
	if !bytes.Contains(man, []byte("API_KEY")) || !bytes.Contains(logs, []byte(`"refuse"`)) {
		t.Fatal("the gate did not serve the vault's policy")
	}
	// The leak check, with its positive control: the value is findable when
	// it is there.
	if !bytes.Contains([]byte("x"+val+"x"), []byte(val)) {
		t.Fatal("control failed")
	}
	for what, b := range map[string][]byte{"the vault file": sealed, "the receipts": logs, "the output": outs.Bytes(), "the manifest": man} {
		if bytes.Contains(b, []byte(val)) || bytes.Contains(b, []byte(pw)) {
			t.Fatalf("%s holds the value or the password", what)
		}
	}
}

func rootDir(t *testing.T) string {
	if os.Geteuid() != 0 {
		t.Skip("needs root on Linux for a root-owned fake pinentry")
	}
	d, err := os.MkdirTemp("/root", "hp-e2e-")
	if err != nil || !rootonly.Check(d) {
		t.Skip("no root-only directory here")
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}
