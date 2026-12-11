package gate

// Values are random and never printed.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"hushporter-cross/internal/rootonly"
)

type memVault map[string][]byte

func (v memVault) Value(n string) ([]byte, error) {
	if b, ok := v[n]; ok {
		return b, nil
	}
	return nil, errors.New("no such key")
}
func (v memVault) ReceiptKey() ([]byte, error) { return v["\x00receipts"], nil }

func plant() []byte { b := make([]byte, 24); rand.Read(b); return []byte(hex.EncodeToString(b)) }

func TestPolicyFromAFileOthersCanChangeIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(p, []byte(`{}`), 0600)
	if _, err := ReadPolicy(p); err == nil {
		t.Fatal("a policy under a directory anyone can write was read")
	}
	if _, err := ReadPolicy("policy.json"); err == nil {
		t.Fatal("a relative policy path was read")
	}
}

// rootPolicy writes a policy where only root can change it, or skips.
func rootPolicy(t *testing.T, body string) string {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux to make a root-owned policy")
	}
	d, err := os.MkdirTemp("/root", "hp-cross-")
	if err != nil || !rootonly.Check(d) {
		t.Skip("no root-only directory here")
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	p := filepath.Join(d, "policy.json")
	os.WriteFile(p, []byte(body), 0644)
	return p
}

func TestGateServesAPolicyWithValuesFromTheVault(t *testing.T) {
	for _, v := range []string{"GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if _, set := os.LookupEnv(v); set {
			t.Setenv(v, "")
			os.Unsetenv(v)
		}
	}
	r := filepath.Join(t.TempDir(), "receipts.jsonl")
	p := rootPolicy(t, `{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899", "receipts": {"path": "`+r+`"},
		"keys": [{"name": "API_KEY", "locations": ["https://api.example.com"]}]}`)
	val := plant()
	v := memVault{"API_KEY": val, "\x00receipts": plant()}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan error, 1)
	go func() { done <- Start(p, v, ln) }()
	time.Sleep(100 * time.Millisecond)
	// The manifest names the key and holds no value.
	resp, err := http.Get("http://" + ln.Addr().String() + "/.well-known/stand-in")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "API_KEY") || strings.Contains(string(b), string(val)) {
		t.Fatalf("manifest: got %d, or it holds the value", resp.StatusCode)
	}
	// A host the key is not bound to is refused, and the refusal is on record.
	resp, err = http.Get("http://" + ln.Addr().String() + "/evil.example/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Fatalf("an unbound host: got %d", resp.StatusCode)
	}
	ln.Close()
	<-done
	log, _ := os.ReadFile(r)
	if !strings.Contains(string(log), `"refuse"`) || strings.Contains(string(log), string(val)) {
		t.Fatal("the receipt log does not hold the refusal, or holds the value")
	}
}
