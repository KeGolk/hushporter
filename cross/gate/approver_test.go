package gate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hushporter-cross/vault"
)

// A key with "approval": "each": the user's no in pinentry refuses the
// request; a yes lets it go on to the host (which is not reachable here, so
// 502); the prompt names the key, the method and the host. Values are never
// printed.
func TestApprovalIsAskedInPinentry(t *testing.T) {
	d := rootDir(t)
	for _, egressVar := range []string{"GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if _, set := os.LookupEnv(egressVar); set {
			t.Setenv(egressVar, "")
			os.Unsetenv(egressVar)
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	val := []byte("pv_" + hex.EncodeToString(b))
	asked := filepath.Join(d, "asked")
	for _, tc := range []struct {
		answer string
		want   int
	}{{"ERR 83886194 not confirmed", 403}, {"OK", 502}} {
		pin := filepath.Join(d, "pinentry")
		os.WriteFile(pin, []byte(`#!/bin/sh
echo "OK hi"
while IFS= read -r line; do
  case "$line" in
    SETDESC*) echo "$line" >> "`+asked+`"; echo OK ;;
    CONFIRM) echo "`+tc.answer+`" ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
`), 0o755)
		t.Setenv("HUSHPORTER_PINENTRY", pin)
		policy := `{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899", "receipts": {"path": "` + filepath.Join(d, "r.jsonl") + `"},
			"keys": [{"name": "API_KEY", "locations": ["https://api.invalid"], "approval": "each"}]}`
		vp := filepath.Join(t.TempDir(), "vault")
		rk := make([]byte, 32)
		rand.Read(rk)
		pw := []byte(hex.EncodeToString(b))
		if err := vault.Create(vp, pw, &vault.Contents{Policy: []byte(policy), Values: map[string][]byte{"API_KEY": val}, ReceiptKey: rk}); err != nil {
			t.Fatal(err)
		}
		v, err := vault.Open(vp, pw)
		if err != nil {
			t.Fatal(err)
		}
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go ServeVault(v, ln)
		time.Sleep(100 * time.Millisecond)
		base := "http://" + ln.Addr().String()
		h := handleOf(t, base, "API_KEY")
		req, _ := http.NewRequest("GET", base+"/api.invalid/v1/items", nil)
		req.Header.Set("Authorization", "Bearer "+h)
		resp, err := http.DefaultClient.Do(req)
		ln.Close()
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("answer %q: got %d, want %d", tc.answer, resp.StatusCode, tc.want)
		}
	}
	a, _ := os.ReadFile(asked)
	if !strings.Contains(string(a), "API_KEY") || !strings.Contains(string(a), "GET https://api.invalid/v1/items") || strings.Contains(string(a), string(val)) {
		t.Fatal("the prompt did not name the key, method and host, or it held the value")
	}
}

func TestAPolicyCannotNameItsOwnApprover(t *testing.T) {
	if _, err := withApprover([]byte(`{"approver": {"url": "http://127.0.0.1:9/x"}}`), "http://127.0.0.1:1/y"); err == nil {
		t.Fatal("a policy's own approver was kept")
	}
}

// handleOf reads a key's handle from the manifest.
func handleOf(t *testing.T, base, name string) string {
	resp, err := http.Get(base + "/.well-known/stand-in")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m struct {
		Keys []struct{ Name, Handle string } `json:"keys"`
	}
	json.NewDecoder(resp.Body).Decode(&m)
	for _, k := range m.Keys {
		if k.Name == name {
			return k.Handle
		}
	}
	t.Fatal("no handle in the manifest")
	return ""
}
