package gate

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hushporter-cross/vault"
)

// A policy with a minted site (a GitHub App: the value is its private key)
// goes into a vault, and the key comes back whole. Values are never printed.
func TestInitTakesAMintedSite(t *testing.T) {
	d := rootDir(t)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	b := make([]byte, 16)
	rand.Read(b)
	pw := hex.EncodeToString(b)
	esc := strings.NewReplacer("%", "%25", "\n", "%0A").Replace(key)
	pin := filepath.Join(d, "pinentry")
	os.WriteFile(pin, []byte(`#!/bin/sh
echo "OK hi"
p=""
while IFS= read -r line; do
  case "$line" in
    "SETPROMPT GH_APP") p=v; echo OK ;;
    GETPIN) if [ "$p" = v ]; then echo "D `+esc+`"; else echo "D `+pw+`"; fi; p=""; echo OK ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
`), 0o755)
	t.Setenv("HUSHPORTER_PINENTRY", pin)
	policy := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(policy, []byte(`{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899", "receipts": {"path": "`+filepath.Join(d, "r.jsonl")+`"},
		"keys": [{"name": "GH_APP", "locations": ["https://api.github.com"], "site": {"mint": {"kind": "github_app",
		"token_url": "https://api.github.com/app/installations/7/access_tokens", "client_id": "123"}}}]}`), 0o644)
	vp := filepath.Join(d, "vault")
	if err := Init(policy, vp); err != nil {
		t.Fatalf("Init: %v", err)
	}
	v, err := vault.Open(vp, []byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := v.Value("GH_APP"); string(got) != key {
		t.Fatal("the private key did not come back whole")
	}
}
