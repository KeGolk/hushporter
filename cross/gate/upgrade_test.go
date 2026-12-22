package gate

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hushporter-cross/vault"
	"standin-go/swappoint"
)

// 1.0.3: a vault sealed by 1.0.0 to 1.0.2 holds the policy the older parser took. The gate must still start with it
// where the old reading is clear, and say exactly what to change where it is not.
func oldPolicy(key string) []byte {
	return []byte(`{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899", "receipts": {"path": "/tmp/hp-upg-r.jsonl"}, "keys": [` + key + `,
		{"name": "OTHER", "locations": ["https://api.other.example"], "approval": "none"}]}`)
}

func parses(t *testing.T, raw []byte) (*swappoint.Config, error) {
	t.Helper()
	vals := map[string][]byte{"K": []byte("made-up-upgrade-value-0123"), "OTHER": []byte("made-up-other-value-4567")}
	return swappoint.ParsePolicy(raw, mem{vals, make([]byte, 32)})
}

func TestOldPoliciesStillStart(t *testing.T) {
	base := `"name": "K", "locations": ["https://api.example.com"], "approval": "none", "site": {"header": "Authorization", "template": "Bearer {secret}"}`
	for what, key := range map[string]string{
		"exp null":     `{` + base + `, "exp": null}`,
		"note null":    `{` + base + `, "note": null}`,
		"site null":    `{"name": "K", "locations": ["https://api.example.com"], "approval": "none", "site": null}`,
		"member twice": `{` + base + `, "approval": "each"}`,
	} {
		if _, err := parses(t, oldPolicy(key)); err == nil {
			t.Errorf("%s: the new parser takes it as it is; the probe is wrong", what)
			continue
		}
		up, notes, err := upgradePolicy(oldPolicy(key))
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if _, err := parses(t, up); err != nil {
			t.Errorf("%s: still does not start: %v", what, err)
		}
		if len(notes) == 0 {
			t.Errorf("%s: converted without a note", what)
		}
	}
	// A member twice is read as the old gate read it: the last one counts.
	up, _, _ := upgradePolicy(oldPolicy(`{` + base + `, "approval": "each"}`))
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if json.Unmarshal(up, &doc) != nil || doc.Keys[0]["approval"] != "each" {
		t.Errorf("a member twice did not keep the last: %s", up)
	}
	// A clean policy goes through unchanged in meaning and with no note.
	clean := oldPolicy(`{` + base + `, "limits": {"quota": 9007199254740991}}`)
	up, notes, err := upgradePolicy(clean)
	if err != nil || len(notes) != 0 {
		t.Errorf("a clean policy: %v %v", err, notes)
	}
	if !strings.Contains(string(up), "9007199254740991") {
		t.Errorf("a whole number changed spelling: %s", up)
	}
}

func TestAPolicyThatCannotBeConvertedSaysWhatToChange(t *testing.T) {
	for what, key := range map[string]string{
		"a prefix ending in a letter": `{"name": "K", "locations": ["https://api.example.com"], "approval": "none", "site": {"header": "X-Key", "prefix": "key"}}`,
		"a letter next to {secret}":   `{"name": "K", "locations": ["https://api.example.com"], "approval": "none", "site": {"header": "Authorization", "template": "token{secret}"}}`,
	} {
		up, _, err := upgradePolicy(oldPolicy(key))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		_, perr := parses(t, up)
		if perr == nil {
			t.Errorf("%s: started", what)
			continue
		}
		msg := explainPolicyError(up, perr).Error()
		for _, want := range []string{"\"K\"", "- or _", "hushporter init --policy"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: the message does not say %q: %s", what, want, msg)
			}
		}
	}
}

// The gate itself, on a vault an older version sealed: it serves, or it says what to change.
func TestTheGateStartsOnAnOldVault(t *testing.T) {
	d := t.TempDir()
	open := func(key string) *vault.Vault {
		policy := `{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899", "receipts": {"path": "` + filepath.ToSlash(filepath.Join(d, "r.jsonl")) + `"}, "keys": [` + key + `]}`
		vp := filepath.Join(t.TempDir(), "vault")
		pw := []byte("made-up-password-for-a-test-0123")
		if err := vault.Create(vp, pw, &vault.Contents{Policy: []byte(policy), Values: map[string][]byte{"K": []byte("made-up-upgrade-value-0123")}, ReceiptKey: make([]byte, 32)}); err != nil {
			t.Fatal(err)
		}
		v, err := vault.Open(vp, pw)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan error, 1)
	old := open(`{"name": "K", "locations": ["https://api.invalid"], "approval": "none", "exp": null, "note": null, "approval": "each"}`)
	go func() { done <- ServeVault(old, ln) }()
	// A gate that refuses its policy says so at once; one that serves is still serving after two seconds.
	select {
	case err := <-done:
		t.Fatalf("the gate did not start: %v", err)
	case <-time.After(2 * time.Second):
	}
	if h := handleOf(t, "http://"+ln.Addr().String(), "K"); h == "" {
		t.Fatal("no handle for the key")
	}
	ln.Close()
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln2.Close()
	err := ServeVault(open(`{"name": "K", "locations": ["https://api.invalid"], "approval": "none", "site": {"header": "X-Key", "prefix": "key"}}`), ln2)
	if err == nil || !strings.Contains(err.Error(), `"K"`) || !strings.Contains(err.Error(), "hushporter init --policy") {
		t.Fatalf("the refusal does not say what to change: %v", err)
	}
}
