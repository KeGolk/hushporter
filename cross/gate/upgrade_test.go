package gate

import (
	"encoding/json"
	"strings"
	"testing"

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
