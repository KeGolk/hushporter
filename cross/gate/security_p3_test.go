package gate

import (
	"encoding/json"
	"testing"

	"hushporter-cross/bundle"
	"hushporter-cross/vault"
)

const p3Policy = `{"stand_in_policy": 1, "audience": "http://127.0.0.1:8899", "receipts": {"path": "/tmp/hp-p3-r.jsonl"}, "keys": [
	{"name": "ROTATE", "locations": ["https://api.rotate.example"], "approval": "each", "site": {"header": "Authorization", "template": "Bearer {secret}"}},
	{"name": "GONE", "locations": ["https://api.gone.example"], "approval": "writes"}
]}`

func p3Vault() *vault.Vault {
	return vault.New(&vault.Contents{Policy: []byte(p3Policy), ReceiptKey: make([]byte, 32),
		Values: map[string][]byte{"ROTATE": []byte("old-value-1"), "GONE": []byte("gone-value-1")}})
}

// RT-04: the vault's keys are listed as sync items in the shape a Swift peer
// sends (bare hosts, approval as mode), so Merge compares like with like.
func TestRT04SyncItemsFromVault(t *testing.T) {
	v := p3Vault()
	items, err := SyncItems(v, map[string]string{"ROTATE": "2026-12-01T00:00:00Z"}, "linux")
	if err != nil || len(items) != 2 {
		t.Fatalf("items: %+v %v", items, err)
	}
	if items[1].Name != "ROTATE" || items[1].Hosts[0] != "api.rotate.example" || items[1].Mode != "each" ||
		items[1].Value != "old-value-1" || items[1].UpdatedAt != "2026-12-01T00:00:00Z" {
		t.Fatalf("ROTATE listed wrong: %+v", items[1])
	}
	if items[0].UpdatedAt != "1970-01-01T00:00:00Z" {
		t.Fatalf("a key with no stamp must not look new: %+v", items[0])
	}
}

// RT-04: applying keeps every other policy member (site, header), maps a Swift
// mode back to a Stand-in approval, turns hosts into https origins, adds and
// deletes keys, and the result still parses as a policy.
func TestRT04ApplySyncChangesKeepsPolicyValid(t *testing.T) {
	v := p3Vault()
	changes := []bundle.Item{
		{Name: "ROTATE", Value: "new-value-1", Hosts: []string{"api.rotate.example"}, Mode: "ask"},
		{Name: "FRESH", Value: "fresh-value-1", Hosts: []string{"api.fresh.example"}, Mode: "automatic"},
		{Name: "GONE", Deleted: true},
	}
	if err := ApplySync(v, changes); err != nil {
		t.Fatal(err)
	}
	var p struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(v.Policy(), &p); err != nil {
		t.Fatal(err)
	}
	by := map[string]map[string]json.RawMessage{}
	for _, k := range p.Keys {
		var n string
		_ = json.Unmarshal(k["name"], &n)
		by[n] = k
	}
	if _, ok := by["GONE"]; ok {
		t.Error("deleted key still in the policy")
	}
	if _, err := v.Value("GONE"); err == nil {
		t.Error("deleted key still has a value")
	}
	if string(by["ROTATE"]["approval"]) != `"each"` || by["ROTATE"]["site"] == nil {
		t.Errorf("ROTATE lost its approval or site: %s %s", by["ROTATE"]["approval"], by["ROTATE"]["site"])
	}
	if string(by["FRESH"]["approval"]) != `"none"` || string(by["FRESH"]["locations"]) != `["https://api.fresh.example"]` {
		t.Errorf("FRESH mapped wrong: %s %s", by["FRESH"]["approval"], by["FRESH"]["locations"])
	}
	if b, _ := v.Value("ROTATE"); string(b) != "new-value-1" {
		t.Error("ROTATE value not rotated")
	}
}

// A host that is not a bare host (another scheme, a path) is refused whole:
// nothing in the vault changes.
func TestRT04ApplySyncRefusesBadHost(t *testing.T) {
	v := p3Vault()
	before := string(v.Policy())
	err := ApplySync(v, []bundle.Item{{Name: "ROTATE", Value: "xxxxxxxxxx", Hosts: []string{"http://api.rotate.example"}, Mode: "each"}})
	if err == nil {
		t.Fatal("a plaintext http host was applied")
	}
	if string(v.Policy()) != before {
		t.Fatal("a refused apply changed the policy")
	}
	if b, _ := v.Value("ROTATE"); string(b) != "old-value-1" {
		t.Fatal("a refused apply changed a value")
	}
}
