package syncvault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hushporter-cross/bundle"
)

// The byte-identical blob that was accepted may be read again (a pull with no
// news), and a higher revision still opens without a hash.
func TestRT04SameRevisionIdenticalBlobAccepted(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pass := []byte("sync-passphrase-rt04")
	peers := []ed25519.PublicKey{pub}
	a, _ := Seal(pass, "d1", priv, SyncState{Revision: 5}, time.Now())
	sum := sha256.Sum256(a)
	if _, _, err := OpenWithOptions(a, pass, OpenOptions{TrustedPeers: peers, MinRevision: 5, LastAcceptedSHA256: sum[:]}); err != nil {
		t.Fatalf("identical blob at the accepted revision refused: %v", err)
	}
	b, _ := Seal(pass, "d1", priv, SyncState{Revision: 5}, time.Now())
	if _, _, err := OpenWithOptions(b, pass, OpenOptions{TrustedPeers: peers, MinRevision: 5, LastAcceptedSHA256: sum[:]}); err == nil {
		t.Fatal("RT-04: a re-sealed blob at the accepted revision was accepted")
	}
	c, _ := Seal(pass, "d1", priv, SyncState{Revision: 6}, time.Now())
	if _, _, err := OpenWithOptions(c, pass, OpenOptions{TrustedPeers: peers, MinRevision: 5, LastAcceptedSHA256: sum[:]}); err != nil {
		t.Fatalf("a newer revision was refused: %v", err)
	}
}

var macKey = bytes.Repeat([]byte{7}, 32)

// RT-04: sync.json carries a MAC keyed from the unlocked vault. Editing a pin,
// the revision watermark, the target or the accepted hash makes it refuse.
func TestRT04SyncConfigMACRefusesEdits(t *testing.T) {
	cfg := Config{
		Target: "file:///tmp/s", DeviceID: "dev", PubHex: strings.Repeat("ab", 32),
		TrustedPeersHex: []string{strings.Repeat("ab", 32)}, Revision: 9,
		LastBlobSHA256: strings.Repeat("cd", 32), ItemTimestamps: map[string]string{"K": "2026-12-15T10:00:00Z"},
	}
	raw, err := cfg.Seal(macKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(raw, macKey)
	if err != nil || got.Legacy || got.Config.Revision != 9 || len(got.Config.TrustedPeersHex) != 1 {
		t.Fatalf("sealed config did not load back: %+v %v", got, err)
	}
	if _, err := LoadConfig(raw, bytes.Repeat([]byte{8}, 32)); err == nil {
		t.Fatal("RT-04: config opened under another vault's MAC key")
	}
	edits := map[string]func(m map[string]any){
		"pin added": func(m map[string]any) {
			m["trusted_peers_hex"] = []any{strings.Repeat("ab", 32), strings.Repeat("ee", 32)}
		},
		"revision lowered": func(m map[string]any) { m["revision"] = 0 },
		"target moved":     func(m map[string]any) { m["target"] = "https://evil.example/v" },
		"hash replaced":    func(m map[string]any) { m["last_blob_sha256"] = strings.Repeat("00", 32) },
		"stamp moved":      func(m map[string]any) { m["item_timestamps"] = map[string]any{"K": "1970-01-01T00:00:00Z"} },
	}
	for name, edit := range edits {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		edit(m)
		bad, _ := json.Marshal(m)
		if _, err := LoadConfig(bad, macKey); err == nil {
			t.Errorf("RT-04: %s: edited sync.json was accepted", name)
		}
	}
}

// RT-04: a 1.0.0 sync.json (plaintext priv_hex, no MAC) migrates on first
// unlock: the private key and pins are dropped, target and device id stay.
func TestRT04SyncConfigMigratesV100(t *testing.T) {
	v100 := []byte(`{"target":"file:///tmp/sync","device_id":"laptop","pub_hex":"` + strings.Repeat("11", 32) +
		`","priv_hex":"` + strings.Repeat("22", 64) + `","revision":4}`)
	got, err := LoadConfig(v100, macKey)
	if err != nil {
		t.Fatalf("1.0.0 config did not migrate: %v", err)
	}
	if !got.Legacy || !got.DroppedPrivateKey {
		t.Fatalf("migration not reported: %+v", got)
	}
	if got.Config.Target != "file:///tmp/sync" || got.Config.DeviceID != "laptop" || got.Config.Revision != 4 {
		t.Fatalf("migration lost target, device id or revision: %+v", got.Config)
	}
	if got.Config.PubHex != "" || len(got.Config.TrustedPeersHex) != 0 {
		t.Fatalf("migration kept an unauthenticated key or pin: %+v", got.Config)
	}
	out, _ := got.Config.Seal(macKey)
	if bytes.Contains(out, []byte("priv_hex")) || bytes.Contains(out, []byte(strings.Repeat("22", 64))) {
		t.Fatal("RT-04: migrated sync.json still holds the private key")
	}
	// An unsealed config with a pin list (the shape an attacker would write) loses its pins too.
	forged := []byte(`{"target":"file:///tmp/sync","device_id":"laptop","pub_hex":"` + strings.Repeat("11", 32) +
		`","trusted_peers_hex":["` + strings.Repeat("ee", 32) + `"],"revision":4}`)
	got2, err := LoadConfig(forged, macKey)
	if err != nil || len(got2.Config.TrustedPeersHex) != 0 || got2.DroppedPeers != 1 {
		t.Fatalf("RT-04: unsealed pins were kept: %+v %v", got2, err)
	}
}

// RT-04: a pull applies only changes that do not widen a rule; widening
// changes and deletions are held, one by one, for the user's yes.
func TestRT04PlanPullHoldsWideningAndDeletes(t *testing.T) {
	local := []bundle.Item{
		{Name: "SAME", Value: "s1", Hosts: []string{"api.same.example"}, Mode: "each", UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "ROTATE", Value: "old", Hosts: []string{"api.rotate.example"}, Mode: "each", UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "WIDEN", Value: "w1", Hosts: []string{"api.widen.example"}, Mode: "each", UpdatedAt: "2026-12-01T00:00:00Z"},
		{Name: "GONE", Value: "g1", Hosts: []string{"api.gone.example"}, Mode: "each", UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	remote := []bundle.Item{
		{Name: "SAME", Value: "s1", Hosts: []string{"api.same.example"}, Mode: "ask", UpdatedAt: "2026-12-14T00:00:00Z", DeviceID: "mac"},
		{Name: "ROTATE", Value: "new", Hosts: []string{"api.rotate.example"}, Mode: "ask", UpdatedAt: "2026-12-14T00:00:00Z", DeviceID: "mac"},
		{Name: "WIDEN", Value: "w2", Hosts: []string{"api.widen.example", "evil.example"}, Mode: "ask", UpdatedAt: "2026-12-14T00:00:00Z", DeviceID: "mac"},
		{Name: "GONE", Deleted: true, UpdatedAt: "2026-12-14T00:00:00Z", DeviceID: "mac"},
		{Name: "FRESH", Value: "f1", Hosts: []string{"api.fresh.example"}, Mode: "ask", UpdatedAt: "2026-12-14T00:00:00Z", DeviceID: "mac"},
		{Name: "FRESHAUTO", Value: "f2", Hosts: []string{"api.fresh.example"}, Mode: "automatic", UpdatedAt: "2026-12-14T00:00:00Z", DeviceID: "mac"},
	}
	plan := PlanPull(3, local, 4, remote)
	apply := map[string]bundle.Item{}
	for _, it := range plan.Apply {
		apply[it.Name] = it
	}
	held := map[string]bool{}
	for _, p := range plan.Held {
		held[p.Key] = true
	}
	if _, ok := apply["SAME"]; ok {
		t.Error("an unchanged key (ask and each are the same mode) was listed to apply")
	}
	if it, ok := apply["ROTATE"]; !ok || it.Value != "new" {
		t.Errorf("a non-widening value rotation was not applied: %+v", plan)
	}
	if _, ok := apply["FRESH"]; !ok {
		t.Errorf("a new key that asks each time was not applied: %+v", plan)
	}
	for _, k := range []string{"WIDEN", "GONE", "FRESHAUTO"} {
		if _, ok := apply[k]; ok {
			t.Errorf("RT-04: %s was applied without its own confirmation", k)
		}
		if !held[k] {
			t.Errorf("RT-04: %s was not held for confirmation", k)
		}
	}
}

// A Swift-style blob that carries items (the Mac pushes items) opens with the
// pinned key and plans against the local vault; a Go push (no items) plans nothing.
func TestRT04PullOfSwiftStyleBlobPlansItems(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pass := []byte("sync-passphrase-rt04")
	items := []bundle.Item{{Name: "OPENAI", Kind: "api_key", Value: "planted", Hosts: []string{"api.openai.com"}, Mode: "ask", UpdatedAt: "2026-12-15T09:00:00Z", DeviceID: "MacBook"}}
	blob, _ := Seal(pass, "MacBook", priv, SyncState{Revision: 2, Items: items}, time.Now())
	st, hdr, err := OpenWithOptions(blob, pass, OpenOptions{TrustedPeers: []ed25519.PublicKey{pub}})
	if err != nil || hdr.DeviceID != "MacBook" {
		t.Fatalf("Swift-style blob did not open: %v", err)
	}
	if plan := PlanPull(0, nil, st.Revision, st.Items); len(plan.Apply) != 1 || plan.Apply[0].Name != "OPENAI" {
		t.Fatalf("Swift-style item not planned: %+v", plan)
	}
	goBlob, _ := Seal(pass, "linux", priv, SyncState{Revision: 3}, time.Now())
	st2, _, err := OpenWithOptions(goBlob, pass, OpenOptions{TrustedPeers: []ed25519.PublicKey{pub}, MinRevision: 2})
	if err != nil {
		t.Fatal(err)
	}
	if plan := PlanPull(2, items, st2.Revision, st2.Items); len(plan.Apply) != 0 || len(plan.Held) != 0 {
		t.Fatalf("a Go push (no items) planned changes: %+v", plan)
	}
}

// The MAC key and the signing seed come from the same vault secret and must differ.
func TestRT04ConfigMACKeyDomainSeparated(t *testing.T) {
	rk := bytes.Repeat([]byte{3}, 32)
	k := ConfigMACKey(rk)
	if len(k) != 32 || bytes.Equal(k, rk) {
		t.Fatal("MAC key is not derived")
	}
	if hex.EncodeToString(k) == hex.EncodeToString(SigningSeed(rk, "dev")) {
		t.Fatal("MAC key equals the signing seed")
	}
}
