package syncvault

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"hushporter-cross/bundle"
)

func TestCRIT05SyncPinnedPeersAntiDowngradeHTTPAndWidening(t *testing.T) {
	trustedPub, trustedPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	pass := []byte("sync-passphrase-v101")
	items := []bundle.Item{
		{Name: "K1", Kind: "api_key", Value: "v1", Hosts: []string{"api.example"}, Mode: "ask", UpdatedAt: "2026-12-11T10:00:00Z", DeviceID: "d1"},
	}

	rogueBlob, err := Seal(pass, "rogue", roguePriv, SyncState{Revision: 3, Items: items}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenWithOptions(rogueBlob, pass, OpenOptions{TrustedPeers: []ed25519.PublicKey{trustedPub}, MinRevision: 1}); err == nil {
		t.Fatal("CRIT-05: rogue signer accepted despite trustedPeers pinning")
	}

	goodBlob, err := Seal(pass, "trusted", trustedPriv, SyncState{Revision: 2, Items: items}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenWithOptions(goodBlob, pass, OpenOptions{TrustedPeers: []ed25519.PublicKey{trustedPub}, MinRevision: 3}); err == nil {
		t.Fatal("CRIT-05: downgraded revision 2 accepted when minRevision=3")
	}
	if st, _, err := OpenWithOptions(goodBlob, pass, OpenOptions{TrustedPeers: []ed25519.PublicKey{trustedPub}, MinRevision: 2}); err != nil || st.Revision != 2 {
		t.Fatalf("expected valid trusted peer blob to open: st=%+v err=%v", st, err)
	}

	// Plaintext http:// sync target must be rejected
	if err := Push("http://127.0.0.1:9/vault.hpsync", goodBlob, "tok"); err == nil {
		t.Fatal("CRIT-05: Push allowed plaintext http://")
	}
	if _, err := Pull("http://127.0.0.1:9/vault.hpsync", "tok"); err == nil {
		t.Fatal("CRIT-05: Pull allowed plaintext http://")
	}
	if err := Push("hushporter-cloud://vault", goodBlob, ""); err == nil {
		t.Fatal("CRIT-05: Push allowed unlaunched hushporter-cloud://")
	}

	// New automatic key with empty hosts must be quarantined to ask
	res := Merge(1, nil, 2, []bundle.Item{
		{Name: "AUTO_EMPTY", Kind: "api_key", Value: "v", Hosts: nil, Mode: "automatic", UpdatedAt: "2026-12-11T11:00:00Z", DeviceID: "d2"},
	})
	if len(res.PendingApprovals) != 1 || res.Merged[0].Mode != "ask" {
		t.Fatalf("CRIT-05: new automatic key with empty hosts was not quarantined: %+v", res)
	}

	// Widening: clearing hosts or empty default mode must be treated as widening
	res2 := Merge(2, items, 3, []bundle.Item{
		{Name: "K1", Kind: "api_key", Value: "v2", Hosts: nil, Mode: "", UpdatedAt: "2026-12-11T12:00:00Z", DeviceID: "d2"},
	})
	if len(res2.PendingApprovals) != 1 || res2.Merged[0].Mode != "ask" || len(res2.Merged[0].Hosts) != 1 {
		t.Fatalf("CRIT-05: clearing hosts or empty mode was not quarantined: %+v", res2)
	}
}
