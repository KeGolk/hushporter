package syncvault

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"hushporter-cross/bundle"
)

// RT-04: a blob at the revision already accepted must be the very blob that
// was accepted. A peer (or anyone holding an old signed blob) must not be able
// to swap in different content at the same revision number.
func TestRT04SameRevisionReplayRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pass := []byte("sync-passphrase-rt04")
	peers := []ed25519.PublicKey{pub}
	a, err := Seal(pass, "d1", priv, SyncState{Revision: 5, Items: []bundle.Item{{Name: "A", Mode: "each", UpdatedAt: "2026-12-15T10:00:00Z"}}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(pass, "d1", priv, SyncState{Revision: 5, Items: []bundle.Item{{Name: "B", Mode: "each", UpdatedAt: "2026-12-15T10:00:00Z"}}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The device accepted revision 5 (blob a) last time; it pulls again and finds b.
	if _, _, err := OpenWithOptions(b, pass, OpenOptions{TrustedPeers: peers, MinRevision: 5}); err == nil {
		t.Fatal("RT-04: a different blob at the already accepted revision was accepted")
	}
	_ = a
}
