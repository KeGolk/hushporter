package syncvault

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"hushporter-cross/bundle"
)

func TestSyncSealOpenPushPullAndRuleWideningSafety(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("sync-passphrase-123")
	state := SyncState{
		Revision: 3,
		Items: []bundle.Item{
			{
				Name:      "GITHUB_TOKEN",
				Kind:      "api_key",
				Value:     "tok_newer",
				Hosts:     []string{"api.github.com", "evil.example"},
				Mode:      "automatic",
				UpdatedAt: "2026-12-11T17:10:00Z",
				DeviceID:  "win-workstation",
			},
		},
	}

	blob, err := Seal(pass, "win-workstation", priv, state, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	syncDir := filepath.Join(t.TempDir(), "folder")
	if err := Push("file://"+syncDir, blob, ""); err != nil {
		t.Fatal(err)
	}
	pulled, err := Pull("file://"+syncDir, "")
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := Open(pulled, pass, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}

	local := []bundle.Item{
		{
			Name:      "GITHUB_TOKEN",
			Kind:      "api_key",
			Value:     "tok_older",
			Hosts:     []string{"api.github.com"},
			Mode:      "ask",
			UpdatedAt: "2026-12-11T17:00:00Z",
			DeviceID:  "mac-laptop",
		},
	}
	res := Merge(1, local, st.Revision, st.Items)
	if len(res.PendingApprovals) != 1 {
		t.Fatalf("expected widening rule approval pending, got %+v", res.PendingApprovals)
	}
	// Both secret value AND narrower rule stay untouched until the widening remote item is explicitly approved.
	if res.Merged[0].Value != "tok_older" || res.Merged[0].Mode != "ask" || len(res.Merged[0].Hosts) != 1 {
		t.Fatalf("unexpected merged rule safety: %+v", res.Merged[0])
	}
}
