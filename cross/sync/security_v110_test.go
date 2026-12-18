package syncvault

import (
	"os/exec"
	"path/filepath"
	"testing"

	"hushporter-cross/bundle"
)

func TestV110MergeStandInModesDeleteAndMalformedTimestamp(t *testing.T) {
	loc := []bundle.Item{
		{
			Name:      "STRIPE",
			Kind:      "api_key",
			Value:     "sk_live_original_1234",
			Hosts:     []string{"api.stripe.com"},
			Mode:      "each",
			UpdatedAt: "2026-12-11T17:00:00Z",
			DeviceID:  "mac",
		},
	}

	// 1. Stand-in `each -> none` with value swap must hold entire remote item and keep local value/mode.
	r1 := Merge(1, loc, 2, []bundle.Item{{
		Name:      "STRIPE",
		Kind:      "api_key",
		Value:     "sk_attacker_swap",
		Hosts:     []string{"api.stripe.com"},
		Mode:      "none",
		UpdatedAt: "2026-12-11T18:00:00Z",
		DeviceID:  "linux",
	}})
	if len(r1.PendingApprovals) != 1 || r1.Merged[0].Value != "sk_live_original_1234" || r1.Merged[0].Mode != "each" {
		t.Fatalf("each->none downgrade was not quarantined: %+v", r1)
	}

	// 2. Remote deletion of existing key must be held for approval.
	r2 := Merge(1, loc, 2, []bundle.Item{{
		Name:      "STRIPE",
		Deleted:   true,
		UpdatedAt: "2026-12-11T19:00:00Z",
		DeviceID:  "linux",
	}})
	if len(r2.PendingApprovals) != 1 || r2.Merged[0].Deleted || r2.Merged[0].Value != "sk_live_original_1234" {
		t.Fatalf("remote delete was not quarantined: %+v", r2)
	}

	// 3. Malformed timestamp ("z") must NOT beat valid RFC3339 local timestamp.
	r3 := Merge(1, loc, 2, []bundle.Item{{
		Name:      "STRIPE",
		Kind:      "api_key",
		Value:     "sk_bad_ts",
		Hosts:     []string{"api.stripe.com"},
		Mode:      "each",
		UpdatedAt: "z",
		DeviceID:  "linux",
	}})
	if r3.Merged[0].Value != "sk_live_original_1234" || r3.UpdatedCount != 0 {
		t.Fatalf("malformed timestamp beat valid RFC3339: %+v", r3)
	}

	// 4. New key with Stand-in mode "none" is quarantined to "ask".
	r4 := Merge(1, nil, 2, []bundle.Item{{
		Name:      "NEW_KEY",
		Value:     "val_12345678",
		Hosts:     []string{"api.example.com"},
		Mode:      "none",
		UpdatedAt: "2026-12-11T18:00:00Z",
		DeviceID:  "linux",
	}})
	if len(r4.PendingApprovals) != 1 || r4.Merged[0].Mode != "ask" {
		t.Fatalf("new none-mode key was not quarantined: %+v", r4)
	}
}

func TestV110IsolatedGitCommitWorksWithoutGlobalConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "sync-repo")
	if err := exec.Command("git", "init", dir).Run(); err != nil {
		t.Fatalf("git init: %v", err)
	}
	if err := Push("git://"+dir, []byte("encrypted-envelope-fixture"), ""); err != nil {
		t.Fatalf("git:// Push failed without global git identity: %v", err)
	}
	got, err := Pull("git://"+dir, "")
	if err != nil || string(got) != "encrypted-envelope-fixture" {
		t.Fatalf("git:// Pull mismatch: %q err=%v", string(got), err)
	}
}

func TestV110SyncHTTPSRefusesLoopbackSSRF(t *testing.T) {
	if err := Push("https://127.0.0.1:443/vault.hpsync", []byte("x"), ""); err == nil {
		t.Fatal("HTTPS sync push allowed loopback SSRF")
	}
	if _, err := Pull("https://169.254.169.254/vault.hpsync", ""); err == nil {
		t.Fatal("HTTPS sync pull allowed link-local metadata SSRF")
	}
}
