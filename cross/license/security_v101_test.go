package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestHIGH12LicenseStrictClaimsAndTeamAllowlist(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	mint := func(c Claims) string {
		raw, _ := json.Marshal(c)
		sig := ed25519.Sign(priv, raw)
		return TokenPrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	// Bad tier
	if _, err := VerifyWithKey(mint(Claims{V: 1, ID: "l1", Tier: "root", Holder: "a@b", Seats: 1, IssuedAt: "2026-12-11T00:00:00Z", ExpiresAt: "2027-12-11T00:00:00Z"}), pub, now); err == nil {
		t.Fatal("HIGH-12: invalid tier accepted")
	}
	// Seats <= 0
	if _, err := VerifyWithKey(mint(Claims{V: 1, ID: "l2", Tier: "pro", Holder: "a@b", Seats: 0, IssuedAt: "2026-12-11T00:00:00Z", ExpiresAt: "2027-12-11T00:00:00Z"}), pub, now); err == nil {
		t.Fatal("HIGH-12: seats=0 accepted")
	}
	// Future issuedAt (> 5m ahead of now)
	if _, err := VerifyWithKey(mint(Claims{V: 1, ID: "l3", Tier: "pro", Holder: "a@b", Seats: 1, IssuedAt: "2026-12-20T00:00:00Z", ExpiresAt: "2027-12-11T00:00:00Z"}), pub, now); err == nil {
		t.Fatal("HIGH-12: future issuedAt accepted")
	}
	// Missing/invalid issuedAt
	if _, err := VerifyWithKey(mint(Claims{V: 1, ID: "l4", Tier: "pro", Holder: "a@b", Seats: 1, IssuedAt: "not-a-date", ExpiresAt: "2027-12-11T00:00:00Z"}), pub, now); err == nil {
		t.Fatal("HIGH-12: malformed issuedAt accepted")
	}
	// Team tier must only allow known features, not arbitrary unknown strings
	teamTok := mint(Claims{V: 1, ID: "l5", Tier: "team", Holder: "a@b", Seats: 5, IssuedAt: "2026-12-11T00:00:00Z", ExpiresAt: "2027-12-11T00:00:00Z"})
	c, err := VerifyWithKey(teamTok, pub, now)
	if err != nil {
		t.Fatalf("valid team license rejected: %v", err)
	}
	if !c.AllowsFeature("team-fleet-seats") {
		t.Fatal("team license must allow team-fleet-seats")
	}
	if c.AllowsFeature("arbitrary-unregistered-feature") {
		t.Fatal("HIGH-12: team tier must NOT wildcard-allow unknown feature IDs")
	}
}
