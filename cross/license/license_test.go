package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestOfflineLicenseVerifyAndFeatureGate(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claims := Claims{
		V:         1,
		ID:        "lic_pro_001",
		Tier:      "pro",
		Holder:    "builder@example.test",
		Seats:     1,
		IssuedAt:  "2026-12-11T00:00:00Z",
		ExpiresAt: "2027-12-11T00:00:00Z",
		Features:  []string{"managed-cloud-sync", "managed-cloud-relay"},
	}
	payloadRaw, _ := json.Marshal(claims)
	sig := ed25519.Sign(priv, payloadRaw)
	token := TokenPrefix + base64.RawURLEncoding.EncodeToString(payloadRaw) + "." + base64.RawURLEncoding.EncodeToString(sig)

	got, err := VerifyWithKey(token, pub, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !got.AllowsFeature("managed-cloud-sync") || got.AllowsFeature("compliance-siem-export") {
		t.Fatalf("unexpected feature gates for pro: %+v", got.Features)
	}

	// Expired token rejected
	if _, err := VerifyWithKey(token, pub, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expired license accepted")
	}
}
