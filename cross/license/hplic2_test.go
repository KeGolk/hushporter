package license

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"
)

// The same vector is checked by Swift (HPLIC2VectorTests), so both verify the exact same bytes.
const (
	vecPubHex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
	vecGood   = "HPLIC2.eyJ2IjoyLCJraWQiOiJocC10ZXN0LXZlYyIsImlkIjoibGljX3ZlY3Rvcl92MiIsInRpZXIiOiJwcm8iLCJob2xkZXIiOiJWZWN0b3IiLCJzZWF0cyI6MSwiaXNzdWVkQXQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImV4cGlyZXNBdCI6IjIwOTktMDEtMDFUMDA6MDA6MDBaIiwiZmVhdHVyZXMiOlsibWFuYWdlZC1jbG91ZC1zeW5jIl19.8oFENsxtEMRmjveIR5AvxZGDES4DsEOfw5vNsnevy6e6neeXBDt717ShWCGsEgp1zNBQzhJvkKUKWy8xMdmQDA"
	// The same payload signed the HPLIC1 way (no domain, no kid in the signed bytes).
	vecV1Sig = "HPLIC2.eyJ2IjoyLCJraWQiOiJocC10ZXN0LXZlYyIsImlkIjoibGljX3ZlY3Rvcl92MiIsInRpZXIiOiJwcm8iLCJob2xkZXIiOiJWZWN0b3IiLCJzZWF0cyI6MSwiaXNzdWVkQXQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImV4cGlyZXNBdCI6IjIwOTktMDEtMDFUMDA6MDA6MDBaIiwiZmVhdHVyZXMiOlsibWFuYWdlZC1jbG91ZC1zeW5jIl19.NgKcGiDvdHh0T_hsBqUv4hBYNevpgEdbcJE6gyzMC9mvm0nHlRKsUF_Ibg8eFmqM9F7ekz13UbEoVGlF4_klDg"
)

func TestHPLIC2VectorMatchesSwift(t *testing.T) {
	b, _ := hex.DecodeString(vecPubHex)
	keys := map[string]ed25519.PublicKey{"hp-test-vec": ed25519.PublicKey(b)}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := VerifyWithKeys(vecGood, keys, nil, now, map[string]bool{})
	if err != nil || c.ID != "lic_vector_v2" || c.Kid == nil || *c.Kid != "hp-test-vec" {
		t.Fatalf("the HPLIC2 vector did not verify: %v %+v", err, c)
	}
	if _, err := VerifyWithKeys(vecV1Sig, keys, nil, now, map[string]bool{}); err == nil {
		t.Fatal("an HPLIC1-style signature verified as HPLIC2")
	}
	if _, err := VerifyWithKeys(vecGood, map[string]ed25519.PublicKey{"other": ed25519.PublicKey(b)}, nil, now, map[string]bool{}); err == nil {
		t.Fatal("a kid with no key verified")
	}
	if _, err := VerifyWithKeys(vecGood, keys, nil, now, map[string]bool{"lic_vector_v2": true}); err == nil {
		t.Fatal("a revoked id verified")
	}
	// HPLIC2 bytes with the HPLIC1 prefix are an HPLIC1 token whose payload says v2: refused.
	if _, err := VerifyWithKeys("HPLIC1."+vecGood[len(TokenPrefixV2):], keys, ed25519.PublicKey(b), now, map[string]bool{}); err == nil {
		t.Fatal("an HPLIC2 payload verified under the HPLIC1 prefix")
	}
	if !RevokedIDs[RevocationSelfTestID] {
		t.Fatal("the shipped revocation list lost its self-test id")
	}
}
