// Package license provides offline Ed25519 verification of Hushporter Pro and
// Team license tokens (HPLIC1.<payload>.<sig>) shared byte-compatibly with Swift.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	RootPublicKeyHex = "5757d410fe4cf7f1c57145a156255b6229e52a30e68b26529bea82ea6bfeefbc"
	TokenPrefix      = "HPLIC1."
	TokenPrefixV2    = "HPLIC2."
	// RevocationSelfTestID is always revoked, so a build can show its revocation list works.
	RevocationSelfTestID = "lic_revoked_selftest"
)

// RT-13 (3), as ProLicense.swift: HPLIC2 names its signing key (kid) and signs
// "hushporter-license-v2\x00" + kid + "\x00" + payload, so an HPLIC1 signature never verifies as HPLIC2.
var (
	RootKeys    = map[string]string{"hp-root-2026": RootPublicKeyHex}
	RevokedKids = map[string]bool{}
	RevokedIDs  = map[string]bool{RevocationSelfTestID: true}
)

// SignedBytesV2 is what an HPLIC2 signature covers.
func SignedBytesV2(kid string, payload []byte) []byte {
	b := append([]byte("hushporter-license-v2\x00"), kid...)
	b = append(b, 0)
	return append(b, payload...)
}

var PaidFeatures = []struct {
	ID   string
	Name string
}{
	{ID: "managed-cloud-sync", Name: "Managed Cloud Vault Sync"},
	{ID: "managed-cloud-relay", Name: "Managed Hushporter Cloud Relay"},
	{ID: "team-fleet-seats", Name: "Team Fleet Policy Seats"},
	{ID: "compliance-siem-export", Name: "Signed SIEM Audit Feed"},
}

type Claims struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	Tier      string   `json:"tier"` // community | pro | team
	Holder    string   `json:"holder"`
	Seats     int      `json:"seats"`
	IssuedAt  string   `json:"issuedAt"`
	ExpiresAt string   `json:"expiresAt"`
	Features  []string `json:"features"`
	Kid       *string  `json:"kid,omitempty"`
}

func Verify(token string, now time.Time) (*Claims, error) {
	keys := map[string]ed25519.PublicKey{}
	for kid, h := range RootKeys {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("invalid embedded license root key")
		}
		keys[kid] = ed25519.PublicKey(b)
	}
	legacy, _ := hex.DecodeString(RootPublicKeyHex)
	return VerifyWithKeys(token, keys, ed25519.PublicKey(legacy), now, RevokedIDs)
}

// VerifyWithKey checks an HPLIC1 token against one key (tests, and the 1.0.0 API).
func VerifyWithKey(token string, pub ed25519.PublicKey, now time.Time) (*Claims, error) {
	return VerifyWithKeys(token, nil, pub, now, RevokedIDs)
}

// VerifyWithKeys checks HPLIC2 against keys by id and HPLIC1 against legacy, then the claims and the revocation list.
func VerifyWithKeys(token string, keys map[string]ed25519.PublicKey, legacy ed25519.PublicKey, now time.Time, revoked map[string]bool) (*Claims, error) {
	token = strings.TrimSpace(token)
	v2 := strings.HasPrefix(token, TokenPrefixV2)
	if !v2 && !strings.HasPrefix(token, TokenPrefix) {
		return nil, errors.New("token must start with HPLIC1. or HPLIC2.")
	}
	parts := strings.Split(token[len(TokenPrefix):], ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed HPLIC1 license token")
	}
	payloadRaw, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("corrupt HPLIC1 payload encoding")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("corrupt HPLIC1 signature")
	}
	if v2 {
		// The kid is read before the signature only to pick the key; the signature covers it.
		var peek Claims
		if json.Unmarshal(payloadRaw, &peek) != nil || peek.Kid == nil || RevokedKids[*peek.Kid] {
			return nil, errors.New("invalid HPLIC2 signature")
		}
		k, ok := keys[*peek.Kid]
		if !ok || !ed25519.Verify(k, SignedBytesV2(*peek.Kid, payloadRaw), sig) {
			return nil, errors.New("invalid HPLIC2 signature")
		}
	} else if len(legacy) != ed25519.PublicKeySize || !ed25519.Verify(legacy, payloadRaw, sig) {
		return nil, errors.New("invalid HPLIC1 signature")
	}
	want := 1
	if v2 {
		want = 2
	}
	var c Claims
	if err := json.Unmarshal(payloadRaw, &c); err != nil || c.V != want || (c.Kid != nil) != v2 || c.ID == "" {
		return nil, errors.New("invalid license claims")
	}
	switch c.Tier {
	case "community", "pro", "team":
	default:
		return nil, errors.New("invalid HPLIC1 license tier")
	}
	if c.Seats < 1 {
		return nil, errors.New("invalid HPLIC1 seat count")
	}
	issued, err := time.Parse(time.RFC3339, c.IssuedAt)
	if err != nil {
		return nil, errors.New("invalid HPLIC1 issuedAt date")
	}
	exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil {
		return nil, errors.New("invalid HPLIC1 expiration date")
	}
	if issued.UTC().After(exp.UTC()) || issued.UTC().After(now.UTC().Add(5*time.Minute)) {
		return nil, errors.New("invalid HPLIC1 issue/expiry window")
	}
	if revoked[c.ID] {
		return nil, fmt.Errorf("license %s has been revoked", c.ID)
	}
	if now.UTC().After(exp.UTC()) {
		return nil, fmt.Errorf("license %s expired on %s", c.ID, c.ExpiresAt)
	}
	return &c, nil
}

func (c *Claims) AllowsFeature(featureID string) bool {
	if c == nil {
		return false
	}
	if c.Tier == "team" {
		for _, pf := range PaidFeatures {
			if pf.ID == featureID {
				return true
			}
		}
		return false
	}
	for _, f := range c.Features {
		if f == featureID {
			return true
		}
	}
	return false
}

func DefaultLicenseFile() string {
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(d) {
			return filepath.Join(d, "Hushporter", "license.token")
		}
		h, _ := os.UserHomeDir()
		return filepath.Join(h, "AppData", "Local", "Hushporter", "license.token")
	case "darwin":
		h, _ := os.UserHomeDir()
		return filepath.Join(h, "Library", "Application Support", "Hushporter-Cross", "license.token")
	default:
		if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
			return filepath.Join(d, "hushporter", "license.token")
		}
		h, _ := os.UserHomeDir()
		return filepath.Join(h, ".local", "share", "hushporter", "license.token")
	}
}
