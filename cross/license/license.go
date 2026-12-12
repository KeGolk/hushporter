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
)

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
}

func Verify(token string, now time.Time) (*Claims, error) {
	pubBytes, err := hex.DecodeString(RootPublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid embedded license root key")
	}
	return VerifyWithKey(token, ed25519.PublicKey(pubBytes), now)
}

func VerifyWithKey(token string, pub ed25519.PublicKey, now time.Time) (*Claims, error) {
	if !strings.HasPrefix(token, TokenPrefix) {
		return nil, errors.New("token must start with HPLIC1.")
	}
	parts := strings.Split(strings.TrimPrefix(token, TokenPrefix), ".")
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
	if !ed25519.Verify(pub, payloadRaw, sig) {
		return nil, errors.New("invalid HPLIC1 signature")
	}
	var c Claims
	if err := json.Unmarshal(payloadRaw, &c); err != nil || c.V != 1 || c.ID == "" {
		return nil, errors.New("invalid HPLIC1 claims")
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
