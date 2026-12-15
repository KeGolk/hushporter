package syncvault

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// Config is sync.json. Every field but MAC is covered by an HMAC-SHA256 whose
// key comes from the unlocked vault (ConfigMACKey), so a process of the same
// user cannot add a pin, lower the revision watermark, move the target or
// replace the accepted blob's hash without the master password (RT-04).
type Config struct {
	Target          string            `json:"target"`
	DeviceID        string            `json:"device_id"`
	PubHex          string            `json:"pub_hex"`
	TrustedPeersHex []string          `json:"trusted_peers_hex"`
	Revision        int               `json:"revision"`
	LastBlobSHA256  string            `json:"last_blob_sha256,omitempty"`
	ItemTimestamps  map[string]string `json:"item_timestamps,omitempty"`
	MAC             string            `json:"mac,omitempty"`
}

// LoadResult is a loaded sync.json. Legacy is a file without a MAC (1.0.0, or
// one a process stripped): only its target, device id and revision are kept,
// and the caller must confirm the migration with the user and seal it again.
type LoadResult struct {
	Config            Config
	Legacy            bool
	DroppedPrivateKey bool
	DroppedPeers      int
}

// ErrConfigMAC is a sync.json that was changed outside Hushporter.
var ErrConfigMAC = errors.New("sync.json integrity check failed (MAC mismatch); refusing its pins, target and revision. Run `hushporter sync init --target ...` again if you changed it yourself")

const configMACDomain = "hushporter-sync-config-mac-v1\x00"

// ConfigMACKey derives sync.json's MAC key from the vault's secret receipt key,
// domain-separated from the signing seed and the receipt log's own use.
func ConfigMACKey(receiptKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(configMACDomain))
	h.Write(receiptKey)
	return h.Sum(nil)
}

// SigningSeed derives this device's Ed25519 sync signing seed from the vault's
// receipt key, so no private key is ever written to sync.json. Unchanged from
// 1.0.1's first build: peers that pinned the key keep it.
func SigningSeed(receiptKey []byte, deviceID string) []byte {
	h := sha256.New()
	h.Write([]byte("hushporter-sync-ed25519-v1\x00"))
	h.Write(receiptKey)
	h.Write([]byte{0})
	h.Write([]byte(deviceID))
	return h.Sum(nil)
}

func (c Config) mac(key []byte) (string, error) {
	c.MAC = ""
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("hushporter-sync-config-v1\n"))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// Seal sets the MAC and gives the bytes to write to sync.json.
func (c *Config) Seal(macKey []byte) ([]byte, error) {
	if len(macKey) < 32 {
		return nil, errors.New("sync.json MAC key missing")
	}
	m, err := c.mac(macKey)
	if err != nil {
		return nil, err
	}
	c.MAC = m
	return json.MarshalIndent(c, "", "  ")
}

// LoadConfig reads sync.json and checks its MAC. A file without a MAC is a
// legacy one: it loses its private key, its pins and its own public key.
func LoadConfig(raw []byte, macKey []byte) (*LoadResult, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, errors.New("corrupt sync config")
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("corrupt sync config")
	}
	if _, sealed := fields["mac"]; sealed {
		want, err := c.mac(macKey)
		if err != nil || len(macKey) < 32 || !hmac.Equal([]byte(strings.ToLower(c.MAC)), []byte(want)) {
			return nil, ErrConfigMAC
		}
		return &LoadResult{Config: c}, nil
	}
	_, hadPriv := fields["priv_hex"]
	res := &LoadResult{
		Legacy:            true,
		DroppedPrivateKey: hadPriv,
		DroppedPeers:      len(c.TrustedPeersHex),
		Config: Config{
			Target:   c.Target,
			DeviceID: c.DeviceID,
			Revision: max(c.Revision, 0),
		},
	}
	return res, nil
}

// Peers decodes the pinned keys, this device's own key first.
func (c Config) Peers() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, h := range append([]string{c.PubHex}, c.TrustedPeersHex...) {
		if b, err := hex.DecodeString(h); err == nil && len(b) == ed25519.PublicKeySize {
			out = append(out, ed25519.PublicKey(b))
		}
	}
	return out
}
