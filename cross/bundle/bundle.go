package bundle

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

const (
	Magic          = "HPVAULT1\n"
	FormatName     = "hushporter-vault-1"
	CXFFormatName  = "hushporter-cxf-1"
	DefaultPBKDF2  = 600000
	MinPBKDF2      = 100000
	MaxPBKDF2      = 2000000
	MaxHeaderBytes = 64 * 1024
)

type KDFParams struct {
	Alg        string `json:"alg"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
}

type Header struct {
	Alg      string    `json:"alg"`
	Created  string    `json:"created"`
	DeviceID string    `json:"device_id"`
	Format   string    `json:"format"`
	KDF      KDFParams `json:"kdf"`
	Nonce    []byte    `json:"nonce"`
}

type Item struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Value     string   `json:"value,omitempty"`
	Hosts     []string `json:"hosts"`
	Mode      string   `json:"mode"`
	Note      string   `json:"note,omitempty"`
	UpdatedAt string   `json:"updatedAt"`
	DeviceID  string   `json:"deviceID"`
	Deleted   bool     `json:"deleted,omitempty"`
}

type Payload struct {
	Format     string `json:"format"`
	ExportedAt string `json:"exportedAt"`
	Items      []Item `json:"items"`
}

type RuleOnlyDoc struct {
	Version int               `json:"version"`
	Format  string            `json:"format"`
	Rules   map[string]Item   `json:"rules"`
}

var ErrDecrypt = errors.New("bundle does not open with this passphrase, or its contents were altered")

// Seal encrypts payload under passphrase with PBKDF2-HMAC-SHA256 (600,000 iters)
// and AES-256-GCM using the canonical HPVAULT1 header bytes as AAD.
func Seal(passphrase []byte, deviceID string, items []Item, cxf bool, now time.Time) ([]byte, error) {
	if len(passphrase) < 8 {
		return nil, errors.New("passphrase must be at least 8 characters")
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	fmtName := FormatName
	if cxf {
		fmtName = CXFFormatName
	}
	ts := now.UTC().Format(time.RFC3339)
	hdr := Header{
		Alg:      "AES-256-GCM",
		Created:  ts,
		DeviceID: deviceID,
		Format:   fmtName,
		KDF: KDFParams{
			Alg:        "pbkdf2-sha256",
			Iterations: DefaultPBKDF2,
			Salt:       salt,
		},
		Nonce: nonce,
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	payload := Payload{
		Format:     fmtName,
		ExportedAt: ts,
		Items:      items,
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	key := pbkdf2.Key(passphrase, salt, DefaultPBKDF2, 32, sha256.New)
	defer clear(key)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	aad := append([]byte(Magic), hdrBytes...)
	ct := gcm.Seal(nil, nonce, plain, aad)

	var out bytes.Buffer
	out.WriteString(Magic)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(hdrBytes)))
	out.Write(lenBuf[:])
	out.Write(hdrBytes)
	out.Write(ct)
	return out.Bytes(), nil
}

// Open verifies and decrypts an HPVAULT1 envelope produced by either Swift or Go.
func Open(raw []byte, passphrase []byte) (*Payload, *Header, error) {
	if !bytes.HasPrefix(raw, []byte(Magic)) || len(raw) < len(Magic)+4+16 {
		return nil, nil, errors.New("not a Hushporter portable vault bundle (HPVAULT1)")
	}
	rest := raw[len(Magic):]
	hdrLen := int(binary.BigEndian.Uint32(rest[:4]))
	if hdrLen <= 0 || hdrLen > MaxHeaderBytes || len(rest) < 4+hdrLen+16 {
		return nil, nil, errors.New("corrupt HPVAULT1 header length")
	}
	hdrBytes := rest[4 : 4+hdrLen]
	ct := rest[4+hdrLen:]

	var hdr Header
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, nil, fmt.Errorf("invalid HPVAULT1 header: %w", err)
	}
	if hdr.Alg != "AES-256-GCM" || hdr.KDF.Alg != "pbkdf2-sha256" ||
		hdr.KDF.Iterations < MinPBKDF2 || hdr.KDF.Iterations > MaxPBKDF2 ||
		len(hdr.KDF.Salt) < 16 || len(hdr.Nonce) != 12 {
		return nil, nil, ErrDecrypt
	}
	key := pbkdf2.Key(passphrase, hdr.KDF.Salt, hdr.KDF.Iterations, 32, sha256.New)
	defer clear(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, ErrDecrypt
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, ErrDecrypt
	}
	aad := append([]byte(Magic), hdrBytes...)
	plain, err := gcm.Open(nil, hdr.Nonce, ct, aad)
	if err != nil {
		return nil, nil, ErrDecrypt
	}
	defer clear(plain)

	var pl Payload
	if err := json.Unmarshal(plain, &pl); err != nil {
		return nil, nil, ErrDecrypt
	}
	return &pl, &hdr, nil
}

// ExportRulesOnly creates a safe zero-value JSON document containing only key names and rules.
func ExportRulesOnly(items []Item) ([]byte, error) {
	rules := make(map[string]Item, len(items))
	for _, it := range items {
		if it.Deleted {
			continue
		}
		copyIt := it
		copyIt.Value = ""
		rules[it.Name] = copyIt
	}
	return json.MarshalIndent(RuleOnlyDoc{Version: 1, Format: "hushporter-rules-1", Rules: rules}, "", "  ")
}
