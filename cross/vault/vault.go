// Package vault is Hushporter's vault for Linux (and later Windows): one file
// that holds the policy, every value and the receipt key, sealed with a key
// derived from the user's master password (Ivan's choice, 2026-12-09; a FIDO2
// key can be added later).
//
// The agent runs as the same user and can read the file, so it can try
// passwords offline: the key comes from Argon2id at a memory cost that makes
// each guess expensive, and the password has a minimum length. It can also
// replace the file, but a file sealed under another password does not open,
// and the policy is inside the sealed part, so it cannot name its own host for
// a key. AES-256-GCM authenticates the whole sealed part and binds the KDF
// parameters, so neither can be changed without the open failing.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

// KDF costs for new vaults: RFC 9106's second option with four times the
// memory. Read back from the file, within bounds, so they can rise later.
const (
	defaultTime   = 3
	defaultMemKiB = 256 * 1024
	defaultLanes  = 4
	minPassword   = 12 // characters
)

// Contents is what the sealed part holds.
type Contents struct {
	Policy     json.RawMessage   `json:"policy"`
	Values     map[string][]byte `json:"values"`
	ReceiptKey []byte            `json:"receipt_key"`
}

type kdfParams struct {
	Alg    string `json:"alg"`
	Time   uint32 `json:"t"`
	MemKiB uint32 `json:"m_kib"`
	Lanes  uint8  `json:"p"`
	Salt   []byte `json:"salt"`
}

type file struct {
	Format int       `json:"hushporter_vault"`
	KDF    kdfParams `json:"kdf"`
	// Bind names the OS account binding (DPAPI on Windows) and Bound is the
	// device secret it wrapped. Both are absent where the OS has none.
	Bind   string `json:"bind,omitempty"`
	Bound  []byte `json:"bound,omitempty"`
	Nonce  []byte `json:"nonce"`
	Sealed []byte `json:"sealed"`
}

// Vault is an open vault: its contents in memory, never written in the clear.
// device is the account-bound secret folded into the key, nil when unbound.
type Vault struct {
	c      Contents
	device []byte
}

// New wraps contents already in memory (a vault being built or a test).
func New(c *Contents) *Vault {
	v := &Vault{c: *c}
	if v.c.Values == nil {
		v.c.Values = map[string][]byte{}
	}
	return v
}

// ErrOpen is every failure to open a vault that exists: a wrong password, a
// changed file, or bounds broken. They are not told apart.
var ErrOpen = errors.New("the vault does not open with this password, or it was changed")

// ErrOtherAccount is a vault bound to an OS account (DPAPI) that is not this
// one: a copied file, or the binding's secret gone.
var ErrOtherAccount = errors.New("the vault is bound to another Windows account or machine, or it was changed, and does not open here")

// bounds keeps a file from asking for a KDF that costs too little to matter or
// so much that opening it stalls the machine.
func (k kdfParams) bounds() bool {
	return k.Alg == "argon2id" && k.Time >= 1 && k.Time <= 10 && k.MemKiB >= 64*1024 && k.MemKiB <= 4*1024*1024 &&
		k.Lanes >= 1 && k.Lanes <= 16 && len(k.Salt) == 16
}

// aad binds the format, the KDF parameters and the account binding to the
// sealed part.
func (k kdfParams) aad(bind string) []byte {
	a := fmt.Sprintf("hushporter-vault 1 %s t=%d m=%d p=%d salt=%s", k.Alg, k.Time, k.MemKiB, k.Lanes,
		base64.RawURLEncoding.EncodeToString(k.Salt))
	if bind != "" {
		a += " bind=" + bind
	}
	return []byte(a)
}

// aead derives the sealing key from the password and, when the vault is bound
// to an account, folds in the device secret, so the file and the password
// alone do not open it.
func (k kdfParams) aead(password, device []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(password, k.Salt, k.Time, k.MemKiB, k.Lanes, 32)
	defer clear(key)
	if device != nil {
		m := hmac.New(sha256.New, device)
		m.Write([]byte("hushporter-vault-device-v1\x00"))
		m.Write(key)
		bound := m.Sum(nil)
		copy(key, bound)
		clear(bound)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Create writes a new vault at path. It never replaces a file that is there.
func Create(path string, password []byte, c *Contents) error {
	if len([]rune(string(password))) < minPassword {
		return fmt.Errorf("the master password needs at least %d characters", minPassword)
	}
	if _, err := os.Lstat(path); err == nil {
		return errors.New("a vault is already there; it is never replaced")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	var device []byte
	if binder != nil {
		device = make([]byte, 32)
		rand.Read(device)
		defer clear(device)
	}
	return write(path, password, kdfParams{"argon2id", defaultTime, defaultMemKiB, defaultLanes, salt}, c, device)
}

// NeedsBinding says the OS can bind the vault to the account and this one is
// not bound yet (written by 1.0.0); its next Save binds it.
func (v *Vault) NeedsBinding() bool { return binder != nil && v.device == nil }

// Save writes the vault's contents back under the same password, with a new
// salt and nonce, binding it to the account where the OS can.
func (v *Vault) Save(path string, password []byte) error {
	salt := make([]byte, 16)
	rand.Read(salt)
	if binder != nil && v.device == nil {
		v.device = make([]byte, 32)
		rand.Read(v.device)
	}
	return write(path, password, kdfParams{"argon2id", defaultTime, defaultMemKiB, defaultLanes, salt}, &v.c, v.device)
}

func write(path string, password []byte, k kdfParams, c *Contents, device []byte) error {
	if c.Policy == nil || len(c.ReceiptKey) < 32 {
		return errors.New("a vault needs a policy and a receipt key of 32 bytes or more")
	}
	plain, err := json.Marshal(c)
	if err != nil {
		return err
	}
	defer clear(plain)
	f := file{Format: 1, KDF: k}
	if device != nil {
		if binder == nil {
			return errors.New("the vault is bound to an OS account, and this system cannot bind it")
		}
		wrapped, err := binder.protect(device, k.Salt)
		if err != nil {
			return fmt.Errorf("cannot bind the vault to this account: %v", err)
		}
		f.Bind, f.Bound = binder.name(), wrapped
	}
	a, err := k.aead(password, device)
	if err != nil {
		return err
	}
	f.Nonce = make([]byte, a.NonceSize())
	rand.Read(f.Nonce)
	f.Sealed = a.Seal(nil, f.Nonce, plain, k.aad(f.Bind))
	out, err := json.Marshal(f)
	if err != nil {
		return err
	}
	// Written whole to a new file beside it, synced, then renamed over: a
	// crash leaves the old vault or the new one, never half of one.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vault-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Open reads and opens the vault at path.
func Open(path string, password []byte) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read the vault")
	}
	var f file
	if json.Unmarshal(raw, &f) != nil || f.Format != 1 || !f.KDF.bounds() {
		return nil, ErrOpen
	}
	var device []byte
	if f.Bind != "" {
		if binder == nil || binder.name() != f.Bind {
			return nil, ErrOtherAccount
		}
		d, err := binder.unprotect(f.Bound, f.KDF.Salt)
		if err != nil || len(d) != 32 {
			clear(d)
			return nil, ErrOtherAccount
		}
		device = d
	}
	a, err := f.KDF.aead(password, device)
	if err != nil || len(f.Nonce) != a.NonceSize() {
		clear(device)
		return nil, ErrOpen
	}
	plain, err := a.Open(nil, f.Nonce, f.Sealed, f.KDF.aad(f.Bind))
	if err != nil {
		clear(device)
		return nil, ErrOpen
	}
	defer clear(plain)
	v := &Vault{device: device}
	if json.Unmarshal(plain, &v.c) != nil || len(v.c.ReceiptKey) < 32 {
		return nil, ErrOpen
	}
	return v, nil
}

// Policy gives the policy the vault holds.
func (v *Vault) Policy() []byte { return append([]byte(nil), v.c.Policy...) }

// Value gives one key's value, for the swap point in this process only.
func (v *Vault) Value(name string) ([]byte, error) {
	b, ok := v.c.Values[name]
	if !ok {
		return nil, errors.New("no value for that name")
	}
	return b, nil
}

// ReceiptKey gives the receipt log's HMAC key.
func (v *Vault) ReceiptKey() ([]byte, error) { return v.c.ReceiptKey, nil }

// Wipe zeroes the values and the receipt key in memory (on lock or exit).
// Copies a caller already took are the caller's.
func (v *Vault) Wipe() {
	for _, b := range v.c.Values {
		clear(b)
	}
	clear(v.c.ReceiptKey)
	clear(v.device)
	v.c.Values = nil
}

// Update replaces the policy and sets or deletes values, in memory only; Save
// writes it. The caller checks the new policy parses before saving.
func (v *Vault) Update(policy json.RawMessage, set map[string][]byte, del []string) {
	v.c.Policy = append(json.RawMessage(nil), policy...)
	if v.c.Values == nil {
		v.c.Values = map[string][]byte{}
	}
	for _, n := range del {
		clear(v.c.Values[n])
		delete(v.c.Values, n)
	}
	for n, b := range set {
		if old, ok := v.c.Values[n]; ok {
			clear(old)
		}
		v.c.Values[n] = append([]byte(nil), b...)
	}
}
