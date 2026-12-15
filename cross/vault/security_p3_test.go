package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeAccount stands in for DPAPI in tests on any OS: the wrap opens only
// under the same account key and the same entropy.
type fakeAccount struct{ key []byte }

func (fakeAccount) name() string { return "dpapi-user" }
func (f fakeAccount) mask(entropy []byte, n int) []byte {
	out := []byte{}
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256(append(append(append([]byte{}, f.key...), entropy...), byte(i)))
		out = append(out, h[:]...)
	}
	return out[:n]
}
func (f fakeAccount) protect(secret, entropy []byte) ([]byte, error) {
	m := f.mask(entropy, len(secret))
	out := make([]byte, len(secret))
	for i := range secret {
		out[i] = secret[i] ^ m[i]
	}
	sum := sha256.Sum256(append(append([]byte{}, f.key...), out...))
	return append(out, sum[:4]...), nil
}
func (f fakeAccount) unprotect(blob, entropy []byte) ([]byte, error) {
	if len(blob) < 4 {
		return nil, errors.New("short")
	}
	body := blob[:len(blob)-4]
	sum := sha256.Sum256(append(append([]byte{}, f.key...), body...))
	if !bytes.Equal(sum[:4], blob[len(blob)-4:]) {
		return nil, errors.New("another account")
	}
	m := f.mask(entropy, len(body))
	out := make([]byte, len(body))
	for i := range body {
		out[i] = body[i] ^ m[i]
	}
	return out, nil
}

func withBinder(t *testing.T, b deviceBinder) {
	old := binder
	binder = b
	t.Cleanup(func() { binder = old })
}

var p3pw = []byte("correct horse battery staple")

func p3Contents() *Contents {
	return &Contents{Policy: json.RawMessage(`{"keys":[]}`), Values: map[string][]byte{"K": []byte("v")}, ReceiptKey: bytes.Repeat([]byte{1}, 32)}
}

// RT-06: where the OS binds a vault to the account (DPAPI on Windows), a copy
// of the vault file does not open under another account, even with the
// master password, and the binding cannot be stripped from the file.
func TestRT06VaultBoundToAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	withBinder(t, fakeAccount{key: []byte("alice")})
	if err := Create(path, p3pw, p3Contents()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var f map[string]json.RawMessage
	_ = json.Unmarshal(raw, &f)
	if string(f["bind"]) != `"dpapi-user"` || len(f["bound"]) == 0 {
		t.Fatalf("RT-06: vault written without the account binding: %s", raw)
	}
	if _, err := Open(path, p3pw); err != nil {
		t.Fatalf("bound vault did not open for its own account: %v", err)
	}

	withBinder(t, fakeAccount{key: []byte("mallory")})
	if _, err := Open(path, p3pw); err == nil {
		t.Fatal("RT-06: a copied vault opened under another account")
	}
	withBinder(t, nil)
	if _, err := Open(path, p3pw); err == nil {
		t.Fatal("RT-06: a bound vault opened where no account binding exists")
	}

	// Stripping the binding fields gives a file that opens nowhere.
	delete(f, "bind")
	delete(f, "bound")
	stripped, _ := json.Marshal(f)
	sp := filepath.Join(t.TempDir(), "vault")
	_ = os.WriteFile(sp, stripped, 0o600)
	if _, err := Open(sp, p3pw); err == nil {
		t.Fatal("RT-06: stripping the binding opened the vault")
	}
	withBinder(t, fakeAccount{key: []byte("alice")})
	if _, err := Open(sp, p3pw); err == nil {
		t.Fatal("RT-06: stripping the binding opened the vault for its own account")
	}
}

// A vault written before the binding (1.0.0 on Windows) still opens, reports
// that it needs binding, and is bound by its next Save.
func TestRT06UnboundVaultMigratesOnSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	withBinder(t, nil)
	if err := Create(path, p3pw, p3Contents()); err != nil {
		t.Fatal(err)
	}
	withBinder(t, fakeAccount{key: []byte("alice")})
	v, err := Open(path, p3pw)
	if err != nil {
		t.Fatalf("1.0.0 vault did not open: %v", err)
	}
	if !v.NeedsBinding() {
		t.Fatal("an unbound vault did not ask to be bound")
	}
	if err := v.Save(path, p3pw); err != nil {
		t.Fatal(err)
	}
	v2, err := Open(path, p3pw)
	if err != nil || v2.NeedsBinding() {
		t.Fatalf("vault not bound after save: %v", err)
	}
	if b, _ := v2.Value("K"); string(b) != "v" {
		t.Fatal("value lost in migration")
	}
	withBinder(t, fakeAccount{key: []byte("mallory")})
	if _, err := Open(path, p3pw); err == nil {
		t.Fatal("RT-06: migrated vault opened under another account")
	}
}

// Linux and macOS have no binder: the format stays exactly as before.
func TestRT06NoBinderKeepsFormat(t *testing.T) {
	withBinder(t, nil)
	path := filepath.Join(t.TempDir(), "vault")
	if err := Create(path, p3pw, p3Contents()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(`"bind"`)) {
		t.Fatal("a binding was written where the OS has none")
	}
	v, err := Open(path, p3pw)
	if err != nil || v.NeedsBinding() {
		t.Fatalf("unbound vault on a binder-less OS: %v needs=%v", err, v != nil && v.NeedsBinding())
	}
}
