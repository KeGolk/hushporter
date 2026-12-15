package vault

// Values and passwords are random and never printed.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func plant() []byte { b := make([]byte, 24); rand.Read(b); return []byte(hex.EncodeToString(b)) }

func contents(val []byte) *Contents {
	return &Contents{Policy: json.RawMessage(`{"stand_in_policy":1}`), Values: map[string][]byte{"API_KEY": val}, ReceiptKey: plant()}
}

func TestVaultOpensWithItsPasswordOnly(t *testing.T) {
	p, pw, val := filepath.Join(t.TempDir(), "vault"), plant(), plant()
	if err := Create(p, pw, contents(val)); err != nil {
		t.Fatal(err)
	}
	v, err := Open(p, pw)
	if err != nil {
		t.Fatalf("its own password: %v", err)
	}
	if got, _ := v.Value("API_KEY"); !bytes.Equal(got, val) || string(v.Policy()) != `{"stand_in_policy":1}` {
		t.Fatal("the contents did not come back")
	}
	if _, err := Open(p, plant()); err != ErrOpen {
		t.Fatal("another password opened it")
	}
	fi, _ := os.Stat(p)
	// Unix modes only: Windows reports 0666 for any writable file, and the vault there is in the user's own profile.
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestVaultFileHoldsNoValueInTheClear(t *testing.T) {
	p, val := filepath.Join(t.TempDir(), "vault"), plant()
	c := contents(val)
	if err := Create(p, plant(), c); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	// The positive control: the plain form of the same contents holds it.
	plain, _ := json.Marshal(c)
	b64 := []byte(base64.StdEncoding.EncodeToString(val))
	if !bytes.Contains(plain, b64) {
		t.Fatal("control: the plain contents do not hold the value as written")
	}
	for _, form := range [][]byte{val, b64, []byte("stand_in_policy"), []byte("API_KEY")} {
		if bytes.Contains(raw, form) {
			t.Fatal("the vault file holds a value, the policy or a key name in the clear")
		}
	}
}

func TestVaultRefusesAnyChange(t *testing.T) {
	p, pw := filepath.Join(t.TempDir(), "vault"), plant()
	if err := Create(p, pw, contents(plant())); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	var f map[string]any
	json.Unmarshal(raw, &f)
	edit := func(fn func(map[string]any)) []byte {
		var g map[string]any
		json.Unmarshal(raw, &g)
		fn(g)
		b, _ := json.Marshal(g)
		return b
	}
	kdf := func(k string, v any) func(map[string]any) {
		return func(g map[string]any) { g["kdf"].(map[string]any)[k] = v }
	}
	flip := func(g map[string]any) {
		s, _ := base64.StdEncoding.DecodeString(g["sealed"].(string))
		s[len(s)/2] ^= 1
		g["sealed"] = base64.StdEncoding.EncodeToString(s)
	}
	for what, fn := range map[string]func(map[string]any){
		"a flipped bit":       flip,
		"a lower time cost":   kdf("t", 2),
		"a higher time cost":  kdf("t", 4),
		"another salt":        kdf("salt", base64.StdEncoding.EncodeToString(plant()[:16])),
		"memory under 64 MiB": kdf("m_kib", 1024),
		"memory over 4 GiB":   kdf("m_kib", 8*1024*1024),
		"another KDF":         kdf("alg", "pbkdf2"),
		"another format":      func(g map[string]any) { g["hushporter_vault"] = 2 },
		"another nonce":       func(g map[string]any) { g["nonce"] = base64.StdEncoding.EncodeToString(plant()[:12]) },
	} {
		os.WriteFile(p, edit(fn), 0o600)
		// On Windows the salt is also DPAPI's entropy, so a changed salt is refused there first, as ErrOtherAccount.
		if _, err := Open(p, pw); err != ErrOpen && err != ErrOtherAccount {
			t.Errorf("%s: it opened (%v)", what, err)
		}
	}
	// The control: the file as written opens.
	os.WriteFile(p, raw, 0o600)
	if _, err := Open(p, pw); err != nil {
		t.Fatalf("the file as written: %v", err)
	}
}

func TestCreateNeverReplacesAndWantsALongPassword(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault")
	if err := Create(p, []byte("short pass"), contents(plant())); err == nil {
		t.Fatal("a 10-character password was taken")
	}
	if err := Create(p, plant(), contents(plant())); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p)
	if err := Create(p, plant(), contents(plant())); err == nil {
		t.Fatal("Create replaced a vault")
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("the vault changed")
	}
}

func TestSaveKeepsThePasswordAndWipeClears(t *testing.T) {
	p, pw, val := filepath.Join(t.TempDir(), "vault"), plant(), plant()
	Create(p, pw, contents(val))
	v, _ := Open(p, pw)
	if err := v.Save(p, pw); err != nil {
		t.Fatal(err)
	}
	w, err := Open(p, pw)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := w.Value("API_KEY")
	w.Wipe()
	if !bytes.Equal(got, make([]byte, len(got))) {
		t.Fatal("Wipe left the value in memory")
	}
	if _, err := w.Value("API_KEY"); err == nil {
		t.Fatal("a wiped vault still gives a value")
	}
}
