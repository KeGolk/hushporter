package gate

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"hushporter-cross/pinentry"
	"hushporter-cross/vault"
	"standin-go/swappoint"
)

const title = "Hushporter"

// DefaultVault is where the vault lives on Linux ($XDG_DATA_HOME/hushporter/vault),
// Windows (%LOCALAPPDATA%\Hushporter\vault), and macOS cross-CLI fallback.
func DefaultVault() string {
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(d) {
			return filepath.Join(d, "Hushporter", "vault")
		}
		h, _ := os.UserHomeDir()
		return filepath.Join(h, "AppData", "Local", "Hushporter", "vault")
	case "darwin":
		h, _ := os.UserHomeDir()
		return filepath.Join(h, "Library", "Application Support", "Hushporter-Cross", "vault")
	default:
		if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
			return filepath.Join(d, "hushporter", "vault")
		}
		h, _ := os.UserHomeDir()
		return filepath.Join(h, ".local", "share", "hushporter", "vault")
	}
}

// summary says, in plain words, what a policy lets each key do, for the
// user to confirm before it goes into the vault.
func summary(raw []byte) (string, []string, error) {
	var p struct {
		Keys []struct {
			Name      string   `json:"name"`
			Locations []string `json:"locations"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || len(p.Keys) == 0 {
		return "", nil, errors.New("the policy names no keys")
	}
	var b strings.Builder
	b.WriteString("Put this policy in a new vault?\n\n")
	names := []string{}
	for _, k := range p.Keys {
		locs := append([]string(nil), k.Locations...)
		sort.Strings(locs)
		fmt.Fprintf(&b, "%s may be sent to: %s\n", k.Name, strings.Join(locs, ", "))
		names = append(names, k.Name)
	}
	return b.String(), names, nil
}

// Init makes a new vault from a policy file: the user confirms what the
// policy allows, sets the master password, and types each value, all in
// pinentry. The policy file may be one the agent wrote: the user's yes, on
// what it says, is what puts it in.
func Init(policyFile, vaultPath string) error {
	raw, err := os.ReadFile(policyFile)
	if err != nil {
		return errors.New("cannot read the policy file")
	}
	desc, names, err := summary(raw)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(vaultPath); err == nil {
		return errors.New("a vault is already there; it is never replaced")
	}
	if ok, err := pinentry.Confirm(title, desc); err != nil || !ok {
		return errors.New("the policy was not confirmed")
	}
	pw, err := pinentry.GetPin(title, "Choose a master password for the vault (at least 12 characters).", "Master password")
	if err != nil {
		return err
	}
	defer clear(pw)
	again, err := pinentry.GetPin(title, "Type the master password again.", "Master password")
	if err != nil {
		return err
	}
	defer clear(again)
	if string(pw) != string(again) {
		return errors.New("the two passwords differ")
	}
	c := &vault.Contents{Policy: raw, Values: map[string][]byte{}, ReceiptKey: make([]byte, 32)}
	rand.Read(c.ReceiptKey)
	for _, n := range names {
		v, err := pinentry.GetPin(title, "The value of "+n+". It goes into the vault and nowhere else.", n)
		if err != nil {
			return err
		}
		c.Values[n] = v
	}
	// The whole policy, with the real values (a minted site's value must be
	// its key), parses before the vault is written.
	if _, err := swappoint.ParsePolicy(raw, mem{c.Values, c.ReceiptKey}); err != nil {
		return fmt.Errorf("the policy does not parse with these values: %v", err)
	}
	return vault.Create(vaultPath, pw, c)
}

// Unlock asks for the master password and opens the vault. Call
// harden.Process first.
func Unlock(vaultPath string) (*vault.Vault, error) {
	pw, err := pinentry.GetPin(title, "Unlock the vault for the gate.", "Master password")
	if err != nil {
		return nil, err
	}
	defer clear(pw)
	return vault.Open(vaultPath, pw)
}

// ServeVault serves the policy the vault holds, with its values, on ln.
func ServeVault(v *vault.Vault, ln net.Listener) error {
	url, stop, err := startApprover()
	if err != nil {
		return err
	}
	defer stop()
	raw, err := withApprover(v.Policy(), url)
	if err != nil {
		return err
	}
	cfg, err := swappoint.ParsePolicy(raw, v)
	if err != nil {
		return err
	}
	sp, err := swappoint.New(cfg)
	if err != nil {
		return err
	}
	defer sp.Close()
	return sp.Serve(ln)
}

type mem struct {
	v  map[string][]byte
	rk []byte
}

func (m mem) Value(n string) ([]byte, error) {
	if b, ok := m.v[n]; ok {
		return b, nil
	}
	return nil, errors.New("no value")
}
func (m mem) ReceiptKey() ([]byte, error) { return m.rk, nil }
