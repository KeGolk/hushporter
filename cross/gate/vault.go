package gate

import (
	"crypto/rand"
	"crypto/subtle"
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

// summary says, in plain words, what a Stand-in policy lets each key do
// (top-level custodian, relay, audience, receipts, plus per-key sites, minting,
// approval, always_ask, body_handles, actions, paths, deny_paths, withhold_fields,
// limits, exp), for the user to confirm before it goes into the vault (`CRIT-02`).
func summary(raw []byte) (string, []string, error) {
	var p struct {
		Audience  string          `json:"audience"`
		PublicURL string          `json:"public_url"`
		Relay     json.RawMessage `json:"relay"`
		Custodian json.RawMessage `json:"custodian"`
		Receipts  struct {
			Path string `json:"path"`
		} `json:"receipts"`
		Keys []struct {
			Name           string          `json:"name"`
			Locations      []string        `json:"locations"`
			Approval       string          `json:"approval"`
			AlwaysAsk      bool            `json:"always_ask"`
			BodyHandles    string          `json:"body_handles"`
			Actions        []string        `json:"actions"`
			Paths          []string        `json:"paths"`
			DenyPaths      []string        `json:"deny_paths"`
			WithholdFields []string        `json:"withhold_fields"`
			Exp            string          `json:"exp"`
			Limits         json.RawMessage `json:"limits"`
			Site           struct {
				Header   string          `json:"header"`
				Template string          `json:"template"`
				Query    string          `json:"query"`
				SigV4    json.RawMessage `json:"sigv4"`
				Basic    json.RawMessage `json:"basic"`
				Mint     struct {
					Kind     string `json:"kind"`
					TokenURL string `json:"token_url"`
					ClientID string `json:"client_id"`
					Audience string `json:"audience"`
					Subject  string `json:"subject"`
				} `json:"mint"`
			} `json:"site"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || len(p.Keys) == 0 {
		return "", nil, errors.New("the policy names no keys")
	}
	var b strings.Builder
	b.WriteString("Put this policy in a new vault?\n\n")
	if p.Audience != "" {
		fmt.Fprintf(&b, "audience: %s\n", p.Audience)
	}
	if p.PublicURL != "" {
		fmt.Fprintf(&b, "public_url: %s\n", p.PublicURL)
	}
	if s := strings.TrimSpace(string(p.Relay)); s != "" && s != "null" && s != "false" {
		fmt.Fprintf(&b, "relay: %s\n", s)
	}
	if s := strings.TrimSpace(string(p.Custodian)); s != "" && s != "null" {
		fmt.Fprintf(&b, "custodian: %s\n", s)
	}
	if p.Receipts.Path != "" {
		fmt.Fprintf(&b, "receipts.path: %s\n", p.Receipts.Path)
	}
	names := []string{}
	for _, k := range p.Keys {
		locs := append([]string(nil), k.Locations...)
		sort.Strings(locs)
		fmt.Fprintf(&b, "%s may be sent to: %s\n", k.Name, strings.Join(locs, ", "))
		if k.Site.Header != "" {
			fmt.Fprintf(&b, "  site.header: %s (template=%s)\n", k.Site.Header, k.Site.Template)
		}
		if k.Site.Query != "" {
			fmt.Fprintf(&b, "  site.query: %s\n", k.Site.Query)
		}
		if s := strings.TrimSpace(string(k.Site.SigV4)); s != "" && s != "null" {
			fmt.Fprintf(&b, "  site.sigv4: %s\n", s)
		}
		if s := strings.TrimSpace(string(k.Site.Basic)); s != "" && s != "null" {
			fmt.Fprintf(&b, "  site.basic: %s\n", s)
		}
		if k.Site.Mint.TokenURL != "" || k.Site.Mint.Kind != "" {
			fmt.Fprintf(&b, "  site.mint: kind=%s token_url=%s client_id=%s\n", k.Site.Mint.Kind, k.Site.Mint.TokenURL, k.Site.Mint.ClientID)
		}
		if k.Approval != "" {
			fmt.Fprintf(&b, "  approval: %s\n", k.Approval)
		}
		if k.AlwaysAsk {
			fmt.Fprintf(&b, "  always_ask: true\n")
		}
		if k.BodyHandles != "" {
			fmt.Fprintf(&b, "  body_handles: %s\n", k.BodyHandles)
		}
		if len(k.Actions) > 0 {
			fmt.Fprintf(&b, "  actions: %s\n", strings.Join(k.Actions, ", "))
		}
		if len(k.Paths) > 0 {
			fmt.Fprintf(&b, "  paths: %s\n", strings.Join(k.Paths, ", "))
		}
		if len(k.DenyPaths) > 0 {
			fmt.Fprintf(&b, "  deny_paths: %s\n", strings.Join(k.DenyPaths, ", "))
		}
		if len(k.WithholdFields) > 0 {
			fmt.Fprintf(&b, "  withhold_fields: %s\n", strings.Join(k.WithholdFields, ", "))
		}
		if k.Exp != "" {
			fmt.Fprintf(&b, "  exp: %s\n", k.Exp)
		}
		if s := strings.TrimSpace(string(k.Limits)); s != "" && s != "null" {
			fmt.Fprintf(&b, "  limits: %s\n", s)
		}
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
	if len(pw) != len(again) || subtle.ConstantTimeCompare(pw, again) != 1 {
		return errors.New("the two passwords differ")
	}
	c := &vault.Contents{Policy: raw, Values: map[string][]byte{}, ReceiptKey: make([]byte, 32)}
	defer func() {
		clear(c.ReceiptKey)
		for k, v := range c.Values {
			clear(v)
			delete(c.Values, k)
		}
	}()
	if _, err := rand.Read(c.ReceiptKey); err != nil {
		return errors.New("cannot generate receipt key")
	}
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
	v, pw, err := UnlockForEdit(vaultPath)
	clear(pw)
	return v, err
}

// UnlockForEdit is Unlock that also gives the password, for a caller that
// will Save the vault; the caller clears it. A vault from 1.0.0 that the OS
// can bind to the account (DPAPI on Windows) is bound here, on first unlock.
func UnlockForEdit(vaultPath string) (*vault.Vault, []byte, error) {
	pw, err := pinentry.GetPin(title, "Unlock the vault for the gate.", "Master password")
	if err != nil {
		return nil, nil, err
	}
	v, err := vault.Open(vaultPath, pw)
	if err != nil {
		clear(pw)
		return nil, nil, err
	}
	if v.NeedsBinding() {
		if err := v.Save(vaultPath, pw); err != nil {
			fmt.Fprintln(os.Stderr, "hushporter: could not bind the vault to this account yet: "+err.Error())
		} else {
			fmt.Fprintln(os.Stderr, "hushporter: the vault is now bound to this Windows account (DPAPI)")
		}
	}
	return v, pw, nil
}

// ServeVault serves the policy the vault holds, with its values, on ln.
func ServeVault(v *vault.Vault, ln net.Listener) error {
	url, stop, err := startApprover()
	if err != nil {
		return err
	}
	defer stop()
	// 1.0.3: a policy an older version sealed is read the way it read it (upgrade.go).
	old, notes, err := upgradePolicy(v.Policy())
	if err != nil {
		return err
	}
	for _, n := range notes {
		fmt.Fprintln(os.Stderr, "hushporter: "+n)
	}
	raw, err := withApprover(old, url)
	if err != nil {
		return err
	}
	cfg, err := swappoint.ParsePolicy(raw, v)
	if err != nil {
		return explainPolicyError(raw, err)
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
