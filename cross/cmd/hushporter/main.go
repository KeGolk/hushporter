// hushporter: cross-platform CLI for Windows and Linux (and cross-testing on macOS).
//
// Builds on hushporter-cross (Argon2id + AES-256-GCM vault, Stand-in 1.0 swap point,
// OS prompt hardening, 22 open-source connectors, HPVAULT1 portable export/import,
// HPSYNC1 zero-knowledge cross-device sync, and HPLIC1 offline Pro/Team licensing).
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hushporter-cross/bundle"
	"hushporter-cross/ecosystem"
	"hushporter-cross/gate"
	"hushporter-cross/harden"
	"hushporter-cross/license"
	"hushporter-cross/pinentry"
	syncvault "hushporter-cross/sync"
	"hushporter-cross/vault"
)

const version = "1.0.1"

func fail(msg string, code int) {
	fmt.Fprintln(os.Stderr, "hushporter: "+msg)
	os.Exit(code)
}

func usage() {
	fmt.Printf(`hushporter %s (%s/%s)

Usage:
  hushporter init --policy FILE
  hushporter serve|gate [--port 8899]
  hushporter mcp [--gate http://127.0.0.1:8899]
  hushporter run KEY -- PROGRAM [ARGS...]
  hushporter status | list | doctor | version
  hushporter integrations list [--json] | wire TOOL [--port 8899] [--keys K1,K2] | env-standin FILE | import FORMAT FILE
  hushporter export --rules-only [--out FILE] | --bundle FILE [--cxf]
  hushporter import --bundle FILE | --format FORMAT FILE
  hushporter sync init|status|push|pull [--target TARGET]
  hushporter license status [--json] | activate TOKEN | deactivate
`, version, runtime.GOOS, runtime.GOARCH)
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--help" || os.Args[1] == "-h" || os.Args[1] == "help" {
		usage()
		return
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "version", "--version":
		fmt.Printf("hushporter %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	case "init":
		if err := harden.Process(); err != nil {
			fail("refusing to start: "+err.Error(), 78)
		}
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		pol := fs.String("policy", "", "Stand-in JSON policy file")
		_ = fs.Parse(args)
		if *pol == "" {
			fail("init needs --policy FILE", 64)
		}
		vp := gate.DefaultVault()
		if err := gate.Init(*pol, vp); err != nil {
			fail(err.Error(), 78)
		}
		fmt.Println("vault sealed at " + vp)
	case "serve", "gate":
		if err := harden.Process(); err != nil {
			fail("refusing to start: "+err.Error(), 78)
		}
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		port := fs.Int("port", 8899, "loopback port")
		_ = fs.Parse(args)
		vp := gate.DefaultVault()
		v, err := gate.Unlock(vp)
		if err != nil {
			fail(err.Error(), 78)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(*port))
		if err != nil {
			v.Wipe()
			fail("cannot listen on port "+strconv.Itoa(*port), 74)
		}
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
		go func() { <-stop; _ = ln.Close() }()
		fmt.Println("listening http://" + ln.Addr().String())
		err = gate.ServeVault(v, ln)
		v.Wipe()
		if err != nil && !strings.Contains(err.Error(), "use of closed network connection") {
			fail(err.Error(), 74)
		}
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ExitOnError)
		gateURL := fs.String("gate", "http://127.0.0.1:8899", "running Hushporter gate URL")
		_ = fs.Parse(args)
		serveMCP(*gateURL)
	case "run":
		runChild(args)
	case "status", "list":
		vp := gate.DefaultVault()
		_, err := os.Lstat(vp)
		fmt.Printf("hushporter %s (%s/%s)\nvault: %s (%s)\n", version, runtime.GOOS, runtime.GOARCH, vp, map[bool]string{true: "present", false: "not initialized"}[err == nil])
	case "doctor":
		runDoctor()
	case "integrations":
		runIntegrations(args)
	case "export":
		runExport(args)
	case "import":
		runImport(args)
	case "sync":
		runSync(args)
	case "license":
		runLicense(args)
	default:
		fail("unknown command "+cmd, 64)
	}
}

func runDoctor() {
	vp := gate.DefaultVault()
	_, err := os.Lstat(vp)
	lic := readActiveLicense()
	tier := "community ($0)"
	if lic != nil {
		tier = lic.Tier + " (valid until " + lic.ExpiresAt + ")"
	}
	fmt.Printf("platform: %s/%s\nvault: %s (exists=%v)\nhardened_capable: true\necosystem_connectors: %d\nlicense: %s\n",
		runtime.GOOS, runtime.GOARCH, vp, err == nil, len(ecosystem.Builtin), tier)
}

func runIntegrations(args []string) {
	if len(args) == 0 {
		fail("usage: hushporter integrations list|wire|env-standin|import ...", 64)
	}
	pluginDir := filepath.Join(filepath.Dir(gate.DefaultVault()), "plugins")
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args[1:])
		all := ecosystem.DiscoverPlugins(pluginDir)
		if *asJSON {
			raw, _ := json.MarshalIndent(all, "", "  ")
			fmt.Println(string(raw))
			return
		}
		for _, c := range all {
			fmt.Printf("%-14s %-16s %-14s %s\n", c.ID, c.Category, c.License, c.Summary)
		}
	case "wire":
		if len(args) < 2 {
			fail("usage: hushporter integrations wire TOOL [--port 8899] [--keys K1,K2]", 64)
		}
		tool := args[1]
		fs := flag.NewFlagSet("wire", flag.ExitOnError)
		port := fs.Int("port", 8899, "gate port")
		keys := fs.String("keys", "OPENAI_API_KEY,ANTHROPIC_API_KEY,GITHUB_TOKEN", "comma-separated key names")
		_ = fs.Parse(args[2:])
		var list []string
		for _, k := range strings.Split(*keys, ",") {
			if t := strings.TrimSpace(k); t != "" {
				list = append(list, t)
			}
		}
		fname, content, err := ecosystem.WireConfig(tool, *port, list)
		if err != nil {
			fail(err.Error(), 64)
		}
		fmt.Printf("# %s\n%s", fname, content)
	case "env-standin":
		if len(args) < 2 {
			fail("usage: hushporter integrations env-standin FILE", 64)
		}
		b, err := os.ReadFile(args[1])
		if err != nil {
			fail("cannot read "+args[1], 66)
		}
		fmt.Print(ecosystem.EnvStandinTemplate(b))
	case "import":
		if len(args) < 3 {
			fail("usage: hushporter integrations import FORMAT FILE", 64)
		}
		b, err := os.ReadFile(args[2])
		if err != nil {
			fail("cannot read "+args[2], 66)
		}
		recs, err := ecosystem.ParseImport(args[1], b)
		if err != nil {
			fail(err.Error(), 65)
		}
		for _, r := range recs {
			fmt.Printf("parsed key=%s kind=%s\n", r.Name, r.Kind)
		}
		fmt.Printf("total parsed: %d (values kept in memory only)\n", len(recs))
	default:
		fail("unknown integrations subcommand "+args[0], 64)
	}
}

func runExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	rulesOnly := fs.Bool("rules-only", false, "export zero-value JSON rules")
	outPath := fs.String("out", "", "output file path")
	bundlePath := fs.String("bundle", "", "encrypted HPVAULT1 output path")
	cxf := fs.Bool("cxf", false, "encode payload using FIDO CXF item layout")
	_ = fs.Parse(args)

	if *rulesOnly {
		doc, err := bundle.ExportRulesOnly(nil)
		if err != nil {
			fail(err.Error(), 74)
		}
		if *outPath != "" {
			if err := os.WriteFile(*outPath, doc, 0o600); err != nil {
				fail(err.Error(), 74)
			}
			fmt.Println("exported zero-value rules to " + *outPath)
		} else {
			fmt.Println(string(doc))
		}
		return
	}
	if *bundlePath == "" {
		fail("specify --rules-only or --bundle FILE", 64)
	}
	if err := harden.Process(); err != nil {
		fail(err.Error(), 78)
	}
	v, err := gate.Unlock(gate.DefaultVault())
	if err != nil {
		fail(err.Error(), 78)
	}
	defer v.Wipe()

	ok, err := pinentry.Confirm("Hushporter Export", "Encrypt and export vault items to "+*bundlePath+"?")
	if err != nil || !ok {
		fail("export cancelled", 77)
	}
	pass, err := pinentry.GetPin("Hushporter Export", "Choose an export passphrase (8+ characters).", "Passphrase")
	if err != nil {
		fail(err.Error(), 77)
	}
	defer clear(pass)

	var p struct {
		Keys []struct {
			Name      string   `json:"name"`
			Locations []string `json:"locations"`
			Approval  string   `json:"approval"`
		} `json:"keys"`
	}
	_ = json.Unmarshal(v.Policy(), &p)
	host, _ := os.Hostname()
	var items []bundle.Item
	ts := time.Now().UTC().Format(time.RFC3339)
	for _, k := range p.Keys {
		val, err := v.Value(k.Name)
		if err != nil {
			continue
		}
		items = append(items, bundle.Item{
			Name:      k.Name,
			Kind:      "api_key",
			Value:     string(val),
			Hosts:     k.Locations,
			Mode:      k.Approval,
			UpdatedAt: ts,
			DeviceID:  host,
		})
	}
	blob, err := bundle.Seal(pass, host, items, *cxf, time.Now())
	if err != nil {
		fail(err.Error(), 74)
	}
	if err := os.WriteFile(*bundlePath, blob, 0o600); err != nil {
		fail(err.Error(), 74)
	}
	fmt.Printf("exported %d encrypted item(s) to %s (HPVAULT1)\n", len(items), *bundlePath)
}

func runImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	bundlePath := fs.String("bundle", "", "HPVAULT1 bundle file")
	format := fs.String("format", "", "open-source format id")
	_ = fs.Parse(args)
	if *bundlePath != "" {
		if err := harden.Process(); err != nil {
			fail("refusing to decrypt bundle: "+err.Error(), 78)
		}
		raw, err := os.ReadFile(*bundlePath)
		if err != nil {
			fail("cannot read "+*bundlePath, 66)
		}
		pass, err := pinentry.GetPin("Hushporter Import", "Enter bundle passphrase to decrypt.", "Passphrase")
		if err != nil {
			fail(err.Error(), 77)
		}
		defer clear(pass)
		pl, hdr, err := bundle.Open(raw, pass)
		if err != nil {
			fail(err.Error(), 65)
		}
		fmt.Printf("verified %s from %s: %d item(s) ready\n", hdr.Format, hdr.DeviceID, len(pl.Items))
		return
	}
	if *format != "" && fs.NArg() > 0 {
		raw, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			fail("cannot read "+fs.Arg(0), 66)
		}
		recs, err := ecosystem.ParseImport(*format, raw)
		if err != nil {
			fail(err.Error(), 65)
		}
		fmt.Printf("validated %d item(s) from %s\n", len(recs), *format)
		return
	}
	fail("usage: hushporter import --bundle FILE | --format FORMAT FILE", 64)
}

// deriveSyncKey deterministically derives this device's Ed25519 sync signing key
// from the unlocked vault's secret receipt key so no raw private key is ever written to sync.json (`CRIT-05`).
func deriveSyncKey(v *vault.Vault, deviceID string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	rk, err := v.ReceiptKey()
	if err != nil {
		return nil, nil, err
	}
	h := sha256.New()
	h.Write([]byte("hushporter-sync-ed25519-v1\x00"))
	h.Write(rk)
	h.Write([]byte{0})
	h.Write([]byte(deviceID))
	seed := h.Sum(nil)
	defer clear(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, nil
}

func vaultItems(v *vault.Vault, deviceID string) []bundle.Item {
	var p struct {
		Keys []struct {
			Name      string   `json:"name"`
			Locations []string `json:"locations"`
			Approval  string   `json:"approval"`
		} `json:"keys"`
	}
	_ = json.Unmarshal(v.Policy(), &p)
	ts := time.Now().UTC().Format(time.RFC3339)
	items := make([]bundle.Item, 0, len(p.Keys))
	for _, k := range p.Keys {
		val, err := v.Value(k.Name)
		if err != nil {
			continue
		}
		items = append(items, bundle.Item{
			Name:      k.Name,
			Kind:      "api_key",
			Value:     string(val),
			Hosts:     k.Locations,
			Mode:      k.Approval,
			UpdatedAt: ts,
			DeviceID:  deviceID,
		})
	}
	return items
}

func runSync(args []string) {
	if len(args) == 0 {
		fail("usage: hushporter sync init --target DIR|URL | trust HEX_PUBKEY | status | push | pull", 64)
	}
	sub := args[0]
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	target := fs.String("target", "", "sync target (file://DIR, git://DIR, or https://URL)")
	_ = fs.Parse(args[1:])
	cfgPath := filepath.Join(filepath.Dir(gate.DefaultVault()), "sync.json")

	type syncCfg struct {
		Target          string   `json:"target"`
		DeviceID        string   `json:"device_id"`
		PubHex          string   `json:"pub_hex"`
		TrustedPeersHex []string `json:"trusted_peers_hex"`
		Revision        int      `json:"revision"`
	}

	if sub == "init" {
		if *target == "" {
			fail("sync init needs --target DIR|URL", 64)
		}
		if strings.HasPrefix(*target, "hushporter-cloud://") {
			fail("managed cloud sync (hushporter-cloud://) is launching in Hushporter v2.0; use file://, git://, or https://", 69)
		}
		if strings.HasPrefix(*target, "http://") {
			fail("plaintext http:// sync target refused; use https://, file://, or git://", 64)
		}
		if err := harden.Process(); err != nil {
			fail("refusing to unlock vault: "+err.Error(), 78)
		}
		v, err := gate.Unlock(gate.DefaultVault())
		if err != nil {
			fail(err.Error(), 78)
		}
		defer v.Wipe()
		host, _ := os.Hostname()
		pub, priv, err := deriveSyncKey(v, host)
		if err != nil {
			fail(err.Error(), 74)
		}
		clear(priv)
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			fail(err.Error(), 74)
		}
		pubHex := hex.EncodeToString(pub)
		raw, _ := json.MarshalIndent(syncCfg{
			Target:          *target,
			DeviceID:        host,
			PubHex:          pubHex,
			TrustedPeersHex: []string{pubHex},
			Revision:        0,
		}, "", "  ")
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			fail(err.Error(), 74)
		}
		fmt.Printf("sync configured: device=%s target=%s pubkey=%s\n", host, *target, pubHex)
		return
	}

	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		fail("sync not configured; run hushporter sync init --target ...", 65)
	}
	var cfg syncCfg
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		fail("corrupt sync config", 65)
	}
	if *target != "" {
		cfg.Target = *target
	}
	if strings.HasPrefix(cfg.Target, "hushporter-cloud://") {
		fail("managed cloud sync (hushporter-cloud://) is launching in Hushporter v2.0; use file://, git://, or https://", 69)
	}
	if strings.HasPrefix(cfg.Target, "http://") {
		fail("plaintext http:// sync target refused; use https://, file://, or git://", 64)
	}

	switch sub {
	case "trust":
		if fs.NArg() != 1 {
			fail("usage: hushporter sync trust HEX_ED25519_PUBKEY", 64)
		}
		peerHex := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
		peerBytes, err := hex.DecodeString(peerHex)
		if err != nil || len(peerBytes) != ed25519.PublicKeySize {
			fail("invalid Ed25519 peer public key (expected 64 hex chars)", 64)
		}
		ok, err := pinentry.Confirm("Hushporter Sync", "Trust peer device signing key "+peerHex[:16]+"…?")
		if err != nil || !ok {
			fail("cancelled", 77)
		}
		found := false
		for _, p := range cfg.TrustedPeersHex {
			if strings.EqualFold(p, peerHex) {
				found = true
				break
			}
		}
		if !found {
			cfg.TrustedPeersHex = append(cfg.TrustedPeersHex, peerHex)
		}
		updated, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(cfgPath, updated, 0o600); err != nil {
			fail(err.Error(), 74)
		}
		fmt.Printf("trusted sync peer %s (%d pinned peer(s))\n", peerHex[:16], len(cfg.TrustedPeersHex))
	case "status":
		fmt.Printf("device: %s\ntarget: %s\nrevision: %d\npubkey: %s\ntrusted_peers: %d\n",
			cfg.DeviceID, cfg.Target, cfg.Revision, cfg.PubHex, len(cfg.TrustedPeersHex))
	case "push", "pull":
		if err := harden.Process(); err != nil {
			fail("refusing to handle secrets: "+err.Error(), 78)
		}
		if sub == "push" {
			v, err := gate.Unlock(gate.DefaultVault())
			if err != nil {
				fail(err.Error(), 78)
			}
			defer v.Wipe()
			_, priv, err := deriveSyncKey(v, cfg.DeviceID)
			if err != nil {
				fail(err.Error(), 74)
			}
			defer clear(priv)
			pass, err := pinentry.GetPin("Hushporter Sync", "Enter cross-device sync passphrase.", "Passphrase")
			if err != nil {
				fail(err.Error(), 77)
			}
			defer clear(pass)
			items := vaultItems(v, cfg.DeviceID)
			cfg.Revision++
			blob, err := syncvault.Seal(pass, cfg.DeviceID, priv, syncvault.SyncState{Revision: cfg.Revision, Items: items}, time.Now())
			if err != nil {
				fail(err.Error(), 74)
			}
			if err := syncvault.Push(cfg.Target, blob, ""); err != nil {
				fail(err.Error(), 74)
			}
			updated, _ := json.MarshalIndent(cfg, "", "  ")
			_ = os.WriteFile(cfgPath, updated, 0o600)
			fmt.Printf("pushed encrypted HPSYNC1 revision %d (%d item(s)) to %s\n", cfg.Revision, len(items), cfg.Target)
		} else {
			var peers []ed25519.PublicKey
			for _, h := range append([]string{cfg.PubHex}, cfg.TrustedPeersHex...) {
				if b, err := hex.DecodeString(h); err == nil && len(b) == ed25519.PublicKeySize {
					peers = append(peers, ed25519.PublicKey(b))
				}
			}
			pass, err := pinentry.GetPin("Hushporter Sync", "Enter cross-device sync passphrase.", "Passphrase")
			if err != nil {
				fail(err.Error(), 77)
			}
			defer clear(pass)
			blob, err := syncvault.Pull(cfg.Target, "")
			if err != nil {
				fail(err.Error(), 74)
			}
			st, hdr, err := syncvault.OpenWithOptions(blob, pass, syncvault.OpenOptions{
				TrustedPeers: peers,
				MinRevision:  cfg.Revision,
			})
			if err != nil {
				fail(err.Error(), 65)
			}
			cfg.Revision = st.Revision
			updated, _ := json.MarshalIndent(cfg, "", "  ")
			_ = os.WriteFile(cfgPath, updated, 0o600)
			fmt.Printf("verified HPSYNC1 revision %d from %s (%d item(s))\n", st.Revision, hdr.DeviceID, len(st.Items))
		}
	default:
		fail("unknown sync subcommand "+sub, 64)
	}
}

func readActiveLicense() *license.Claims {
	raw, err := os.ReadFile(license.DefaultLicenseFile())
	if err != nil {
		return nil
	}
	c, err := license.Verify(strings.TrimSpace(string(raw)), time.Now())
	if err != nil {
		return nil
	}
	return c
}

func runLicense(args []string) {
	if len(args) == 0 {
		args = []string{"status"}
	}
	p := license.DefaultLicenseFile()
	switch args[0] {
	case "status":
		c := readActiveLicense()
		if len(args) > 1 && args[1] == "--json" {
			if c == nil {
				fmt.Println(`{"tier":"community","active":false}`)
			} else {
				raw, _ := json.MarshalIndent(c, "", "  ")
				fmt.Println(string(raw))
			}
			return
		}
		if c == nil {
			fmt.Println("edition: community ($0) — local vault, Stand-in gate, MCP, and folder/git sync included")
		} else {
			fmt.Printf("edition: %s (id=%s, seats=%d, expires=%s)\n", c.Tier, c.ID, c.Seats, c.ExpiresAt)
		}
	case "activate":
		if len(args) < 2 {
			fail("usage: hushporter license activate HPLIC1...", 64)
		}
		tok := strings.TrimSpace(args[1])
		c, err := license.Verify(tok, time.Now())
		if err != nil {
			fail(err.Error(), 65)
		}
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
			fail(err.Error(), 74)
		}
		fmt.Printf("activated %s license (%s, expires %s)\n", c.Tier, c.ID, c.ExpiresAt)
	case "deactivate":
		_ = os.Remove(p)
		fmt.Println("license removed; edition returned to community")
	default:
		fail("unknown license subcommand "+args[0], 64)
	}
}

func serveMCP(gateURL string) {
	u, err := url.Parse(gateURL)
	if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1") {
		fail("mcp --gate must be a loopback http://127.0.0.1:PORT URL", 64)
	}
	// HIGH-11: the HTTP egress gate expects /<upstream-host>/<path>, NOT POST /mcp;
	// forwarding raw JSON-RPC to /mcp would treat "mcp" as an upstream host.
	fail("cross-platform stdio MCP adapter is moving to native Stand-in MCP in v1.1.0; use Stand-in MCP (`standin --mcp`) or macOS `hushporter-mcp` against "+gateURL, 69)
}

func runChild(args []string) {
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep <= 0 || sep+1 >= len(args) {
		fail("usage: hushporter run KEY... -- PROGRAM [ARGS...]", 64)
	}
	keyNames := args[:sep]
	prog := args[sep+1]
	progArgs := args[sep+2:]
	cmd := exec.Command(prog, progArgs...)
	env := append([]string(nil), os.Environ()...)
	env = append(env, "HUSHPORTER_GATE=http://127.0.0.1:8899")
	for _, k := range keyNames {
		clean := ecosystem.SanitizeKeyName(k)
		if clean != "" {
			env = append(env, fmt.Sprintf("%s=[secret %s]", clean, clean))
		}
	}
	cmd.Env = env
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		fail(err.Error(), 71)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(os.Stdout, stdout) }()
	go func() { defer wg.Done(); _, _ = io.Copy(os.Stderr, stderr) }()
	wg.Wait()
	if err := cmd.Wait(); err != nil {
		os.Exit(1)
	}
}
