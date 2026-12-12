// Package ecosystem provides open-source tool connectors, drop-in user plugin
// manifest discovery, zero-secret config wiring, and open-source format import.
package ecosystem

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type ConnectorCategory string

const (
	CategorySecretManager ConnectorCategory = "secret-manager"
	CategoryAgentHost     ConnectorCategory = "agent-host"
	CategoryAPITool       ConnectorCategory = "api-tool"
	Category2FA           ConnectorCategory = "authenticator"
)

type Connector struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Category    ConnectorCategory `json:"category"`
	License     string            `json:"license"`
	Upstream    string            `json:"upstream"`
	Summary     string            `json:"summary"`
	SupportsMCP bool              `json:"supports_mcp"`
	Importable  bool              `json:"importable"`
	Wireable    bool              `json:"wireable"`
	PluginPath  string            `json:"plugin_path,omitempty"`
}

type ImportedRecord struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	HostHint string `json:"host_hint,omitempty"`
	Value    []byte `json:"-"`
}

var Builtin = []Connector{
	// Secret & Env Managers
	{ID: "sops", Name: "Mozilla SOPS", Category: CategorySecretManager, License: "MPL-2.0", Upstream: "https://github.com/getsops/sops", Summary: "Import SOPS JSON/dotenv secrets and replace keys with Stand-in refs.", Importable: true},
	{ID: "age", Name: "age encryption", Category: CategorySecretManager, License: "BSD-3-Clause", Upstream: "https://github.com/FiloSottile/age", Summary: "Encrypt and unwrap local secret backups with age-style armored recipients.", Importable: true},
	{ID: "pass", Name: "pass (password-store)", Category: CategorySecretManager, License: "GPL-2.0", Upstream: "https://www.passwordstore.org", Summary: "Import POSIX pass entries and bind per-host Stand-in rules.", Importable: true},
	{ID: "gopass", Name: "gopass", Category: CategorySecretManager, License: "MIT", Upstream: "https://github.com/gopasspw/gopass", Summary: "Import gopass secret trees and map API tokens to host policies.", Importable: true},
	{ID: "dotenvx", Name: "dotenvx", Category: CategorySecretManager, License: "BSD-3-Clause", Upstream: "https://github.com/dotenvx/dotenvx", Summary: "Convert .env files to zero-secret .env.standin templates and import values.", Importable: true, Wireable: true},
	{ID: "direnv", Name: "direnv", Category: CategorySecretManager, License: "MIT", Upstream: "https://github.com/direnv/direnv", Summary: "Generate .envrc exporting HUSHPORTER_GATE and [secret NAME] placeholders.", Wireable: true},
	{ID: "openbao", Name: "OpenBao / Vault KV", Category: CategorySecretManager, License: "MPL-2.0", Upstream: "https://github.com/openbao/openbao", Summary: "Import OpenBao / HashiCorp Vault kv-get JSON exports directly into Hushporter.", Importable: true},
	{ID: "infisical", Name: "Infisical CLI", Category: CategorySecretManager, License: "MIT-Expat", Upstream: "https://github.com/Infisical/infisical", Summary: "Import Infisical JSON secret exports with zero disk secret residue.", Importable: true},
	{ID: "keepassxc", Name: "KeePassXC", Category: CategorySecretManager, License: "GPL-2.0/3.0", Upstream: "https://github.com/keepassxreboot/keepassxc", Summary: "Import KeePassXC XML/CSV exports with full folder metadata.", Importable: true},
	{ID: "vaultwarden", Name: "Bitwarden / Vaultwarden", Category: CategorySecretManager, License: "AGPL-3.0 / GPL-3.0", Upstream: "https://github.com/dani-garcia/vaultwarden", Summary: "Import bws / Bitwarden / Vaultwarden JSON and CSV vaults.", Importable: true},
	{ID: "k8s-secret", Name: "Kubernetes Secret", Category: CategorySecretManager, License: "Apache-2.0", Upstream: "https://kubernetes.io", Summary: "Import Kubernetes Secret JSON manifests (base64 data fields decoded into vault).", Importable: true},
	// 2FA Authenticators
	{ID: "aegis", Name: "Aegis Authenticator", Category: Category2FA, License: "GPL-3.0", Upstream: "https://github.com/beemdevelopment/Aegis", Summary: "Import TOTP seeds from Aegis JSON vault exports.", Importable: true},
	{ID: "twofas", Name: "2FAS", Category: Category2FA, License: "GPL-3.0", Upstream: "https://github.com/twofas", Summary: "Import TOTP tokens from 2FAS JSON export bundles.", Importable: true},
	// API & HTTP Tools
	{ID: "bruno", Name: "Bruno API Client", Category: CategoryAPITool, License: "MIT", Upstream: "https://github.com/usebruno/bruno", Summary: "Import Bruno JSON environments and wire Stand-in base URLs.", Importable: true, Wireable: true},
	{ID: "insomnia", Name: "Insomnia", Category: CategoryAPITool, License: "Apache-2.0", Upstream: "https://github.com/Kong/insomnia", Summary: "Import Insomnia v4 environment exports into bounded host keys.", Importable: true},
	{ID: "hoppscotch", Name: "Hoppscotch", Category: CategoryAPITool, License: "MIT", Upstream: "https://github.com/hoppscotch/hoppscotch", Summary: "Generate zero-secret Hoppscotch environment JSON using [secret NAME] tokens.", Wireable: true},
	{ID: "hurl", Name: "Hurl", Category: CategoryAPITool, License: "Apache-2.0", Upstream: "https://github.com/Orange-OpenSource/hurl", Summary: "Wire Hurl variable files pointing HTTP runs through Hushporter gate.", Wireable: true},
	// AI Agents & LLM Gateways
	{ID: "opencode", Name: "OpenCode", Category: CategoryAgentHost, License: "MIT", Upstream: "https://github.com/sst/opencode", Summary: "Generate opencode.json MCP + Stand-in provider routing with zero plaintext keys.", SupportsMCP: true, Wireable: true},
	{ID: "goose", Name: "Block Goose", Category: CategoryAgentHost, License: "Apache-2.0", Upstream: "https://github.com/block/goose", Summary: "Generate Goose MCP extension entry using hushporter mcp stdio bridge.", SupportsMCP: true, Wireable: true},
	{ID: "cline", Name: "Cline / Roo Code", Category: CategoryAgentHost, License: "Apache-2.0", Upstream: "https://github.com/cline/cline", Summary: "Generate cline_mcp_settings.json entry wired to Hushporter MCP.", SupportsMCP: true, Wireable: true},
	{ID: "litellm", Name: "LiteLLM Proxy", Category: CategoryAgentHost, License: "MIT", Upstream: "https://github.com/BerriAI/litellm", Summary: "Generate litellm_config.yaml routing api_base through Hushporter Swap Point.", Wireable: true},
	{ID: "executor", Name: "Executor (@executor-js)", Category: CategoryAgentHost, License: "MIT", Upstream: "https://github.com/RhysSullivan/executor", Summary: "Wire @hushporter/executor-plugin with zero-secret gateBase URLs.", SupportsMCP: true, Wireable: true},
}

// DiscoverPlugins loads built-in connectors plus optional user JSON drop-in
// manifests from dir (e.g. ~/.config/hushporter/plugins).
func DiscoverPlugins(dir string) []Connector {
	out := make([]Connector, len(Builtin))
	copy(out, Builtin)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var c Connector
		if json.Unmarshal(b, &c) == nil && c.ID != "" && c.Name != "" {
			c.PluginPath = p
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// EnvStandinTemplate turns dotenv bytes into a zero-secret .env.standin file
// containing only `[secret KEY]` placeholders, never emitting real values.
func EnvStandinTemplate(raw []byte) string {
	var lines []string
	for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") {
			lines = append(lines, ln)
			continue
		}
		trim = strings.TrimPrefix(trim, "export ")
		k, _, ok := strings.Cut(trim, "=")
		if !ok {
			continue
		}
		name := SanitizeKeyName(strings.TrimSpace(k))
		if name != "" {
			lines = append(lines, fmt.Sprintf("%s=[secret %s]", name, name))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// WireConfig emits ready-to-paste zero-secret integration config for an ecosystem tool.
func WireConfig(toolID string, port int, keys []string) (string, string, error) {
	if port <= 0 {
		port = 8899
	}
	gateURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	handleFor := func(k string) string {
		return fmt.Sprintf("<STI_HANDLE_%s_FROM_%s/.well-known/stand-in>", k, gateURL)
	}
	switch strings.ToLower(toolID) {
	case "direnv":
		var b strings.Builder
		fmt.Fprintf(&b, "# Fetch live sti1_ handles from %s/.well-known/stand-in\n", gateURL)
		fmt.Fprintf(&b, "export HUSHPORTER_GATE=%q\n", gateURL)
		for _, k := range keys {
			n := SanitizeKeyName(k)
			if n != "" {
				fmt.Fprintf(&b, "export %s=%q\n", n, handleFor(n))
			}
		}
		return ".envrc", b.String(), nil
	case "opencode", "cline", "goose", "executor":
		cfg := map[string]any{
			"mcpServers": map[string]any{
				"hushporter": map[string]any{
					"command": "hushporter",
					"args":    []string{"mcp", "--gate", gateURL},
					"env":     map[string]string{},
				},
			},
		}
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		fname := "mcp-hushporter.json"
		if toolID == "opencode" {
			fname = "opencode.json"
		} else if toolID == "cline" {
			fname = "cline_mcp_settings.json"
		}
		return fname, string(raw) + "\n", nil
	case "litellm":
		yaml := fmt.Sprintf("# Fetch live sti1_ handles from %s/.well-known/stand-in\nmodel_list:\n  - model_name: openai-gpt\n    litellm_params:\n      model: openai/gpt-4o\n      api_base: %s/api.openai.com/v1\n      api_key: %q\n  - model_name: anthropic-claude\n    litellm_params:\n      model: anthropic/claude-sonnet\n      api_base: %s/api.anthropic.com\n      api_key: %q\n", gateURL, gateURL, handleFor("OPENAI_API_KEY"), gateURL, handleFor("ANTHROPIC_API_KEY"))
		return "litellm_config.yaml", yaml, nil
	case "hoppscotch":
		vals := []map[string]string{{"key": "HUSHPORTER_GATE", "value": gateURL}}
		for _, k := range keys {
			n := SanitizeKeyName(k)
			if n != "" {
				vals = append(vals, map[string]string{"key": n, "value": handleFor(n)})
			}
		}
		raw, _ := json.MarshalIndent(map[string]any{"name": "Hushporter Stand-in", "values": vals}, "", "  ")
		return "hoppscotch-env.json", string(raw) + "\n", nil
	case "hurl":
		var b strings.Builder
		fmt.Fprintf(&b, "# Fetch live sti1_ handles from %s/.well-known/stand-in\n", gateURL)
		fmt.Fprintf(&b, "HUSHPORTER_GATE=%s\n", gateURL)
		for _, k := range keys {
			n := SanitizeKeyName(k)
			if n != "" {
				fmt.Fprintf(&b, "%s=%s\n", n, handleFor(n))
			}
		}
		return "hushporter.vars", b.String(), nil
	case "dotenvx":
		var b strings.Builder
		fmt.Fprintf(&b, "# Fetch live sti1_ handles from %s/.well-known/stand-in\n", gateURL)
		fmt.Fprintf(&b, "HUSHPORTER_GATE=%s\n", gateURL)
		for _, k := range keys {
			n := SanitizeKeyName(k)
			if n != "" {
				fmt.Fprintf(&b, "%s=%s\n", n, handleFor(n))
			}
		}
		return ".env.standin", b.String(), nil
	default:
		return "", "", fmt.Errorf("tool %q does not have a wiring template; use `list` to see wireable tools", toolID)
	}
}

// ParseImport decodes open-source secret manager, env, API client, and 2FA exports.
func ParseImport(format string, data []byte) ([]ImportedRecord, error) {
	switch strings.ToLower(format) {
	case "dotenv":
		return parseDotEnv(data), nil
	case "openbao-kv", "vault-kv-json", "sops-json":
		return parseKVJSON(data)
	case "infisical-json":
		return parseInfisicalJSON(data)
	case "bws-json":
		return parseBWSJSON(data)
	case "bruno-env":
		return parseBrunoEnv(data)
	case "insomnia-v4":
		return parseInsomnia(data)
	case "k8s-secret":
		return parseK8sSecret(data)
	case "aegis-json":
		return parseAegis(data)
	case "twofas-json":
		return parseTwoFAS(data)
	case "keepass-xml":
		return parseKeePassXML(data)
	default:
		return nil, fmt.Errorf("unsupported open-source import format %q", format)
	}
}

func SanitizeKeyName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else if r == '-' || r == '.' || r == ' ' || r == '/' {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" {
		return ""
	}
	if s[0] >= '0' && s[0] <= '9' {
		s = "KEY_" + s
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func parseDotEnv(data []byte) []ImportedRecord {
	var out []ImportedRecord
	for _, ln := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		trim = strings.TrimPrefix(trim, "export ")
		k, v, ok := strings.Cut(trim, "=")
		if !ok {
			continue
		}
		name := SanitizeKeyName(k)
		val := strings.TrimSpace(v)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if name != "" && val != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(val)})
		}
	}
	return out
}

func parseKVJSON(data []byte) ([]ImportedRecord, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, errors.New("invalid JSON export")
	}
	// OpenBao / Vault wraps under .data.data or .data; SOPS stores flat keys plus "sops" metadata.
	src := root
	if d, ok := root["data"].(map[string]any); ok {
		if nested, ok := d["data"].(map[string]any); ok {
			src = nested
		} else {
			src = d
		}
	}
	var out []ImportedRecord
	for k, v := range src {
		if k == "sops" {
			continue
		}
		if s, ok := v.(string); ok && s != "" {
			if name := SanitizeKeyName(k); name != "" {
				out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(s)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func parseInfisicalJSON(data []byte) ([]ImportedRecord, error) {
	var items []struct {
		SecretKey   string `json:"secretKey"`
		SecretValue string `json:"secretValue"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, errors.New("invalid Infisical JSON array")
	}
	var out []ImportedRecord
	for _, it := range items {
		if name := SanitizeKeyName(it.SecretKey); name != "" && it.SecretValue != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(it.SecretValue)})
		}
	}
	return out, nil
}

func parseBWSJSON(data []byte) ([]ImportedRecord, error) {
	var items []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, errors.New("invalid bws JSON")
	}
	var out []ImportedRecord
	for _, it := range items {
		if name := SanitizeKeyName(it.Key); name != "" && it.Value != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(it.Value)})
		}
	}
	return out, nil
}

func parseBrunoEnv(data []byte) ([]ImportedRecord, error) {
	var env struct {
		Variables []struct {
			Name    string `json:"name"`
			Value   string `json:"value"`
			Enabled bool   `json:"enabled"`
		} `json:"variables"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, errors.New("invalid Bruno environment JSON")
	}
	var out []ImportedRecord
	for _, v := range env.Variables {
		if v.Value == "" {
			continue
		}
		if name := SanitizeKeyName(v.Name); name != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(v.Value)})
		}
	}
	return out, nil
}

func parseInsomnia(data []byte) ([]ImportedRecord, error) {
	var root struct {
		Resources []struct {
			Type string            `json:"_type"`
			Data map[string]string `json:"data"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, errors.New("invalid Insomnia v4 JSON")
	}
	var out []ImportedRecord
	for _, res := range root.Resources {
		if res.Type != "environment" {
			continue
		}
		for k, v := range res.Data {
			if name := SanitizeKeyName(k); name != "" && v != "" {
				out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(v)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func parseK8sSecret(data []byte) ([]ImportedRecord, error) {
	var doc struct {
		Kind       string            `json:"kind"`
		Data       map[string]string `json:"data"`
		StringData map[string]string `json:"stringData"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || (len(doc.Data) == 0 && len(doc.StringData) == 0) {
		return nil, errors.New("invalid Kubernetes Secret JSON")
	}
	var out []ImportedRecord
	for k, b64 := range doc.Data {
		if dec, err := decodeBase64Flexible(b64); err == nil && len(dec) > 0 {
			if name := SanitizeKeyName(k); name != "" {
				out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: dec})
			}
		}
	}
	for k, v := range doc.StringData {
		if name := SanitizeKeyName(k); name != "" && v != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "api_key", Value: []byte(v)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if dec, err := base64.StdEncoding.DecodeString(s); err == nil {
		return dec, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func parseAegis(data []byte) ([]ImportedRecord, error) {
	var doc struct {
		DB struct {
			Entries []struct {
				Issuer string `json:"issuer"`
				Name   string `json:"name"`
				Info   struct {
					Secret string `json:"secret"`
				} `json:"info"`
			} `json:"entries"`
		} `json:"db"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("invalid Aegis JSON export")
	}
	var out []ImportedRecord
	for _, e := range doc.DB.Entries {
		if e.Info.Secret == "" {
			continue
		}
		if name := SanitizeKeyName(e.Issuer + "_" + e.Name + "_TOTP"); name != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "totp", Value: []byte(e.Info.Secret)})
		}
	}
	return out, nil
}

func parseTwoFAS(data []byte) ([]ImportedRecord, error) {
	var doc struct {
		Services []struct {
			Name   string `json:"name"`
			Secret string `json:"secret"`
		} `json:"services"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("invalid 2FAS JSON export")
	}
	var out []ImportedRecord
	for _, s := range doc.Services {
		if s.Secret == "" {
			continue
		}
		if name := SanitizeKeyName(s.Name + "_TOTP"); name != "" {
			out = append(out, ImportedRecord{Name: name, Kind: "totp", Value: []byte(s.Secret)})
		}
	}
	return out, nil
}

func parseKeePassXML(data []byte) ([]ImportedRecord, error) {
	type kv struct {
		Key   string `xml:"Key"`
		Value string `xml:"Value"`
	}
	type entry struct {
		String []kv `xml:"String"`
	}
	type group struct {
		Entry []entry `xml:"Entry"`
		Group []group `xml:"Group"`
	}
	var doc struct {
		Root struct {
			Group []group `xml:"Group"`
		} `xml:"Root"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("invalid KeePass XML")
	}
	var out []ImportedRecord
	var walk func(gs []group)
	walk = func(gs []group) {
		for _, g := range gs {
			for _, e := range g.Entry {
				m := map[string]string{}
				for _, kvp := range e.String {
					m[kvp.Key] = kvp.Value
				}
				if title, pw := m["Title"], m["Password"]; title != "" && pw != "" {
					if name := SanitizeKeyName(title); name != "" {
						out = append(out, ImportedRecord{Name: name, Kind: "password", HostHint: m["URL"], Value: []byte(pw)})
					}
				}
			}
			walk(g.Group)
		}
	}
	walk(doc.Root.Group)
	return out, nil
}
