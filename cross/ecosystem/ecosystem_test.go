package ecosystem

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinAndCustomPluginDiscovery(t *testing.T) {
	dir := t.TempDir()
	custom := `{"id":"custom-tool","name":"Custom Dev Tool","category":"agent-host","license":"MIT","upstream":"https://example.invalid","summary":"Custom plugin","supports_mcp":true}`
	if err := os.WriteFile(filepath.Join(dir, "custom.json"), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	list := DiscoverPlugins(dir)
	if len(list) != len(Builtin)+1 {
		t.Fatalf("got %d connectors, want %d", len(list), len(Builtin)+1)
	}
	var found bool
	for _, c := range list {
		if c.ID == "custom-tool" && c.SupportsMCP {
			found = true
		}
	}
	if !found {
		t.Fatal("custom plugin not discovered")
	}
}

func TestEnvStandinAndWiringNeverExposeValues(t *testing.T) {
	secret := "sk_test_fixture_secret_value_999"
	out := EnvStandinTemplate([]byte("OPENAI_API_KEY=" + secret + "\n# comment\nGITHUB_TOKEN=ghp_fixture\n"))
	if strings.Contains(out, secret) || strings.Contains(out, "ghp_fixture") {
		t.Fatal("value leaked into .env.standin template")
	}
	if !strings.Contains(out, "OPENAI_API_KEY=[secret OPENAI_API_KEY]") {
		t.Fatalf("unexpected standin line: %s", out)
	}
	fname, content, err := WireConfig("litellm", 8899, []string{"OPENAI_API_KEY"})
	if err != nil || fname != "litellm_config.yaml" || !strings.Contains(content, "http://127.0.0.1:8899/api.openai.com/v1") {
		t.Fatalf("unexpected litellm config: %v %s", err, content)
	}
}

func TestOpenSourceFormatParsers(t *testing.T) {
	dotenv, err := ParseImport("dotenv", []byte("ACME_KEY=\"val123\"\n"))
	if err != nil || len(dotenv) != 1 || dotenv[0].Name != "ACME_KEY" || string(dotenv[0].Value) != "val123" {
		t.Fatalf("dotenv failed: %+v %v", dotenv, err)
	}

	sops, err := ParseImport("sops-json", []byte(`{"STRIPE_KEY":"rk_live_fx","sops":{"version":"3.8"}}`))
	if err != nil || len(sops) != 1 || sops[0].Name != "STRIPE_KEY" {
		t.Fatalf("sops failed: %+v %v", sops, err)
	}

	k8sRaw, _ := json.Marshal(map[string]any{
		"kind": "Secret",
		"data": map[string]string{"API_TOKEN": base64.StdEncoding.EncodeToString([]byte("tok_99"))},
	})
	k8s, err := ParseImport("k8s-secret", k8sRaw)
	if err != nil || len(k8s) != 1 || string(k8s[0].Value) != "tok_99" {
		t.Fatalf("k8s failed: %+v %v", k8s, err)
	}

	kpx := `<?xml version="1.0"?><KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>Portal</Value></String><String><Key>Password</Key><Value>pw!88</Value></String><String><Key>URL</Key><Value>https://portal.example</Value></String></Entry></Group></Root></KeePassFile>`
	kp, err := ParseImport("keepass-xml", []byte(kpx))
	if err != nil || len(kp) != 1 || kp[0].HostHint != "https://portal.example" {
		t.Fatalf("keepass xml failed: %+v %v", kp, err)
	}
}
