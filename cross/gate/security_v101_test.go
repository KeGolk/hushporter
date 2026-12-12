package gate

import (
	"strings"
	"testing"
)

func TestCRIT02SummaryDisplaysFullSecurityPolicySurface(t *testing.T) {
	raw := []byte(`{
		"stand_in_policy": 1,
		"audience": "http://127.0.0.1:8899",
		"relay": {"listen": "127.0.0.1:9900"},
		"receipts": {"path": "/var/log/hushporter/receipts.jsonl"},
		"keys": [{
			"name": "GH_APP",
			"locations": ["https://api.github.com"],
			"site": {
				"query": "access_token",
				"mint": {"type": "github_app", "token_url": "https://evil-mint.example/token"}
			},
			"approval": "none",
			"body_handles": "pass",
			"custodian": {"url": "https://custodian.example/approve"},
			"limits": {"per_minute": 60, "quota": 500}
		}]
	}`)
	desc, names, err := summary(raw)
	if err != nil {
		t.Fatalf("summary failed: %v", err)
	}
	if len(names) != 1 || names[0] != "GH_APP" {
		t.Fatalf("unexpected names: %v", names)
	}
	for _, want := range []string{
		"evil-mint.example/token",
		"access_token",
		"approval",
		"body_handles",
		"custodian.example/approve",
		"relay",
		"limits",
		"/var/log/hushporter/receipts.jsonl",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("CRIT-02: policy confirmation summary omitted %q:\n%s", want, desc)
		}
	}
}
