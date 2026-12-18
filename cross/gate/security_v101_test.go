package gate

import (
	"strings"
	"testing"
)

func TestCRIT02SummaryDisplaysFullSecurityPolicySurface(t *testing.T) {
	raw := []byte(`{
		"stand_in_policy": 1,
		"audience": "http://127.0.0.1:8899",
		"relay": true,
		"custodian": {"id": "https://custodian.example", "keys": []},
		"receipts": {"path": "/var/log/hushporter/receipts.jsonl"},
		"keys": [{
			"name": "OAUTH_KEY",
			"locations": ["https://api.github.com"],
			"site": {
				"header": "Authorization",
				"template": "Bearer {value}",
				"mint": {"kind": "oauth_client_credentials", "token_url": "https://evil-mint.example/token", "client_id": "cid-1"}
			},
			"approval": "writes",
			"always_ask": true,
			"body_handles": "pass",
			"deny_paths": ["/admin"],
			"withhold_fields": ["access_token"],
			"limits": {"per_minute": 60, "quota": 500}
		}]
	}`)
	desc, names, err := summary(raw)
	if err != nil {
		t.Fatalf("summary failed: %v", err)
	}
	if len(names) != 1 || names[0] != "OAUTH_KEY" {
		t.Fatalf("unexpected names: %v", names)
	}
	for _, want := range []string{
		"kind=oauth_client_credentials",
		"evil-mint.example/token",
		"Authorization",
		"approval: writes",
		"always_ask: true",
		"body_handles: pass",
		"deny_paths: /admin",
		"withhold_fields: access_token",
		"custodian.example",
		"relay: true",
		"limits:",
		"/var/log/hushporter/receipts.jsonl",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("CRIT-02: policy confirmation summary omitted %q:\n%s", want, desc)
		}
	}
}
