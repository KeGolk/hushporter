package bundle

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestSealOpenRoundTripAndTamperDetection(t *testing.T) {
	items := []Item{
		{
			Name:      "ACME_API_KEY",
			Kind:      "api_key",
			Value:     "secret-val-42",
			Hosts:     []string{"api.acme.example"},
			Mode:      "ask",
			UpdatedAt: "2026-12-11T17:00:00Z",
			DeviceID:  "linux-box",
		},
	}
	pass := []byte("correct horse battery staple")
	blob, err := Seal(pass, "linux-box", items, false, time.Date(2026, 12, 11, 17, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte(Magic)) {
		t.Fatal("missing HPVAULT1 magic")
	}
	pl, hdr, err := Open(blob, pass)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.DeviceID != "linux-box" || len(pl.Items) != 1 || pl.Items[0].Value != "secret-val-42" {
		t.Fatalf("unexpected opened payload: %+v", pl)
	}
	if _, _, err := Open(blob, []byte("wrong passphrase!!")); err == nil {
		t.Fatal("opened with wrong passphrase")
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-5] ^= 0xff
	if _, _, err := Open(tampered, pass); err == nil {
		t.Fatal("tampered bundle opened")
	}

	rulesJSON, err := ExportRulesOnly(items)
	if err != nil || strings.Contains(string(rulesJSON), "secret-val-42") {
		t.Fatal("rules-only export exposed secret value")
	}
}
