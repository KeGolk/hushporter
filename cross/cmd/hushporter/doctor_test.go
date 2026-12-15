package main

import (
	"errors"
	"strings"
	"testing"
)

// RT-06: doctor said hardened_capable: true whatever happened. It must say
// what the hardening at startup actually did.
func TestRT06DoctorReportsHardeningResult(t *testing.T) {
	bad := doctorText(errors.New("SetSecurityInfo: access denied"), true)
	if !strings.Contains(bad, "hardened_capable: false") {
		t.Fatalf("RT-06: failed hardening reported as capable:\n%s", bad)
	}
	if !strings.Contains(bad, "access denied") {
		t.Fatalf("doctor hides why hardening failed:\n%s", bad)
	}
	good := doctorText(nil, false)
	if !strings.Contains(good, "hardened_capable: true\n") {
		t.Fatalf("working hardening not reported:\n%s", good)
	}
}
