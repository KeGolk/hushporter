package pinentry

import (
	"errors"
	"strings"
	"testing"
)

// RT-06: an approval needs the code shown in the dialog typed back. A program
// that clicks OK, presses Enter or types "yes" does not approve.
func TestRT06ConfirmNeedsTypedCode(t *testing.T) {
	var shown string
	typeBack := func(_, desc, _ string) ([]byte, error) {
		shown = desc
		i := strings.Index(desc, "code ")
		return []byte(strings.ToLower(desc[i+5 : i+5+7])), nil // typed in lower case, with the dash
	}
	ok, err := confirmWithCode("Hushporter Sync", "Trust peer device signing key abcd?", typeBack)
	if err != nil || !ok {
		t.Fatalf("the user typing the shown code did not approve: %v", err)
	}
	if !strings.Contains(shown, "Trust peer device signing key abcd?") {
		t.Fatalf("the question was not shown: %q", shown)
	}

	for name, ask := range map[string]func(string, string, string) ([]byte, error){
		"click OK (empty field)": func(string, string, string) ([]byte, error) { return []byte{}, nil },
		"type yes":               func(string, string, string) ([]byte, error) { return []byte("yes"), nil },
		"type Y":                 func(string, string, string) ([]byte, error) { return []byte("Y"), nil },
		"wrong code":             func(string, string, string) ([]byte, error) { return []byte("AAA-AAA"), nil },
		"cancel":                 func(string, string, string) ([]byte, error) { return nil, ErrCanceled },
	} {
		ok, err := confirmWithCode("t", "d", ask)
		if ok {
			t.Errorf("RT-06: %s approved", name)
		}
		if err != nil {
			t.Errorf("%s: a refusal must not be an error: %v", name, err)
		}
	}
	ok, err = confirmWithCode("t", "d", func(string, string, string) ([]byte, error) { return nil, errors.New("prompt broke") })
	if ok || err == nil {
		t.Error("a broken prompt must refuse with an error")
	}
}

// Codes are random, from an alphabet without look-alikes, and differ per prompt.
func TestRT06ConfirmCodesRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		c, err := newConfirmCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != 6 || strings.ContainsAny(c, "01OIB8S5Z2G") {
			t.Fatalf("bad code %q", c)
		}
		seen[c] = true
	}
	if len(seen) < 45 {
		t.Fatalf("codes repeat: %d distinct of 50", len(seen))
	}
}
