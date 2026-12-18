//go:build !windows

package pinentry

import (
	"strings"
	"testing"
)

func TestCRIT03EscapeStripsControlAndBidiCharacters(t *testing.T) {
	dirty := "Allow \x00NUL \x1b[31mRED \u202eSPOOF\u2066 \u2028LINE\u2029PARA ok"
	got := escape(dirty)
	for _, bad := range []string{"\x00", "\x1b", "\u202e", "\u2066", "\u2028", "\u2029"} {
		if strings.Contains(got, bad) {
			t.Errorf("CRIT-03: escape() left unsafe control/bidi character %q in %q", bad, got)
		}
	}
}
