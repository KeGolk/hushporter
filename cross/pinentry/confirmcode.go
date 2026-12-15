package pinentry

import (
	"crypto/rand"
	"crypto/subtle"
	"math/big"
)

// codeAlphabet has no look-alikes (0/O, 1/I, 2/Z, 5/S, 8/B, G/6).
const codeAlphabet = "ACDEFHJKLMNPRTUVWXY34679"

// newConfirmCode draws six characters uniformly from codeAlphabet.
func newConfirmCode() (string, error) {
	b := make([]byte, 6)
	n := big.NewInt(int64(len(codeAlphabet)))
	for i := range b {
		r, err := rand.Int(rand.Reader, n)
		if err != nil {
			return "", err
		}
		b[i] = codeAlphabet[r.Int64()]
	}
	return string(b), nil
}

// codeMatches compares what was typed with the code: case, spaces and dashes
// do not count, the comparison takes the same time either way.
func codeMatches(code string, typed []byte) bool {
	norm := make([]byte, 0, len(typed))
	for _, c := range typed {
		switch {
		case c == ' ' || c == '-' || c == '\t':
		case c >= 'a' && c <= 'z':
			norm = append(norm, c-32)
		default:
			norm = append(norm, c)
		}
	}
	defer clear(norm)
	return len(norm) == len(code) && subtle.ConstantTimeCompare(norm, []byte(code)) == 1
}

// confirmWithCode is an approval that a program cannot give by clicking: the
// dialog shows a random code and only typing it back approves (RT-06, where
// SendInput can click any MessageBox button). Closing or a wrong code refuses.
func confirmWithCode(title, desc string, ask func(title, desc, prompt string) ([]byte, error)) (bool, error) {
	code, err := newConfirmCode()
	if err != nil {
		return false, err
	}
	shown := code[:3] + "-" + code[3:]
	typed, err := ask(title, desc+"\r\n\r\nTo approve, type the code "+shown+" in the box below. Close this window to refuse.", "Approval code")
	defer clear(typed)
	if err == ErrCanceled {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return codeMatches(code, typed), nil
}
