package gate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"unicode"

	"hushporter-cross/pinentry"
)

// The approver (Stand-in section 8): a key whose policy says "approval":
// "each" or "writes" gets a card per request, which the swap point posts here.
// The user answers in pinentry. It listens on loopback at a random path, so
// only this process knows where to post; a post from anywhere else would only
// show the user a card, never answer one.

type card struct {
	Name      string  `json:"name"`
	Method    string  `json:"method"`
	Origin    string  `json:"origin"`
	Path      string  `json:"path"`
	BodyBytes int64   `json:"body_bytes"`
	AgentSays *string `json:"agent_says"`
	Digest    string  `json:"digest"`
}

// plain keeps a card's text to what a prompt can show without tricks: no
// control or format characters (the swap point already cleans agent_says).
func plain(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "..."
	}
	return s
}

func (c card) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Allow this request with %s?\n\n%s %s%s", plain(c.Name, 64), plain(c.Method, 16), plain(c.Origin, 200), plain(c.Path, 300))
	if c.BodyBytes > 0 {
		fmt.Fprintf(&b, "\nwith a body of %d bytes", c.BodyBytes)
	}
	if c.AgentSays != nil {
		fmt.Fprintf(&b, "\n\nThe agent says (its words, not checked): %s", plain(*c.AgentSays, 300))
	}
	return b.String()
}

// startApprover listens on loopback and returns the URL the policy's
// approver gets, and a stop function.
func startApprover() (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	path := "/approve/" + hex.EncodeToString(tok)
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		var c card
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&c) != nil || c.Digest == "" {
			http.Error(w, "bad card", http.StatusBadRequest)
			return
		}
		decision := "deny"
		if ok, err := pinentry.Confirm(title, c.text()); err == nil && ok {
			decision = "allow"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"decision": decision, "digest": c.Digest})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	return "http://" + ln.Addr().String() + path, func() { srv.Close() }, nil
}

// withApprover puts the approver's URL into the policy. A policy that names
// its own approver is refused: the gate's is the only one.
func withApprover(raw []byte, url string) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if _, has := m["approver"]; has {
		return nil, fmt.Errorf("the policy names its own approver; the gate's is the only one")
	}
	u, _ := json.Marshal(map[string]string{"url": url})
	m["approver"] = u
	return json.Marshal(m)
}
