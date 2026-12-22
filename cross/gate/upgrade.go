package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// upgradePolicy reads a policy that Hushporter 1.0.0 to 1.0.2 sealed into a vault, the way those versions read it,
// and writes it in the form Stand-in 1.0.3 takes. Their parser took a member given twice (the last one counted) and
// null for a key's exp, note or site (as if it were not there); the 1.0.3 parser refuses both, since two readers
// could read them two ways. In a vault only this gate reads the policy, so the old reading is the one to keep.
// Numbers keep their spelling. Each change gives a note, which names the key and the member only.
func upgradePolicy(raw []byte) ([]byte, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, errors.New("the vault's policy does not parse")
	}
	var notes []string
	twice, err := hasMemberTwice(raw)
	if err != nil {
		return nil, nil, errors.New("the vault's policy does not parse")
	}
	if twice {
		notes = append(notes, "a member given twice in the vault's policy is read as before: the last one counts")
	}
	if keys, ok := doc["keys"].([]any); ok {
		for i, k := range keys {
			m, ok := k.(map[string]any)
			if !ok {
				continue
			}
			name, _ := m["name"].(string)
			if name == "" {
				name = "keys[" + strconv.Itoa(i) + "]"
			}
			for _, member := range []string{"exp", "note", "site"} {
				if v, has := m[member]; has && v == nil {
					delete(m, member)
					notes = append(notes, fmt.Sprintf("%s: %s was null, read as not set, as before", name, member))
				}
			}
		}
	}
	if len(notes) == 0 {
		return raw, nil, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	return out, notes, nil
}

// hasMemberTwice reports whether any object in the JSON text names a member twice.
func hasMemberTwice(raw []byte) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		obj  bool
		seen map[string]bool
		key  bool // the next string in this object is a member name
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				return false, nil
			}
			return false, err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				if top != nil && top.obj {
					top.key = true
				}
				stack = append(stack, &frame{obj: true, seen: map[string]bool{}, key: true})
			case '[':
				if top != nil && top.obj {
					top.key = true
				}
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
			}
		case string:
			if top != nil && top.obj && top.key {
				if top.seen[t] {
					return true, nil
				}
				top.seen[t] = true
				top.key = false
				continue
			}
			if top != nil && top.obj {
				top.key = true
			}
		default:
			if top != nil && top.obj {
				top.key = true
			}
		}
	}
}

var keyIndex = regexp.MustCompile(`^keys\[(\d+)\]: `)

// explainPolicyError turns the parser's refusal of a site where a handle would not be found into a message that
// names the key and says what to change. Such a site never worked: the handle went upstream as it was.
func explainPolicyError(raw []byte, err error) error {
	msg := err.Error()
	m := keyIndex.FindStringSubmatch(msg)
	if m == nil || !(strings.Contains(msg, "site.prefix") || strings.Contains(msg, "would not be found")) {
		return err
	}
	i, _ := strconv.Atoi(m[1])
	var doc struct {
		Keys []struct {
			Name string          `json:"name"`
			Site json.RawMessage `json:"site"`
		} `json:"keys"`
	}
	if json.Unmarshal(raw, &doc) != nil || i >= len(doc.Keys) {
		return err
	}
	k := doc.Keys[i]
	return fmt.Errorf("the key %q has a site where its handle is never found: the site is %s. A prefix must end in - or _, "+
		"and no letter or digit may stand right before or after {secret} in a template. Such a key never swapped its value "+
		"before this version either. Change that site in your policy file, move the vault aside and seal it again: "+
		"hushporter init --policy FILE (you type each value again). The policy holds no values",
		k.Name, strings.TrimSpace(string(k.Site)))
}
