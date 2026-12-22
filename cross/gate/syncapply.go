package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"hushporter-cross/bundle"
	"hushporter-cross/vault"
	"standin-go/swappoint"
)

// noStamp is the time of a key that sync never stamped: any dated peer change
// is newer, and a peer's malformed time still never wins.
const noStamp = "1970-01-01T00:00:00Z"

// SyncItems lists the vault's keys as sync items in the shape a Swift peer
// sends: bare hosts, the approval as the mode. The values stay in memory.
func SyncItems(v *vault.Vault, stamps map[string]string, deviceID string) ([]bundle.Item, error) {
	var p struct {
		Keys []struct {
			Name      string   `json:"name"`
			Locations []string `json:"locations"`
			Approval  string   `json:"approval"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(v.Policy(), &p); err != nil {
		return nil, errors.New("the vault's policy does not parse")
	}
	items := make([]bundle.Item, 0, len(p.Keys))
	for _, k := range p.Keys {
		hosts := make([]string, 0, len(k.Locations))
		for _, l := range k.Locations {
			hosts = append(hosts, strings.TrimPrefix(l, "https://"))
		}
		sort.Strings(hosts)
		ts := stamps[k.Name]
		if ts == "" {
			ts = noStamp
		}
		val := ""
		if b, err := v.Value(k.Name); err == nil {
			val = string(b)
		}
		mode := k.Approval
		if mode == "" {
			mode = "none"
		}
		items = append(items, bundle.Item{Name: k.Name, Kind: "api_key", Value: val, Hosts: hosts, Mode: mode, UpdatedAt: ts, DeviceID: deviceID})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, nil
}

// approvalFor maps a peer's mode to a Stand-in approval, never lower than the
// peer asked: ask/each ask every time, writes asks for writes, anything else is none.
func approvalFor(mode string) string {
	switch strings.ToLower(mode) {
	case "ask", "each":
		return "each"
	case "writes":
		return "writes"
	default:
		return "none"
	}
}

// originFor turns a peer's bare host into an https origin and refuses anything
// else (another scheme, a path, user info).
func originFor(host string) (string, error) {
	h := strings.TrimPrefix(strings.TrimSpace(host), "https://")
	if h == "" || strings.ContainsAny(h, "/?#@\\ ") || strings.Contains(h, "://") {
		return "", fmt.Errorf("sync item host %q is not a bare host", host)
	}
	u, err := url.Parse("https://" + h)
	if err != nil || u.Host != h || u.Hostname() == "" {
		return "", fmt.Errorf("sync item host %q is not a bare host", host)
	}
	return "https://" + strings.ToLower(h), nil
}

// ApplySync applies pulled sync items to the open vault in memory: a deleted
// item leaves the policy and the vault, any other replaces its value, hosts and
// approval and keeps every other member of the key (site, paths, limits). The
// new policy must parse with the new values, or nothing changes. Save writes it.
func ApplySync(v *vault.Vault, changes []bundle.Item) error {
	// 1.0.3: a policy an older version sealed is first read the way it read it; the sync saves it in the new form.
	old, _, err := upgradePolicy(v.Policy())
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(old, &doc); err != nil {
		return errors.New("the vault's policy does not parse")
	}
	var keys []map[string]json.RawMessage
	if err := json.Unmarshal(doc["keys"], &keys); err != nil {
		return errors.New("the vault's policy has no key list")
	}
	index := map[string]int{}
	for i, k := range keys {
		var n string
		_ = json.Unmarshal(k["name"], &n)
		index[n] = i
	}
	set := map[string][]byte{}
	defer func() {
		for _, b := range set {
			clear(b)
		}
	}()
	var del []string
	for _, it := range changes {
		if it.Name == "" {
			return errors.New("a sync item has no name")
		}
		if it.Deleted {
			if i, ok := index[it.Name]; ok {
				keys[i] = nil
			}
			del = append(del, it.Name)
			continue
		}
		origins := make([]string, 0, len(it.Hosts))
		for _, h := range it.Hosts {
			o, err := originFor(h)
			if err != nil {
				return err
			}
			origins = append(origins, o)
		}
		if len(origins) == 0 {
			return fmt.Errorf("sync item %s names no host", it.Name)
		}
		sort.Strings(origins)
		locs, _ := json.Marshal(origins)
		appr, _ := json.Marshal(approvalFor(it.Mode))
		i, ok := index[it.Name]
		if !ok {
			name, _ := json.Marshal(it.Name)
			keys = append(keys, map[string]json.RawMessage{"name": name})
			i = len(keys) - 1
			index[it.Name] = i
		}
		keys[i]["locations"] = locs
		keys[i]["approval"] = appr
		if it.Value != "" {
			set[it.Name] = []byte(it.Value)
		}
	}
	kept := make([]map[string]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		if k != nil {
			kept = append(kept, k)
		}
	}
	if len(kept) == 0 {
		return errors.New("a sync would leave the vault with no keys; refused")
	}
	rawKeys, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	doc["keys"] = rawKeys
	policy, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	// Check the result parses with the values it would have before touching the vault.
	vals := map[string][]byte{}
	for _, k := range kept {
		var n string
		_ = json.Unmarshal(k["name"], &n)
		if b, ok := set[n]; ok {
			vals[n] = b
		} else if b, err := v.Value(n); err == nil {
			vals[n] = b
		}
	}
	rk, _ := v.ReceiptKey()
	if _, err := swappoint.ParsePolicy(policy, mem{vals, rk}); err != nil {
		return fmt.Errorf("the synced policy does not parse: %v", explainPolicyError(policy, err))
	}
	v.Update(policy, set, del)
	return nil
}
