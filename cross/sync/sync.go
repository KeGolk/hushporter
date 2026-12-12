package syncvault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hushporter-cross/bundle"

	"golang.org/x/crypto/pbkdf2"
)

const (
	Magic         = "HPSYNC1\n"
	FormatName    = "hushporter-sync-1"
	SignatureSize = 64
)

type SyncHeader struct {
	Alg          string           `json:"alg"`
	DeviceID     string           `json:"device_id"`
	DevicePubKey []byte           `json:"device_pubkey"`
	Format       string           `json:"format"`
	KDF          bundle.KDFParams `json:"kdf"`
	Nonce        []byte           `json:"nonce"`
	Revision     int              `json:"revision"`
	UpdatedAt    string           `json:"updated_at"`
}

type SyncState struct {
	Revision int           `json:"revision"`
	Items    []bundle.Item `json:"items"`
}

type PendingRuleApproval struct {
	Key    string        `json:"key"`
	Reason string        `json:"reason"`
	Remote bundle.Item   `json:"remote"`
}

type MergeResult struct {
	Merged           []bundle.Item
	PendingApprovals []PendingRuleApproval
	UpdatedCount     int
	Revision         int
}

// Seal writes a zero-knowledge signed HPSYNC1 blob verifiable by both Swift and Go.
func Seal(passphrase []byte, deviceID string, privKey ed25519.PrivateKey, state SyncState, now time.Time) ([]byte, error) {
	if len(passphrase) < 8 {
		return nil, errors.New("sync passphrase must be at least 8 characters")
	}
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 device signing key")
	}
	pub := privKey.Public().(ed25519.PublicKey)
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)
	ts := now.UTC().Format(time.RFC3339)

	hdr := SyncHeader{
		Alg:          "AES-256-GCM",
		DeviceID:     deviceID,
		DevicePubKey: pub,
		Format:       FormatName,
		KDF: bundle.KDFParams{
			Alg:        "pbkdf2-sha256",
			Iterations: bundle.DefaultPBKDF2,
			Salt:       salt,
		},
		Nonce:     nonce,
		Revision:  state.Revision,
		UpdatedAt: ts,
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	key := pbkdf2.Key(passphrase, salt, bundle.DefaultPBKDF2, 32, sha256.New)
	defer clear(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	aad := append([]byte(Magic), hdrBytes...)
	ct := gcm.Seal(nil, nonce, plain, aad)

	var body bytes.Buffer
	body.WriteString(Magic)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(hdrBytes)))
	body.Write(lenBuf[:])
	body.Write(hdrBytes)
	body.Write(ct)

	digest := sha256.Sum256(body.Bytes())
	sig := ed25519.Sign(privKey, digest[:])
	body.Write(sig)
	return body.Bytes(), nil
}

// OpenOptions specifies mandatory peer pinning and anti-downgrade bounds (`CRIT-05`).
type OpenOptions struct {
	TrustedPeers []ed25519.PublicKey
	MinRevision  int
}

// Open verifies the Ed25519 signature against pinned trustedPeers and decrypts HPSYNC1.
func Open(raw []byte, passphrase []byte, trustedPeers []ed25519.PublicKey) (*SyncState, *SyncHeader, error) {
	return OpenWithOptions(raw, passphrase, OpenOptions{TrustedPeers: trustedPeers})
}

// OpenWithOptions verifies pinned Ed25519 peer trust, header format, signature,
// AES-256-GCM payload, header/payload revision equality, and minimum revision (`CRIT-05`).
func OpenWithOptions(raw []byte, passphrase []byte, opts OpenOptions) (*SyncState, *SyncHeader, error) {
	if len(opts.TrustedPeers) == 0 {
		return nil, nil, errors.New("HPSYNC1 requires at least one pinned trusted peer key")
	}
	if !bytes.HasPrefix(raw, []byte(Magic)) || len(raw) < len(Magic)+4+16+SignatureSize {
		return nil, nil, errors.New("not a Hushporter sync archive (HPSYNC1)")
	}
	bodyLen := len(raw) - SignatureSize
	body := raw[:bodyLen]
	sig := raw[bodyLen:]

	rest := body[len(Magic):]
	hdrLen := int(binary.BigEndian.Uint32(rest[:4]))
	if hdrLen <= 0 || hdrLen > bundle.MaxHeaderBytes || len(rest) < 4+hdrLen+16 {
		return nil, nil, errors.New("corrupt HPSYNC1 header")
	}
	hdrBytes := rest[4 : 4+hdrLen]
	ct := rest[4+hdrLen:]

	var hdr SyncHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, nil, err
	}
	if hdr.Format != FormatName || hdr.Revision < 0 {
		return nil, nil, errors.New("invalid HPSYNC1 header format or revision")
	}
	if len(hdr.DevicePubKey) != ed25519.PublicKeySize {
		return nil, nil, errors.New("missing sync device public key")
	}
	trusted := false
	for _, peer := range opts.TrustedPeers {
		if len(peer) == ed25519.PublicKeySize && bytes.Equal(peer, hdr.DevicePubKey) {
			trusted = true
			break
		}
	}
	if !trusted {
		return nil, nil, errors.New("HPSYNC1 signer is not in trustedPeers")
	}
	digest := sha256.Sum256(body)
	if !ed25519.Verify(ed25519.PublicKey(hdr.DevicePubKey), digest[:], sig) {
		return nil, nil, errors.New("HPSYNC1 signature verification failed")
	}
	if hdr.Alg != "AES-256-GCM" || hdr.KDF.Alg != "pbkdf2-sha256" ||
		hdr.KDF.Iterations < bundle.MinPBKDF2 || hdr.KDF.Iterations > bundle.MaxPBKDF2 ||
		len(hdr.KDF.Salt) < 16 || len(hdr.Nonce) != 12 {
		return nil, nil, bundle.ErrDecrypt
	}

	key := pbkdf2.Key(passphrase, hdr.KDF.Salt, hdr.KDF.Iterations, 32, sha256.New)
	defer clear(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, bundle.ErrDecrypt
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, bundle.ErrDecrypt
	}
	aad := append([]byte(Magic), hdrBytes...)
	plain, err := gcm.Open(nil, hdr.Nonce, ct, aad)
	if err != nil {
		return nil, nil, bundle.ErrDecrypt
	}
	defer clear(plain)

	var st SyncState
	if err := json.Unmarshal(plain, &st); err != nil {
		return nil, nil, bundle.ErrDecrypt
	}
	if st.Revision != hdr.Revision {
		return nil, nil, errors.New("HPSYNC1 header/payload revision mismatch")
	}
	if st.Revision < opts.MinRevision {
		return nil, nil, fmt.Errorf("HPSYNC1 downgrade rejected: remote revision %d < local minimum %d", st.Revision, opts.MinRevision)
	}
	return &st, &hdr, nil
}

// Merge applies deterministic LWW/tombstone merging while refusing to auto-widen
// hosts or flip `ask` -> `automatic` without explicit human confirmation.
func Merge(localRev int, local []bundle.Item, remoteRev int, remote []bundle.Item) MergeResult {
	byName := make(map[string]bundle.Item, len(local))
	for _, it := range local {
		byName[it.Name] = it
	}
	var pending []PendingRuleApproval
	updated := 0

	for _, rem := range remote {
		loc, exists := byName[rem.Name]
		if !exists {
			// CRIT-05: quarantine ANY new automatic (or unset default) non-deleted key, even with empty hosts.
			if !rem.Deleted && (rem.Mode == "automatic" || rem.Mode == "") {
				safe := rem
				safe.Mode = "ask"
				byName[rem.Name] = safe
				pending = append(pending, PendingRuleApproval{
					Key:    rem.Name,
					Reason: "new automatic key from peer device held at ask until confirmed",
					Remote: rem,
				})
			} else {
				byName[rem.Name] = rem
			}
			updated++
			continue
		}

		// Determine newer value using RFC3339 timestamp then lexicographic DeviceID tie-break
		if isNewer(rem, loc) {
			if widensRule(loc, rem) {
				// Take newer secret/tombstone value while keeping narrower local rule pending approval
				merged := rem
				merged.Hosts = append([]string(nil), loc.Hosts...)
				merged.Mode = loc.Mode
				byName[rem.Name] = merged
				pending = append(pending, PendingRuleApproval{
					Key:    rem.Name,
					Reason: "peer rule widens hosts or changes mode to automatic",
					Remote: rem,
				})
			} else {
				byName[rem.Name] = rem
			}
			updated++
		}
	}

	merged := make([]bundle.Item, 0, len(byName))
	for _, v := range byName {
		merged = append(merged, v)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].Name < merged[j].Name })
	maxRev := localRev
	if remoteRev > maxRev {
		maxRev = remoteRev
	}
	return MergeResult{
		Merged:           merged,
		PendingApprovals: pending,
		UpdatedCount:     updated,
		Revision:         maxRev + 1,
	}
}

func isNewer(a, b bundle.Item) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a.UpdatedAt)
	tb, errB := time.Parse(time.RFC3339Nano, b.UpdatedAt)
	if errA == nil && errB == nil {
		if !ta.Equal(tb) {
			return ta.After(tb)
		}
	} else if a.UpdatedAt != b.UpdatedAt {
		return a.UpdatedAt > b.UpdatedAt
	}
	return a.DeviceID > b.DeviceID
}

func widensRule(loc, rem bundle.Item) bool {
	if rem.Deleted {
		return false
	}
	locAuto := loc.Mode == "automatic"
	remAuto := rem.Mode == "automatic" || rem.Mode == ""
	if !locAuto && remAuto {
		return true
	}
	if len(loc.Hosts) > 0 && len(rem.Hosts) == 0 {
		return true
	}
	have := make(map[string]bool, len(loc.Hosts))
	for _, h := range loc.Hosts {
		have[strings.ToLower(h)] = true
	}
	for _, h := range rem.Hosts {
		if !have[strings.ToLower(h)] {
			return true
		}
	}
	return false
}

func isolatedGit(dir string, args ...string) *exec.Cmd {
	base := []string{
		"-C", dir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "http.sslVerify=true",
	}
	cmd := exec.Command("git", append(base, args...)...)
	env := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0"}
	for _, k := range []string{"PATH", "HOME", "USER", "SYSTEMROOT", "WINDIR", "USERPROFILE", "SSH_AUTH_SOCK"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	return cmd
}

// Push writes sealed bytes to file://, git://, or https:// sync target.
func Push(target string, blob []byte, bearerToken string) error {
	if strings.HasPrefix(target, "hushporter-cloud://") {
		return errors.New("managed cloud sync (hushporter-cloud://) is launching in Hushporter v2.0; use file://, git://, or https://")
	}
	if strings.HasPrefix(target, "http://") {
		return errors.New("plaintext http:// sync target refused; use https://, file://, or git://")
	}
	if strings.HasPrefix(target, "git://") {
		dir := strings.TrimPrefix(target, "git://")
		p := filepath.Join(dir, "vault.hpsync")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, blob, 0o600); err != nil {
			return err
		}
		for _, args := range [][]string{
			{"add", "vault.hpsync"},
			{"commit", "-m", "hushporter: sync encrypted vault envelope", "--allow-empty"},
		} {
			cmd := isolatedGit(dir, args...)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("git sync commit: %s (%w)", string(out), err)
			}
		}
		return nil
	}
	if strings.HasPrefix(target, "https://") {
		req, err := http.NewRequest(http.MethodPut, target, bytes.NewReader(blob))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP PUT %s returned %d", target, resp.StatusCode)
		}
		return nil
	}
	dir := strings.TrimPrefix(target, "file://")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".vault.hpsync.tmp")
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "vault.hpsync"))
}

// Pull fetches sealed bytes from file://, git://, or https:// sync target.
func Pull(target string, bearerToken string) ([]byte, error) {
	if strings.HasPrefix(target, "hushporter-cloud://") {
		return nil, errors.New("managed cloud sync (hushporter-cloud://) is launching in Hushporter v2.0; use file://, git://, or https://")
	}
	if strings.HasPrefix(target, "http://") {
		return nil, errors.New("plaintext http:// sync target refused; use https://, file://, or git://")
	}
	if strings.HasPrefix(target, "git://") {
		dir := strings.TrimPrefix(target, "git://")
		if remOut, err := isolatedGit(dir, "remote").Output(); err == nil && len(bytes.TrimSpace(remOut)) > 0 {
			if out, err := isolatedGit(dir, "pull", "--ff-only").CombinedOutput(); err != nil {
				return nil, fmt.Errorf("git sync pull: %s (%w)", string(out), err)
			}
		}
		return os.ReadFile(filepath.Join(dir, "vault.hpsync"))
	}
	if strings.HasPrefix(target, "https://") {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("HTTP GET %s returned %d", target, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	}
	dir := strings.TrimPrefix(target, "file://")
	return os.ReadFile(filepath.Join(dir, "vault.hpsync"))
}
