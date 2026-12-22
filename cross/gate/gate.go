// Package gate is Hushporter's gate for Linux (and later Windows), built on
// the Stand-in Go swap point in ../protocol/impl-go. The Mac keeps its Swift
// gate. Status: skeleton. It reads a policy only from a file only root can
// change, asks a Vault for every value, and serves the HTTP binding on
// loopback. There is no vault yet (phase 1 of the plan: a vault unlocked by
// the user, the values never in a file), so the command refuses to start.
package gate

import (
	"errors"
	"net"
	"os"
	"path/filepath"

	"hushporter-cross/internal/rootonly"
	"standin-go/swappoint"
)

// Vault holds the values. It hands one over only to the swap point in this
// process, never to a file, an argument or the environment.
type Vault interface {
	swappoint.Values
}

// ReadPolicy reads the policy file, which must be one only root can change:
// the file and every directory above it owned by root and not writable by
// group or others. A policy the agent could write would let it name its own
// host for a key (Stand-in SPEC 7.7).
func ReadPolicy(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("the policy path must be absolute")
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, errors.New("cannot find the policy file")
	}
	if !rootonly.Check(path) || !rootonly.Check(real) {
		return nil, errors.New("the policy file, or a directory above it, can be changed by someone other than root")
	}
	return os.ReadFile(real)
}

// Start reads the policy, takes its values from v, and serves on ln until ln
// closes. It returns once the swap point refuses to start or ln closes.
func Start(policyPath string, v Vault, ln net.Listener) error {
	raw, err := ReadPolicy(policyPath)
	if err != nil {
		return err
	}
	cfg, err := swappoint.ParsePolicy(raw, v)
	if err != nil {
		return explainPolicyError(raw, err)
	}
	sp, err := swappoint.New(cfg)
	if err != nil {
		return err
	}
	defer sp.Close()
	return sp.Serve(ln)
}
