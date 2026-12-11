//go:build !linux && !windows && !darwin

package harden

import "errors"

// Process: built for Linux, Windows, and macOS; elsewhere the gate refuses to start.
func Process() error { return errors.New("process hardening is not supported on this OS") }

// Dumpable is true where Process is not built.
func Dumpable() bool { return true }
