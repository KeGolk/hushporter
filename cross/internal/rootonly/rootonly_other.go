//go:build !linux && !windows && !darwin

// Package rootonly says whether a path is one only administrators can change.
package rootonly

// Check returns false on unsupported platforms.
func Check(string) bool { return false }
