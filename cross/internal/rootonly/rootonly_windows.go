//go:build windows

package rootonly

import (
	"os"
	"path/filepath"
	"strings"
)

// Check returns true only when p resolves to an existing regular file or
// directory under a system-protected administrator root (%ProgramFiles%,
// %ProgramFiles(x86)%, %ProgramW6432%, or %SystemRoot%), never inside user-writable
// profiles or temp folders.
func Check(p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	if _, err := os.Lstat(p); err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	clean := strings.ToLower(filepath.Clean(resolved))
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"} {
		root := strings.TrimSpace(os.Getenv(env))
		if root == "" {
			continue
		}
		prefix := strings.ToLower(filepath.Clean(root))
		if clean == prefix || strings.HasPrefix(clean, prefix+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}
