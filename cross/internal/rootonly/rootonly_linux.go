// Package rootonly says whether a path is one only root can change.
package rootonly

import (
	"os"
	"path/filepath"
	"syscall"
)

// Check says whether p and every directory above it belong to
// root and are not writable by group or others. A symlink is judged by its
// owner; its target is checked on its own.
func Check(p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	p = filepath.Clean(p)
	for {
		fi, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
		if fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		if p == "/" {
			return true
		}
		p = filepath.Dir(p)
	}
}
