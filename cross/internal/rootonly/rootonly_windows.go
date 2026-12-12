//go:build windows

package rootonly

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32DLL = windows.NewLazySystemDLL("advapi32.dll")
	getAceProc  = advapi32DLL.NewProc("GetAce")
)

type aceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type accessAllowedAce struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

// Check returns true only when p is an absolute local path whose resolved target
// and every parent directory up to the volume root are owned by SYSTEM,
// BUILTIN\Administrators, or TrustedInstaller, with no write/modify/ownership ACE
// granted to any non-admin principal (`CRIT-03`; never trusts spoofable env vars).
func Check(p string) bool {
	if !filepath.IsAbs(p) || strings.HasPrefix(p, `\\`) {
		return false
	}
	if _, err := os.Lstat(p); err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil || !filepath.IsAbs(resolved) || strings.HasPrefix(resolved, `\\`) {
		return false
	}
	trusted := trustedAdminSIDs()
	if len(trusted) == 0 {
		return false
	}
	// Check both the original path (pre-symlink) and resolved target ancestry.
	for _, start := range []string{filepath.Clean(p), filepath.Clean(resolved)} {
		cur := start
		for {
			parent := filepath.Dir(cur)
			isRoot := parent == cur
			if !isNTFSAdminOnly(cur, trusted, isRoot) {
				return false
			}
			if isRoot {
				break
			}
			cur = parent
		}
	}
	return true
}

func trustedAdminSIDs() []*windows.SID {
	var out []*windows.SID
	for _, wk := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid,
		windows.WinBuiltinAdministratorsSid,
	} {
		if sid, err := windows.CreateWellKnownSid(wk); err == nil {
			out = append(out, sid)
		}
	}
	// NT SERVICE\TrustedInstaller (Windows system binaries and directories).
	if ti, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); err == nil {
		out = append(out, ti)
	}
	return out
}

func isTrustedSID(sid *windows.SID, trusted []*windows.SID) bool {
	if sid == nil {
		return false
	}
	for _, t := range trusted {
		if sid.Equals(t) {
			return true
		}
	}
	return false
}

func isNTFSAdminOnly(path string, trusted []*windows.SID, isVolumeRoot bool) bool {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || !isTrustedSID(owner, trusted) {
		return false
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return false
	}
	// Any permission that lets a non-admin modify, replace, delete, or change ACLs.
	// Stock Windows volume roots (C:\) grant Users/Authenticated Users FILE_APPEND_DATA (Create Folders)
	// without allowing deletion/replacement of existing admin-owned subdirectories like C:\Program Files.
	const fileDeleteChild uint32 = 0x00000040 // FILE_DELETE_CHILD (winnt.h)
	writeMask := uint32(windows.FILE_WRITE_DATA |
		windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES |
		fileDeleteChild |
		windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL)
	if !isVolumeRoot {
		writeMask |= windows.FILE_APPEND_DATA
	}

	const accessAllowedAceType = 0
	const inheritOnlyAce = 0x08

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var hdr *aceHeader
		r, _, _ := getAceProc.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&hdr)))
		if r == 0 || hdr == nil {
			return false
		}
		if hdr.AceType != accessAllowedAceType || (hdr.AceFlags&inheritOnlyAce) != 0 {
			continue
		}
		ace := (*accessAllowedAce)(unsafe.Pointer(hdr))
		if (ace.Mask & writeMask) == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !isTrustedSID(sid, trusted) {
			return false
		}
	}
	return true
}
