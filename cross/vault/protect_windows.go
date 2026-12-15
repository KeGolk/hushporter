//go:build windows

package vault

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() { binder = dpapi{} }

// dpapi wraps the device secret with CryptProtectData in user scope, with the
// vault's salt as entropy. The OS opens it only for this user on this machine
// (or a roaming profile with its master key).
type dpapi struct{}

func (dpapi) name() string { return "dpapi-user" }

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeOut(out *windows.DataBlob) []byte {
	if out.Data == nil {
		return nil
	}
	src := unsafe.Slice(out.Data, out.Size)
	res := append([]byte(nil), src...)
	clear(src)
	windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return res
}

func (dpapi) protect(secret, entropy []byte) ([]byte, error) {
	if len(secret) == 0 || len(entropy) == 0 {
		return nil, errors.New("nothing to protect")
	}
	desc, _ := windows.UTF16PtrFromString("Hushporter vault")
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob(secret), desc, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeOut(&out), nil
}

func (dpapi) unprotect(wrapped, entropy []byte) ([]byte, error) {
	if len(wrapped) == 0 || len(entropy) == 0 {
		return nil, errors.New("nothing to unprotect")
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(wrapped), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeOut(&out), nil
}
