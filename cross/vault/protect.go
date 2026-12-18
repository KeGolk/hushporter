package vault

// deviceBinder ties a vault to the OS account (DPAPI on Windows): it wraps a
// random device secret that is folded into the vault key, so a copy of the
// vault file is useless under another account or on another machine, even
// with the master password. Nil where the OS has no such store.
type deviceBinder interface {
	name() string
	protect(secret, entropy []byte) ([]byte, error)
	unprotect(blob, entropy []byte) ([]byte, error)
}

// binder is set by protect_windows.go; tests replace it.
var binder deviceBinder
