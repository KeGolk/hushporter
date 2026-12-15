package harden

// Capable says whether hardening is in effect, from what actually happened at
// startup: Process returned no error and the process is no longer dumpable.
// The reason is for doctor when it is not.
func Capable(processErr error, dumpable bool) (bool, string) {
	switch {
	case processErr != nil:
		return false, processErr.Error()
	case dumpable:
		return false, "hardening did not take effect (the process is still dumpable)"
	default:
		return true, ""
	}
}
