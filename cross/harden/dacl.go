package harden

// Process access rights (winnt.h), kept portable so the DACL the Windows build
// sets can be checked by tests on any OS.
const (
	accessTerminate    = 0x0001
	accessCreateThread = 0x0002
	accessVMOperation  = 0x0008
	accessVMRead       = 0x0010
	accessVMWrite      = 0x0020
	accessDupHandle    = 0x0040
	accessQueryLimited = 0x1000
	accessReadControl  = 0x00020000
	accessWriteDAC     = 0x00040000
	accessWriteOwner   = 0x00080000
	accessSynchronize  = 0x00100000
	accessAll          = 0x001FFFFF
)

// Trustees of the process DACL: the token user, OWNER RIGHTS and LocalSystem.
const (
	sidTokenUser   = "token-user"
	sidOwnerRights = "S-1-3-4"
	sidLocalSystem = "S-1-5-18"
)

type aceSpec struct {
	SID    string
	Rights uint32
}

// processACEs is the protected DACL Windows hardening sets on this process.
// The user may only end, wait on and name it. OWNER RIGHTS (S-1-3-4) replaces
// the rights an owner gets without any ACE (READ_CONTROL and WRITE_DAC), so a
// process of the same user cannot rewrite the DACL to grant itself VM_READ
// (RT-06). SYSTEM keeps full access.
func processACEs() []aceSpec {
	return []aceSpec{
		{SID: sidTokenUser, Rights: accessTerminate | accessQueryLimited | accessSynchronize},
		{SID: sidOwnerRights, Rights: accessSynchronize | accessQueryLimited},
		{SID: sidLocalSystem, Rights: accessAll},
	}
}
