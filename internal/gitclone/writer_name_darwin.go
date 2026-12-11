package gitclone

import (
	"strings"

	"golang.org/x/sys/unix"
)

// gopsutil tries to expand long process names through argv. macOS may hide
// argv for another user's daemon even though its kernel name is available.
func kernelRulesOutGit(pid int32) bool {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil {
		return false
	}
	prefix := strings.ToLower(unix.ByteSliceToString(info.Proc.P_comm[:]))
	return len(prefix) >= 15 && !strings.HasPrefix(prefix, "git-")
}
