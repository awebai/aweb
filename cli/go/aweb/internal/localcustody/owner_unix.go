//go:build !windows

package localcustody

import (
	"os"
	"syscall"
)

func checkOwner(_ string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return refusal("custody_owner_conflict", "Founder custody must belong to the current operating-system user.")
	}
	return nil
}
