//go:build unix

package standingwake

import (
	"fmt"
	"io/fs"
	"syscall"
)

// linkCount reports how many directory entries name info's file.
func linkCount(path string, info fs.FileInfo) (uint64, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%s: no link count in its file information", path)
	}
	return uint64(st.Nlink), nil
}
