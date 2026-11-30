//go:build !unix && !windows

package standingwake

import (
	"fmt"
	"io/fs"
)

// linkCount is unavailable here, so Fence refuses rather than share a file.
func linkCount(path string, _ fs.FileInfo) (uint64, error) {
	return 0, fmt.Errorf("%s: this platform reports no link count", path)
}
