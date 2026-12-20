//go:build unix

package standingwake

import (
	"errors"
	"os"
	"syscall"
)

// openLockDir opens path as a directory without following a link: a link or
// a non-directory there now is reported as replaced.
func openLockDir(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return nil, errLockReplaced
	}
	return f, err
}
