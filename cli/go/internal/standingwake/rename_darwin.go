//go:build darwin

package standingwake

import (
	"errors"

	"golang.org/x/sys/unix"
)

func platformNoReplaceRename(oldpath, newpath string) error {
	err := unix.RenamexNp(oldpath, newpath, unix.RENAME_EXCL)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) {
		return errNoReplaceUnsupported
	}
	return err
}
