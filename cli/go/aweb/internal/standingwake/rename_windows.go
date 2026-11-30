//go:build windows

package standingwake

import (
	"golang.org/x/sys/windows"
)

// MoveFileEx without MOVEFILE_REPLACE_EXISTING refuses an existing
// destination with ERROR_ALREADY_EXISTS, which satisfies fs.ErrExist.
func platformNoReplaceRename(oldpath, newpath string) error {
	from, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, 0)
}
