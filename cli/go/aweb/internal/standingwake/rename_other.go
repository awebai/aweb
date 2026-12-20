//go:build !linux && !darwin && !windows

package standingwake

func platformNoReplaceRename(oldpath, newpath string) error {
	return errNoReplaceUnsupported
}
