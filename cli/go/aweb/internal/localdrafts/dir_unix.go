//go:build unix

package localdrafts

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// Dir is the folder of the event streams' sockets: aweb/drafts under the
// user's runtime folder (XDG_RUNTIME_DIR, else /run/user/<uid>). It is made
// when it is not there. Every folder on the way belongs to this user and lets
// no other user in, or Dir refuses: nothing is listened on, and nothing sent,
// where another user could reach it.
func Dir() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base = filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
	}
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("%w: XDG_RUNTIME_DIR is not an absolute path", ErrUnsupported)
	}
	if _, err := os.Stat(base); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	dir := filepath.Join(base, "aweb", "drafts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, path := range []string{base, filepath.Join(base, "aweb"), dir} {
		if err := private(path); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// private says whether path is a folder of this user that no other user can enter.
func private(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(owner.Uid) != os.Getuid() {
		return fmt.Errorf("local drafts: %s is not a folder of this user", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("local drafts: %s is open to other users (mode %04o); it must be 0700", path, info.Mode().Perm())
	}
	return nil
}
