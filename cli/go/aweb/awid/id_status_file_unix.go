//go:build !windows

package awid

import (
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// idStatusFileOwner is the OS user this process runs as.
var idStatusFileOwner = func() uint32 { return uint32(os.Geteuid()) }

var errIDStatusFileNotOwn = errors.New("not this user's private status cache")

// ownIDStatusDir holds unless dir is a directory, not a link to one, owned
// by this OS user and closed to every other (0700).
func ownIDStatusDir(dir string) error {
	entry, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := entry.Sys().(*syscall.Stat_t)
	if !entry.IsDir() || !ok || stat.Uid != idStatusFileOwner() || entry.Mode().Perm() != 0o700 {
		return errIDStatusFileNotOwn
	}
	return nil
}

// readIDStatusFile reads path in dir: a regular file, not a link, owned by
// this OS user and closed to every other (0600), in a directory that is.
func readIDStatusFile(dir, path string) ([]byte, error) {
	if err := ownIDStatusDir(dir); err != nil {
		return nil, err
	}
	entry, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := opened.Sys().(*syscall.Stat_t)
	if !opened.Mode().IsRegular() || !os.SameFile(entry, opened) || !ok || stat.Uid != idStatusFileOwner() || opened.Mode().Perm() != 0o600 {
		return nil, errIDStatusFileNotOwn
	}
	raw, err := io.ReadAll(io.LimitReader(file, idStatusFileLimit+1))
	if err != nil || len(raw) > idStatusFileLimit {
		return nil, errIDStatusFileNotOwn
	}
	return raw, nil
}

// writeIDStatusFile puts raw at path in dir by a rename within dir, making
// dir private when it is not there. It writes into no directory that is not
// this OS user's own and private.
func writeIDStatusFile(dir, path string, raw []byte) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := ownIDStatusDir(dir); err != nil {
		return err
	}
	return atomicfile.Write(path, raw, 0o600)
}

// removeIDStatusFile removes path from dir, when dir is this OS user's own
// and private.
func removeIDStatusFile(dir, path string) error {
	if err := ownIDStatusDir(dir); err != nil {
		return err
	}
	return os.Remove(path)
}
