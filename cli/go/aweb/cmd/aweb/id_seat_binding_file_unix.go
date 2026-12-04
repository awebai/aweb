//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// readSeatBindingFileBytes reads a seat-binding public file under its policy
// (seat-binding r4 §3): a special file is never opened, so a FIFO cannot
// block the read, and the open itself is non-blocking should one replace the
// checked entry; opened without following a link, the opened file the same
// regular file as the checked entry, owned by the invoking operator and
// writable by no one else, and at most limit bytes, read as limit+1 so a
// longer file is refused rather than cut.
func readSeatBindingFileBytes(path string, limit int) ([]byte, error) {
	entry, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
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
	if !opened.Mode().IsRegular() || !os.SameFile(entry, opened) {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	stat, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("%s is not owned by the invoking operator", path)
	}
	if opened.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is writable by its group or others", path)
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return raw, nil
}
