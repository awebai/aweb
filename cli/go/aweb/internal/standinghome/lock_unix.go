//go:build !windows

package standinghome

import (
	"os"
	"syscall"

	"github.com/awebai/aw/aweb/awconfig"
)

// sharedLock is aw's file lock (cli/go/awconfig/lock_unix.go at 8a93651be7).
type sharedLock struct {
	f *os.File
}

// tryLockExistingShared is aw's lockFile with nonBlocking, without create
// and shared: it takes an existing file's lock alongside other shared
// holders and never alongside an exclusive one, without waiting, and never
// creates the file or its directory. aw has the exclusive form,
// awconfig.TryLockExistingExclusive, but not this one.
func tryLockExistingShared(lockPath string) (*sharedLock, error) {
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
			return nil, awconfig.ErrLockUnavailable
		}
		return nil, err
	}
	return &sharedLock{f: f}, nil
}

func (l *sharedLock) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	return l.f.Close()
}
