//go:build windows

package standinghome

import (
	"os"

	"github.com/awebai/aw/aweb/awconfig"
	"golang.org/x/sys/windows"
)

// sharedLock is aw's file lock (cli/go/awconfig/lock_windows.go at
// 8a93651be7).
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
	handle := windows.Handle(f.Fd())
	var ol windows.Overlapped
	// Lock a single byte, as aw does.
	if err := windows.LockFileEx(handle, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		if err == windows.ERROR_LOCK_VIOLATION {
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
	handle := windows.Handle(l.f.Fd())
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(handle, 0, 1, 0, &ol)
	return l.f.Close()
}
