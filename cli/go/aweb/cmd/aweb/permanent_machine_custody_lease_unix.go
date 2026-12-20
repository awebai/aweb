//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"golang.org/x/sys/unix"
)

const machineCustodyDrainLeaseFile = "machine-custody.drain"

// errMachineCustodyDrainHeld is a drain whose lease another live process
// holds: a change of the custody unit in progress.
var errMachineCustodyDrainHeld = errors.New("a change of the machine custody unit is in progress: rerun once it has finished")

// machineCustodyLease is the drain lease: an exclusive kernel lock held by
// the process that drains, from before it records its drain until after it
// clears it. The kernel drops a dead process's lock, so a free lease beside a
// recorded drain proves that drain's process is gone.
type machineCustodyLease struct {
	fd int
	// identity is the lease file's device and inode. A drain records it: a
	// free lock proves the recording process gone only on that same file.
	identity string
}

// takeMachineCustodyLease takes the lease without waiting. The descriptor is
// close-on-exec: a broker, companion or service manager the change starts
// never inherits it, and cannot hold the lease past the change.
func takeMachineCustodyLease(dir string) (*machineCustodyLease, error) {
	path := filepath.Join(dir, machineCustodyDrainLeaseFile)
	if err := pathpreflight.PreflightFile(path, "machine custody drain lease", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	unsafe := fmt.Errorf("the machine custody drain lease %s is not a private regular file of this user on the store's filesystem", path)
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(path, flags, 0)
	created := false
	if errors.Is(err, unix.ENOENT) {
		fd, err = unix.Open(path, flags|unix.O_CREAT|unix.O_EXCL, 0o600)
		created = err == nil
	}
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, unsafe
		}
		return nil, fmt.Errorf("open the machine custody drain lease %s: %w", path, err)
	}
	// A lease this process just created gets exactly 0600 whatever the umask;
	// one found already in place must be 0600 itself.
	if created {
		if err := unix.Fchmod(fd, 0o600); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	}
	var lease, store unix.Stat_t
	if err := unix.Fstat(fd, &lease); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if err := unix.Stat(dir, &store); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if lease.Mode&unix.S_IFMT != unix.S_IFREG || int(lease.Uid) != os.Getuid() || lease.Mode&0o7777 != 0o600 ||
		lease.Nlink != 1 || lease.Dev != store.Dev {
		_ = unix.Close(fd)
		return nil, unsafe
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errMachineCustodyDrainHeld
		}
		return nil, fmt.Errorf("lock the machine custody drain lease %s: %w", path, err)
	}
	return &machineCustodyLease{fd: fd, identity: fmt.Sprintf("%d:%d", uint64(lease.Dev), uint64(lease.Ino))}, nil
}

func (l *machineCustodyLease) release() {
	if l != nil && l.fd >= 0 {
		_ = unix.Close(l.fd)
		l.fd = -1
	}
}
