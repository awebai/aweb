package main

import (
	"bytes"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func permanentForegroundPeer(fd int) (int, error) {
	return unix.GetsockoptInt(fd, 0, unix.LOCAL_PEERPID)
}

func permanentForegroundParent(pid int) (int, error) {
	process, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	return int(process.Eproc.Ppid), nil
}

func permanentForegroundExecutable(pid int) (string, error) {
	// KERN_PROCARGS2 starts with the argument count and the kernel's
	// executable path, before the separate argv[0].
	info, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	if len(info) > 4 {
		if path, _, found := bytes.Cut(info[4:], []byte{0}); found && len(path) > 0 {
			return filepath.EvalSymlinks(string(path))
		}
	}
	return "", fmt.Errorf("could not identify the permanent owner process")
}
