package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// exitSeen returns once the process pid, a child of this one, has ended,
// and leaves it uncollected: its id, and its group's, stay its own until
// this process collects it.
func exitSeen(pid int) error {
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
