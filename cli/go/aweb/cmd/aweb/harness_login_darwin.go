package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// exitSeen returns once the process pid, a child of this one, has ended,
// and leaves it uncollected: its id, and its group's, stay its own until
// this process collects it. macOS has no waitid in x/sys; its kernel queue
// tells of the exit and collects nothing.
func exitSeen(pid int) error {
	queue, err := unix.Kqueue()
	if err != nil {
		return err
	}
	defer unix.Close(queue)
	var exit unix.Kevent_t
	unix.SetKevent(&exit, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	exit.Fflags = unix.NOTE_EXIT
	events := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(queue, []unix.Kevent_t{exit}, events, nil)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err == nil && n > 0 && events[0].Flags&unix.EV_ERROR != 0:
			err = unix.Errno(events[0].Data)
		}
		// No such process: it has ended already. It is still there to be
		// collected, since nothing but this process collects it.
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return err
	}
}
