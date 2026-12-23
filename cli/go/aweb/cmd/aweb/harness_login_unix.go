//go:build !windows

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

// ownProcessGroup has command start in a process group of its own, whose id
// is its PID. A command under a pseudo-terminal already leads a session, and
// so a group, of its own.
func ownProcessGroup(command *exec.Cmd, terminal bool) {
	if !terminal {
		command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
}

// signalStarted signals the process group this machine started as command:
// the command and what it started, and nothing else.
func signalStarted(command *exec.Cmd, signal syscall.Signal) error {
	return syscall.Kill(-command.Process.Pid, signal)
}

// startedGone reports whether nothing is left of the process group this
// machine started as command.
func startedGone(command *exec.Cmd) bool {
	return errors.Is(syscall.Kill(-command.Process.Pid, 0), syscall.ESRCH)
}
