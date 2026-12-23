//go:build linux || darwin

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

// signalGroup signals the process group this machine started as command:
// the command and what it started. It is only for harnessLogin.signal,
// which sends it while the command has not been collected, so that the
// group's id is still this machine's.
func signalGroup(command *exec.Cmd, signal syscall.Signal) error {
	return syscall.Kill(-command.Process.Pid, signal)
}

// startedGone reports whether no process has the id of the process group
// this machine started as command. It sends no signal. Once the command is
// collected that id is no longer this machine's: a group that took it up
// since would read as not gone, which costs the caller its bounded wait
// and nothing else.
func startedGone(command *exec.Cmd) bool {
	return errors.Is(syscall.Kill(-command.Process.Pid, 0), syscall.ESRCH)
}
