//go:build !linux && !darwin

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

// A system where this machine cannot see a command's end before it is
// collected gives it no group it could signal as its own: the command alone
// is ended there.

func ownProcessGroup(*exec.Cmd, bool) {}

func signalGroup(command *exec.Cmd, signal syscall.Signal) error {
	return signalCommand(command, signal)
}

func startedGone(*exec.Cmd) bool { return true }

func exitSeen(int) error { return errors.ErrUnsupported }
