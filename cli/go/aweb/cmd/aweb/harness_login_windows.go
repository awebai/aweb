//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

func ownProcessGroup(*exec.Cmd, bool) {}

// signalStarted ends the command: Windows has no signal to ask with.
func signalStarted(command *exec.Cmd, _ syscall.Signal) error { return command.Process.Kill() }

// startedGone is true once the command has been waited for: Windows gives
// it no group to ask after.
func startedGone(*exec.Cmd) bool { return true }
