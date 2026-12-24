//go:build !windows

package wake

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
)

func managedProcessGroupsSupported() bool { return true }

// ProcessGroupGone reports whether no process is left in the process group
// pgid. It sends no signal.
func ProcessGroupGone(pgid int) (bool, error) {
	if pgid <= 0 {
		return false, fmt.Errorf("invalid owned process group")
	}
	err := syscall.Kill(-pgid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("owned process group %d confirmation: %w", pgid, err)
	}
	return false, nil
}

// OwnProcessGroup has cmd start in a process group of its own, whose id is
// its PID.
func OwnProcessGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// TerminateProcess asks the started cmd alone to end.
func TerminateProcess(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }

// TerminateProcessGroup asks the process group cmd started to end: cmd and
// what it started.
func TerminateProcessGroup(cmd *exec.Cmd) error {
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
}

// KillProcessGroup ends the process group cmd started.
func KillProcessGroup(cmd *exec.Cmd) { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
