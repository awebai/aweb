//go:build windows

package wake

import (
	"fmt"
	"os/exec"
)

// Windows gives a started command no process group of its own and no signal
// to ask with: the command alone is ended.

func managedProcessGroupsSupported() bool { return false }
func ProcessGroupGone(pgid int) (bool, error) {
	return false, fmt.Errorf("owned process-group confirmation unsupported")
}

func OwnProcessGroup(cmd *exec.Cmd)             {}
func TerminateProcess(cmd *exec.Cmd) error      { return cmd.Process.Kill() }
func TerminateProcessGroup(cmd *exec.Cmd) error { return cmd.Process.Kill() }
func KillProcessGroup(cmd *exec.Cmd)            { _ = cmd.Process.Kill() }
