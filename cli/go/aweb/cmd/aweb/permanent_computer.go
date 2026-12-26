//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// computerForPermanentAgents refuses a computer on which a permanent agent of
// the person in use could not start by a spawn with the words args: it is not
// theirs, it cannot run the agent's program, or aweb's background service,
// which holds the agent's identity while it runs, does not run.
func computerForPermanentAgents(ctx context.Context, resolver awid.TXTResolver, args []string) error {
	root, err := machineHomePath()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
		return refuse("machine_not_added", "This computer isn't set up for agents yet. Run aweb machine add first, then this command again.")
	}
	selected, err := personlocal.Selected()
	if err != nil {
		return err
	}
	if err := checkOwnersMachine(ctx, selected, resolver); err != nil {
		return err
	}
	if err := programForPermanentAgents(ctx, args); err != nil {
		return err
	}
	return backgroundServiceRuns(ctx)
}

// programForPermanentAgents refuses the start that args, the words of a spawn
// of a permanent agent, ask for when this computer cannot run its program: it
// is not here, or it is too old. The framework says which, and makes nothing.
func programForPermanentAgents(ctx context.Context, args []string) error {
	framework, err := foregroundFramework()
	if err != nil {
		return refuse(codeFrameworkRefused, "%v", err)
	}
	stdout, stderr, exit, err := captureFramework(ctx, framework, "", nil, append([]string{"permanent-spawn-program"}, args...)...)
	if err != nil || exit != 0 {
		return refuse(codeFrameworkRefused, "the framework could not look for the agent's program (exit %d): %v %s", exit, err, strings.TrimSpace(string(stderr)))
	}
	var answer struct {
		Problem *struct {
			Message string `json:"message"`
		} `json:"problem"`
	}
	if err := json.Unmarshal(stdout, &answer); err != nil {
		return refuse(codeFrameworkRefused, "the framework's answer about the agent's program is malformed")
	}
	if answer.Problem == nil {
		return nil
	}
	return refuse("permanent_agent_program", "%s.", strings.TrimSuffix(answer.Problem.Message, "."))
}

// backgroundServiceRuns refuses, in a person's words, a computer whose service
// manager does not run the background service of this aweb.
func backgroundServiceRuns(ctx context.Context) error {
	service, err := bareWakeService()
	if err != nil {
		return err
	}
	status, err := service.Status(ctx)
	if err != nil {
		return serviceForPermanentAgents(status, err, nil)
	}
	self, err := processExecutable(os.Getpid())
	if err != nil {
		return err
	}
	return serviceForPermanentAgents(status, nil, func(pid int) error { return service.VerifyManagedPID(ctx, pid, self) })
}

// serviceForPermanentAgents is why the service that status describes cannot
// hold a permanent agent's identity, or nil. unread is why status could not be
// told; verify is whether the process pid is this aweb's service, as the start
// itself asks it.
func serviceForPermanentAgents(status wakeservice.Status, unread error, verify func(pid int) error) error {
	const code = "background_service_unavailable"
	// The process that the service names itself: a shell without the settings
	// of the person's session gets no PID from systemd for one that runs.
	pid := status.PID
	if status.Broker.Running {
		pid = status.Broker.PID
	}
	switch {
	case unread != nil:
		return refuse(code, "aweb can't tell whether its background service runs on this computer, and a permanent agent needs it. aweb wake service status says more.")
	case !status.Installed:
		return refuse(code, "aweb's background service isn't installed on this computer, and a permanent agent needs it. Run aweb machine add, then this command again.")
	case pid == 0:
		return refuse(code, "aweb's background service is installed on this computer and isn't running, and a permanent agent needs it. Run aweb wake service install to start it, then this command again.")
	case verify(pid) != nil:
		return refuse(code, "aweb's background service on this computer isn't the one of this aweb, and a permanent agent needs that one. Run aweb wake service install, then this command again.")
	}
	return nil
}
