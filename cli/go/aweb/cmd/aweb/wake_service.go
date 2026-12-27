package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// newWakeServiceCommand is `aweb wake service`: the service that keeps
// `aweb wake run` running (docs/design/aweb-cli.md section 2.8).
func newWakeServiceCommand() *cobra.Command {
	service := &cobra.Command{Use: "service", Short: "The service that keeps the wake broker running"}
	service.AddCommand(
		&cobra.Command{
			Use:   "install",
			Short: "Install and start the wake service; aweb machine add does it for you",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return runWakeServiceInstall(cmd, hostWakeService, renewHostMachineTick)
			},
		},
		&cobra.Command{
			Use:   "status",
			Short: "Report whether the wake service is installed and running",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				service, err := bareWakeService()
				if err != nil {
					return err
				}
				status, err := service.Status(cmd.Context())
				if err != nil {
					return serviceRefusal(err)
				}
				return printOutput(cmd, status, func(any) string {
					switch {
					case !status.Installed:
						return "The wake service is not installed: install it with aweb wake service install.\n"
					case status.PID == 0:
						return fmt.Sprintf("The wake service is installed (%s) and not running.\n", status.Path)
					default:
						return fmt.Sprintf("The wake service is running (pid %d, %s).\n", status.PID, status.Path) + keyHolderLines(status.Broker.KeyHolder) + machineActsLines(status.Broker.MachineActs) + agentStatesLines(status.Broker.AgentStates)
					}
				})
			},
		},
		&cobra.Command{
			Use:   "remove",
			Short: "Stop and remove the wake service: mail no longer reaches an agent",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if err := outsideInstance(); err != nil {
					return err
				}
				if err := ownHome(); err != nil {
					return err
				}
				service, err := bareWakeService()
				if err != nil {
					return err
				}
				return runWakeServiceRemove(cmd, service, removeHostMachineTick)
			},
		},
	)
	return service
}

// wakeServiceInstallOutput is what installing the wake service did, and to the
// timer of the organisations' automations with it.
type wakeServiceInstallOutput struct {
	wakeServiceOutput
	TickRenewed bool `json:"tick_renewed"`
	// TickActive says whether the timer is on, as it was before; nil without one.
	TickActive *bool `json:"tick_active,omitempty"`
}

// runWakeServiceInstall installs and starts service, then, with tickRenew, has
// the timer of the organisations' automations run this version: an update of
// aweb runs this command, and the timer names the version that installed it
// (docs/design/aweb-cli.md section 2.8.2). A timer that cannot be renewed
// leaves the service installed; a warning says so, and what installs it again.
func runWakeServiceInstall(cmd *cobra.Command, service func() (wakeservice.Service, error), tickRenew func(context.Context) (machineTickRenewal, error)) error {
	started, err := startWakeService(cmd.Context(), service)
	if err != nil {
		return err
	}
	out := wakeServiceInstallOutput{wakeServiceOutput: started}
	renewal, err := tickRenew(cmd.Context())
	if err != nil {
		renewal.Failed = strings.TrimSuffix(err.Error(), ".")
	}
	out.TickRenewed, out.TickActive = renewal.Renewed, renewal.Active
	out.Warnings = append(out.Warnings, renewal.Warnings...)
	if note := endedOwnerNote(cmd.Context(), &awid.NetTXTResolver{}); note != "" {
		out.Warnings = append(out.Warnings, note)
	}
	if renewal.Failed != "" {
		out.Warnings = append(out.Warnings, tickNotRenewed(renewal))
	}
	return printOutput(cmd, out, func(any) string {
		text := out.lines()
		if !out.Started {
			text = "aweb already runs in the background on this machine, so mail reaches your agents.\n" + text
		}
		switch {
		case out.TickActive != nil && !*out.TickActive:
			text += "The timer of your organization's automations is off on this machine and stays off. To turn it on, run aweb machine add in your organization's directory.\n"
		case out.TickRenewed:
			text += "The organization's automations run with this version of aweb too.\n"
		}
		return text
	})
}

// tickNotRenewed says that the timer does not run this version, and the one
// command that mends it, in the directory it is run in.
func tickNotRenewed(renewal machineTickRenewal) string {
	where := "your organization's directory"
	if len(renewal.Organisations) > 0 {
		where = renewal.Organisations[0]
	}
	return fmt.Sprintf("The timer of your organization's automations on this machine was not moved to this version of aweb: %s. Run this in %s:\n\n  aweb machine add\n", renewal.Failed, where)
}

// renewHostMachineTick has this user's timer of organisation automations run
// this release, where an earlier one installed it.
func renewHostMachineTick(ctx context.Context) (machineTickRenewal, error) {
	framework, err := releaseFramework()
	if err != nil {
		return machineTickRenewal{}, err
	}
	return renewMachineTick(ctx, framework)
}

// wakeServiceOutput is what starting the wake service did.
type wakeServiceOutput struct {
	Started  bool     `json:"started"`
	Warnings []string `json:"warnings,omitempty"`
}

func (o wakeServiceOutput) lines() string {
	text := ""
	if o.Started {
		text = "aweb now runs in the background on this machine, so mail reaches your agents.\n"
	}
	for _, warning := range o.Warnings {
		text += "Warning: " + warning + "\n"
	}
	return text
}

// startWakeService installs and starts the selected service, unless it
// already runs.
func startWakeService(ctx context.Context, selected func() (wakeservice.Service, error)) (wakeServiceOutput, error) {
	service, err := selected()
	if err != nil {
		return wakeServiceOutput{}, err
	}
	started, warnings, err := service.Install(ctx)
	if err != nil {
		return wakeServiceOutput{}, serviceRefusal(err)
	}
	return wakeServiceOutput{Started: started, Warnings: warnings}, nil
}

// hostWakeService is the service of this release: this executable, the
// framework beside it and the node on PATH, pinned by the path that survives
// an upgrade of Node (pinnedHostNode).
func hostWakeService() (wakeservice.Service, error) {
	if err := outsideInstance(); err != nil {
		return wakeservice.Service{}, err
	}
	if os.Getenv(standingwake.EnvVar) != "" {
		return wakeservice.Service{}, refuse("wake_service_state_dir", "%s is set, and the wake service runs only the default store: unset it, then rerun", standingwake.EnvVar)
	}
	if err := ownHome(); err != nil {
		return wakeservice.Service{}, err
	}
	launcher, err := releaseLauncher()
	if err != nil {
		return wakeservice.Service{}, refuse(wake.CodeServicePath, "%v", err)
	}
	node, err := pinnedHostNode()
	var not *refusal
	if errors.As(err, &not) {
		return wakeservice.Service{}, err
	}
	if err != nil {
		return wakeservice.Service{}, refuse(wake.CodeServicePath, "%v", err)
	}
	executable := filepath.Join(filepath.Dir(filepath.Dir(launcher)), releaseExecutableName)
	return wakeServiceOf(executable, frameworkbundle.Framework{Binding: frameworkBinding(), Launcher: launcher, Node: node})
}

// wakeServiceOf is the service that runs executable's broker with
// framework, proved, over the default store, which it makes.
func wakeServiceOf(executable string, framework frameworkbundle.Framework) (wakeservice.Service, error) {
	proof, _, err := framework.Prove()
	if err != nil {
		// The Node.js is the machine's, not aweb's: installing aweb again
		// cannot fix it, and the interpreter's refusal says what does.
		var refused *frameworkbundle.Refusal
		if errors.As(err, &refused) && refused.Step == frameworkbundle.StepInterpreter {
			return wakeservice.Service{}, refuse(wake.CodeServicePath, "this aweb cannot run the wake service: %v", err)
		}
		detail := err.Error()
		if errors.As(err, &refused) {
			detail = refused.Detail
		}
		return wakeservice.Service{}, refuse(wake.CodeServicePath, "aweb's installed files did not pass their check (%s), so it cannot run in the background. Install aweb again, the way you installed it first.", detail)
	}
	service, err := bareWakeService()
	if err != nil {
		return wakeservice.Service{}, err
	}
	if _, err := wakeStore("", true); err != nil {
		return wakeservice.Service{}, err
	}
	// The unit carries the pinned node, not the path it resolves to today, so
	// an upgrade that moves the link keeps the service running (aweb-aeih).
	service.Program = []string{executable, "wake", "run", "--framework-bin", proof.Launcher, "--framework-node", framework.Node}
	companion := filepath.Join(proof.Root, "aweb-resident-custody")
	helper, err := os.Lstat(companion)
	if err == nil {
		if !helper.Mode().IsRegular() || helper.Mode().Perm()&0o100 == 0 {
			return wakeservice.Service{}, refuse(wake.CodeServicePath, "the resident custody companion is not an executable in the verified pair")
		}
		service.Custody = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return wakeservice.Service{}, err
	}
	return service, nil
}

// bareWakeService is the service to read or remove, which runs nothing.
func bareWakeService() (wakeservice.Service, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return wakeservice.Service{}, err
	}
	name := os.Getenv("USER")
	if current, err := user.Current(); err == nil {
		name = current.Username
	}
	// The harnesses a machine signs in for its owner, whose own commands
	// the service must find.
	harnesses := slices.Sorted(maps.Keys(harnessSignIns))
	return wakeservice.Service{
		Host:      wakeservice.Host{GOOS: runtime.GOOS, UID: os.Getuid(), User: name, Home: home, Systemd: wakeservice.SystemdRuns},
		Version:   version,
		Commit:    commit,
		Harnesses: harnesses,
		CustodyDrainRecorded: func(context.Context) (bool, error) {
			if os.Getenv(standingwake.EnvVar) != "" {
				return false, nil
			}
			store, err := wakeStore("", false)
			if err != nil || store == nil {
				return false, err
			}
			return machineCustodyDrainRecorded(store.Dir())
		},
		CustodyDrain: func(ctx context.Context, initialize, keepRuns bool, confirm func(bool) error) (func(bool) error, error) {
			if os.Getenv(standingwake.EnvVar) != "" {
				return nil, refuse("wake_service_state_dir", "the resident custody unit uses the machine's default wake store")
			}
			store, err := wakeStore("", false)
			if err != nil {
				return nil, err
			}
			if store == nil {
				return nil, refuse("permanent_custody_unavailable", "The machine's original custody store is unavailable.")
			}
			if keepRuns {
				// The unit changes, and nobody's run ends: whoever uses this
				// computer may do that, for the person who added it.
				owner, err := installedMachineOwner(ctx, &awid.NetTXTResolver{})
				if err != nil {
					return nil, err
				}
				return beginConfirmedMachineCustodyDrain(store.Dir(), initialize, true, owner.ID, owner.whileStanding, confirm)
			}
			actor, err := selectedMachineCustodyOwner(ctx)
			if err != nil {
				return nil, err
			}
			return beginConfirmedMachineCustodyDrain(store.Dir(), initialize, keepRuns, actor.ID, func(effect func() error) error {
				return personlocal.WithRetainedSelection(actor, effect)
			}, confirm)
		},
		Broker: func() (wakeservice.Daemon, error) {
			status, _, controlErr, err := wakeStatus("", "", "", func() time.Time { return time.Now().UTC() })
			if err != nil || controlErr != nil {
				// A broker that does not answer is not running.
				return wakeservice.Daemon{}, err
			}
			return wakeservice.Daemon{Running: status.DaemonRunning, PID: status.DaemonPID, Version: status.DaemonVersion, Commit: status.DaemonCommit, KeyHolder: status.KeyHolder, MachineActs: status.MachineActs, AgentStates: status.AgentStates}, nil
		},
	}, nil
}

// outsideInstance refuses an agent's shell: the service would record its
// PATH, and the service is the person's.
func outsideInstance() error {
	for _, name := range []string{"OATS_INSTANCE_HOME", "OATS_HOME"} {
		if os.Getenv(name) != "" {
			return refuse("wake_service_inside_instance", "This must be run in a terminal of your own, not inside an agent session (%s is set). Open a terminal and run the same command there.", name)
		}
	}
	return nil
}

// codeWakeServiceHome refuses a HOME that is not the person's own.
const codeWakeServiceHome = "wake_service_home"

// ownHome refuses another HOME: launchd and systemd know the service by the
// person, so one written there would take the place of the person's own.
func ownHome() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	current, err := user.Current()
	if err != nil {
		return refuse(codeWakeServiceHome, "this machine has one wake service for each person, and it does not know who you are: %v", err)
	}
	if canonicalOrSame(home) != canonicalOrSame(current.HomeDir) {
		return refuse(codeWakeServiceHome, "HOME is %s, not your own %s, and this machine has one wake service for each person: run this under your own HOME", home, current.HomeDir)
	}
	return nil
}

func canonicalOrSame(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

// serviceRefusal is err with the exit status its code has: a step that ran
// and failed is 1, and a refusal before any is 2.
func serviceRefusal(err error) error {
	var typed *wakeservice.Error
	if !errors.As(err, &typed) {
		return err
	}
	exit := 2
	if typed.Code == wakeservice.CodeManager || typed.Code == wakeservice.CodeNotRunning {
		exit = 1
	}
	return &refusal{code: typed.Code, message: typed.Message, exit: exit}
}

// keyHolderLines is what the running service's key holder reports, for a
// person: the teams it holds and where, or why none, and its last error.
func keyHolderLines(holder *wake.KeyHolderStatus) string {
	if holder == nil {
		return "Its key holder has reported nothing: this broker predates the report, or the holder has not started.\n"
	}
	var lines strings.Builder
	if len(holder.Teams) == 0 {
		fmt.Fprintf(&lines, "Its key holder holds no team's key: %s.\n", holder.None)
	}
	for _, team := range holder.Teams {
		fmt.Fprintf(&lines, "Its key holder holds %s, read at %s.\n", team.TeamID, team.Registry)
	}
	if holder.LastError != "" {
		fmt.Fprintf(&lines, "Its key holder's last error, at %s: %s\n", holder.LastErrorAt.Format(time.RFC3339), holder.LastError)
	}
	return lines.String()
}

// removeHostMachineTick removes this user's timer of organisation automations
// when no organisation's directory is registered with it.
func removeHostMachineTick(ctx context.Context) (bool, error) {
	framework, err := releaseFramework()
	if err != nil {
		return false, refuse(codeFrameworkRefused, "%v", err)
	}
	return removeIdleMachineTick(ctx, framework)
}

// wakeServiceRemoveOutput is what removing the wake service did, and the
// timer of the organisations' automations with it.
type wakeServiceRemoveOutput struct {
	Removed     bool     `json:"removed"`
	TickRemoved bool     `json:"tick_removed"`
	Warnings    []string `json:"warnings,omitempty"`
}

// runWakeServiceRemove removes service, then, with tickRemove, the timer of
// the organisations' automations once it runs none (docs/design/aweb-cli.md
// section 2.8.2). A host whose framework cannot run has no timer to ask about:
// the service is removed and a warning says the timer was not checked.
func runWakeServiceRemove(cmd *cobra.Command, service wakeservice.Service, tickRemove func(context.Context) (bool, error)) error {
	removed, err := service.Remove(cmd.Context())
	if err != nil {
		return serviceRefusal(err)
	}
	out := wakeServiceRemoveOutput{Removed: removed}
	said := "There is no wake service to remove.\n"
	if removed {
		said = "The wake service is removed.\n"
	}
	out.TickRemoved, err = tickRemove(cmd.Context())
	if frameworkUnavailable(err) {
		out.Warnings, err = []string{"the timer of the organization's automations was not checked: " + err.(*refusal).message}, nil
	}
	if err != nil {
		if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
			fmt.Fprint(cmd.OutOrStdout(), said)
		}
		return err
	}
	return printOutput(cmd, out, func(any) string {
		if out.TickRemoved {
			said += "The timer that ran the organization's automations is removed: no organization's directory was registered with it.\n"
		}
		for _, warning := range out.Warnings {
			said += "Warning: " + warning + ".\n"
		}
		return said
	})
}
