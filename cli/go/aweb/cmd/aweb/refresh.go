package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const codeRefreshSelfRefused = "refresh_self_refused"
const codeRefreshStartFailed = "refresh_start_failed"

// refreshPostStartSettle is how long refresh waits after starting the agent
// before checking liveness via `status --json`. Tests may set it to 0.
var refreshPostStartSettle = time.Second

type frameworkEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *frameworkError `json:"error"`
}

type frameworkError struct {
	Code    string          `json:"code"`
	Message string          `json:"message"`
	Details json.RawMessage `json:"details,omitempty"`
}

func (e *frameworkError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Message
}

type upgradePlanResult struct {
	Action       string               `json:"action"`
	Instance     string               `json:"instance"`
	Home         string               `json:"home"`
	Members      bool                 `json:"members"`
	PlanRevision string               `json:"planRevision"`
	Modules      []upgradeModuleEntry `json:"modules"`
	Added        []upgradeAddedEntry  `json:"added"`
	Removed      []upgradeRemovedItem `json:"removed"`
	Kept         []upgradeKeptEntry   `json:"kept"`
	Soul         *upgradeSoulPlan     `json:"soul"`
	// TopLevelThreads is the home's record of feature top-level-threads that
	// the upgrade writes, when it is not what the soul says.
	TopLevelThreads *upgradeThreadsPlan `json:"topLevelThreads"`
	// ThreadStays is the same for the home's record of feature thread-stays.
	ThreadStays *upgradeThreadsPlan `json:"threadStays"`
	// TeamTopLevelThreads is the home's record of the souls of its team that
	// hold top-level threads (teamTopLevelThreads), when the upgrade writes
	// another one.
	TeamTopLevelThreads *upgradeTeamThreadsPlan `json:"teamTopLevelThreads"`
	// MemberDrift names the member capabilities that stay old after this plan.
	MemberDrift []struct {
		Module string `json:"module"`
	} `json:"memberDrift"`
}

// upgradeKeptEntry is a module that the plan leaves as it is. NeedsRespawn marks a
// package module that has a newer version and cannot move in place (for example it
// declares no upgrade hook): the refresh applies the rest, and names this one.
type upgradeKeptEntry struct {
	Capability   string `json:"capability"`
	Reason       string `json:"reason"`
	NeedsRespawn bool   `json:"needsRespawn"`
}

type upgradeModuleEntry struct {
	Capability string `json:"capability"`
	From       struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	} `json:"from"`
	To struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	} `json:"to"`
	Provider struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
		Remedy   string `json:"remedy"`
	} `json:"provider"`
	// Settings are the module's settings that the move changes, each from → to:
	// aweb.messaging's move names the agent's client and its digest here, which
	// a refresh moves to the running build's client.
	Settings map[string]upgradeSettingChange `json:"settings,omitempty"`
}

type upgradeSettingChange struct {
	From json.RawMessage `json:"from"`
	To   json.RawMessage `json:"to"`
}

// settingText is one setting's value as a plan prints it: a digest by its first
// 12 digits, a path or other text as it is, and anything else as JSON.
func settingText(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if len(text) == 64 && strings.Trim(text, "0123456789abcdef") == "" {
			return text[:12]
		}
		return text
	}
	if len(raw) == 0 || string(raw) == "null" {
		return "none"
	}
	return string(raw)
}

// upgradeApplyRefusal is what the kernel says of an apply that a module's
// upgrade hook refused: which module, in which phase, and whether the move was
// rolled back whole.
type upgradeApplyRefusal struct {
	Capability string `json:"capability"`
	Phase      string `json:"phase"`
	RolledBack bool   `json:"rolledBack"`
}

// rolledBackByCheck says which module's apply check failed, and what the kernel
// said, when the kernel rolled the whole move back for it: the home is as it
// was, so a new plan can keep that module and move the rest.
func rolledBackByCheck(err error) (capability, said string, ok bool) {
	var fwErr *frameworkError
	if !errors.As(err, &fwErr) || fwErr.Code != "E_UPGRADE_REFUSED" || len(fwErr.Details) == 0 {
		return "", "", false
	}
	var d upgradeApplyRefusal
	if json.Unmarshal(fwErr.Details, &d) != nil || !d.RolledBack || d.Phase != "apply" || d.Capability == "" {
		return "", "", false
	}
	return d.Capability, fwErr.Message, true
}

// keptEntry is the plan's kept entry for capability, when the plan keeps it.
func (p *upgradePlanResult) keptEntry(capability string) (upgradeKeptEntry, bool) {
	for _, k := range p.Kept {
		if k.Capability == capability && k.NeedsRespawn {
			return k, true
		}
	}
	return upgradeKeptEntry{}, false
}

// stayedOld names the capabilities whose rules stay old after the plan, and why,
// as the framework's live renewal says it (instance-upgrade.mjs oldMembers); ""
// when there is none.
func (p *upgradePlanResult) stayedOld() string {
	if len(p.MemberDrift) == 0 {
		return ""
	}
	names := make([]string, len(p.MemberDrift))
	for i, m := range p.MemberDrift {
		names[i] = m.Module
	}
	line := strings.Join(names, ", ") + " stayed old"
	for _, k := range p.Kept {
		if k.Capability == names[0] && k.Reason != "" {
			line += ": " + k.Reason
		}
	}
	return line
}

// refusals lists, one per line, the moving modules whose provider refuses the move.
// The apply refuses the whole plan for any of them, so the refresh must refuse first,
// before it stops the agent.
func (p *upgradePlanResult) refusals() string {
	if p == nil {
		return ""
	}
	var lines []string
	for _, m := range p.Modules {
		if m.Provider.Decision != "refuse" {
			continue
		}
		line := m.Capability + ": " + m.Provider.Reason
		if m.Provider.Remedy != "" {
			line += "; " + m.Provider.Remedy
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

type upgradeAddedEntry struct {
	Capability string `json:"capability"`
	To         struct {
		RepoKey string `json:"repoKey"`
		Commit  string `json:"commit"`
	} `json:"to"`
}

type upgradeRemovedItem struct {
	Capability string `json:"capability"`
	From       struct {
		RepoKey string `json:"repoKey"`
		Commit  string `json:"commit"`
	} `json:"from"`
}

type upgradeSoulPlan struct {
	Name    string `json:"name"`
	RepoKey string `json:"repoKey"`
	Moved   bool   `json:"moved"`
	From    struct {
		Commit string `json:"commit"`
	} `json:"from"`
	To struct {
		Commit string `json:"commit"`
	} `json:"to"`
}

// upgradeThreadsPlan moves the record from what the home holds (nil: no
// record) to what its soul says.
type upgradeThreadsPlan struct {
	From *bool `json:"from"`
	To   *bool `json:"to"`
}

// upgradeTeamThreadsPlan moves the record of the team's souls that hold
// top-level threads from what the home holds (nil: no record) to what the
// organisation's file says now.
type upgradeTeamThreadsPlan struct {
	From []string `json:"from"`
	To   []string `json:"to"`
}

func (p *upgradePlanResult) hasChanges() bool {
	if p == nil {
		return false
	}
	return len(p.Modules) > 0 || len(p.Added) > 0 || len(p.Removed) > 0 || (p.Soul != nil && p.Soul.Moved) || p.TopLevelThreads != nil || p.ThreadStays != nil || p.TeamTopLevelThreads != nil
}

type refreshStep struct {
	Step   string `json:"step"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type refreshPlanOutput struct {
	Agent          string          `json:"agent"`
	AlreadyCurrent bool            `json:"already_current"`
	Plan           json.RawMessage `json:"plan"`
}

type refreshApplyOutput struct {
	Agent        string          `json:"agent"`
	Status       string          `json:"status"`
	Stopped      bool            `json:"stopped"`
	Upgraded     bool            `json:"upgraded"`
	Started      bool            `json:"started"`
	Conversation string          `json:"conversation,omitempty"`
	Steps        []refreshStep   `json:"steps"`
	Plan         json.RawMessage `json:"plan,omitempty"`
	Receipt      json.RawMessage `json:"receipt,omitempty"`
}

type statusInstanceRow struct {
	Instance string `json:"instance"`
	Running  *bool  `json:"running"`
}

type statusResult struct {
	Instances []statusInstanceRow `json:"instances"`
	Agents    []struct {
		Instances []statusInstanceRow `json:"instances"`
	} `json:"agents"`
}

func newRefreshCommand() *cobra.Command {
	var planOnly, fresh bool
	var running runningRefresh
	var dir, home string
	cmd := &cobra.Command{
		Use:   "refresh <agent>",
		Short: "Refresh an agent's soul body, member capabilities, and skills",
		Long:  refreshLong,
		Args: func(_ *cobra.Command, args []string) error {
			if running.live || running.whenQuiet || running.all {
				return running.checkArgs(args, planOnly || fresh, home != "")
			}
			if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
				return usage("usage: aweb refresh <agent> [--plan] [--fresh] [--home <abs>] [--dir <d>] [--json]")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			jsonOutput, _ := cmd.Flags().GetBool("json")
			if running.live || running.whenQuiet {
				running.dir, running.home, running.jsonOutput = dir, home, jsonOutput
				return runRunningRefresh(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args, running)
			}
			return runRefresh(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], refreshOptions{
				planOnly:   planOnly,
				fresh:      fresh,
				dir:        dir,
				home:       home,
				jsonOutput: jsonOutput,
			})
		},
	}
	cmd.Flags().BoolVar(&planOnly, "plan", false, "Print the upgrade plan without changing the agent")
	cmd.Flags().BoolVar(&fresh, "fresh", false, "Start with an empty conversation instead of continuing the last conversation")
	cmd.Flags().BoolVar(&running.live, "live", false, "Give a running agent its new rules without a stop: it is told at its next turn")
	cmd.Flags().BoolVar(&running.whenQuiet, "when-quiet", false, "Restart a running agent, with its conversation, when it needs a restart and is quiet")
	cmd.Flags().BoolVar(&running.all, "all", false, "With --live or --when-quiet: every running agent of the deployment")
	cmd.Flags().StringVar(&dir, "dir", "", "Deployment directory")
	cmd.Flags().StringVar(&home, "home", "", "Absolute instance home")
	return cmd
}

type refreshOptions struct {
	planOnly   bool
	fresh      bool
	dir        string
	home       string
	jsonOutput bool
	// quiet, when set, is the restart of an agent that is due for one
	// (refresh_running.go).
	quiet *restRow
}

func runRefresh(ctx context.Context, out, errOut io.Writer, agent string, opts refreshOptions) error {
	if caller := strings.TrimSpace(os.Getenv("OATS_INSTANCE")); caller != "" && caller == agent {
		return refuse(codeRefreshSelfRefused, "cannot refresh %s from inside its own turn", agent)
	}
	fw, err := provenFramework(ctx)
	if err != nil {
		return err
	}
	done, err := refreshAgent(ctx, fw, out, errOut, agent, opts)
	if err != nil || done == nil {
		return err
	}
	if opts.jsonOutput {
		if err := json.NewEncoder(out).Encode(done); err != nil {
			return err
		}
	}
	if done.Status == refreshBehind {
		return &retainedResult{exit: exitRefreshFailed, message: done.Status}
	}
	return nil
}

// refreshBehind is the status of an agent whose rules stay old after the
// refresh, whatever else moved: the command then exits 1, as --live does for it.
const refreshBehind = "behind"

// frameworkRunner runs the build's framework, which was proven once.
type frameworkRunner struct {
	// json gives the result of a command's envelope, raw a whole document.
	json, raw func(args ...string) (json.RawMessage, error)
}

func provenFramework(ctx context.Context) (frameworkRunner, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return frameworkRunner{}, refuse(codeFrameworkRefused, "%v", err)
	}
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return frameworkRunner{}, refuse(codeFrameworkRefused, "%v", err)
	}
	return frameworkRunner{
		json: func(args ...string) (json.RawMessage, error) {
			return runFrameworkJSON(ctx, interpreter.Path, proof.Launcher, args)
		},
		raw: func(args ...string) (json.RawMessage, error) {
			return runFrameworkRawJSON(ctx, interpreter.Path, proof.Launcher, args)
		},
	}, nil
}

// refreshAgent refreshes one agent, or prints its plan (opts.planOnly, and then
// it gives no output document).
func refreshAgent(ctx context.Context, fw frameworkRunner, out, errOut io.Writer, agent string, opts refreshOptions) (*refreshApplyOutput, error) {
	runFW, runFWRaw := fw.json, fw.raw
	scopeArgs := func() []string {
		var extra []string
		if opts.home != "" {
			extra = append(extra, "--home", opts.home)
		}
		if opts.dir != "" {
			extra = append(extra, "--dir", opts.dir)
		}
		return extra
	}
	planArgs := func() []string {
		return append([]string{"instance", "upgrade", agent, "--members", "--plan", "--json"}, scopeArgs()...)
	}
	applyArgs := func(rev, key string) []string {
		return append([]string{"instance", "upgrade", agent, "--members", "--plan-revision", rev, "--idempotency-key", key, "--json"}, scopeArgs()...)
	}
	stopArgs := func() []string {
		return append([]string{"stop", agent, "--no-recursive", "--json"}, scopeArgs()...)
	}
	startArgs := func(cont bool) []string {
		base := []string{"start", agent}
		if cont {
			base = append(base, "--continue")
			if opts.quiet != nil && !opts.quiet.Turn {
				base = append(base, "--no-turn")
			}
		}
		base = append(base, "--json")
		return append(base, scopeArgs()...)
	}
	statusArgs := func() []string {
		args := []string{"status", "--json"}
		if opts.dir != "" {
			args = append(args, "--dir", opts.dir)
		}
		return args
	}

	if opts.planOnly {
		rawPlan, err := runFW(planArgs()...)
		if err != nil {
			var fwErr *frameworkError
			if errors.As(err, &fwErr) {
				if fwErr.Code == "E_SESSION_RUNNING" {
					return nil, refuse(fwErr.Code, "%s is running; stop it first, or run without --plan", agent)
				}
				return nil, refuse(fwErr.Code, "%s", fwErr.Message)
			}
			return nil, err
		}
		var plan upgradePlanResult
		if err := json.Unmarshal(rawPlan, &plan); err != nil {
			return nil, fmt.Errorf("parse upgrade plan: %w", err)
		}
		if refused := plan.refusals(); refused != "" {
			return nil, refuse("E_UPGRADE_REFUSED", "%s", refused)
		}
		if opts.jsonOutput {
			return nil, json.NewEncoder(out).Encode(refreshPlanOutput{
				Agent:          agent,
				AlreadyCurrent: !plan.hasChanges() && plan.stayedOld() == "",
				Plan:           rawPlan,
			})
		}
		writeRefreshPlanText(out, agent, &plan)
		return nil, nil
	}

	var steps []refreshStep
	// A quiet restart that was killed after its stop: the agent is stopped already.
	stopped := opts.quiet != nil && opts.quiet.Stopped
	upgraded := false
	started := false
	conversation := ""

	recordStep := func(step, status, detail string) {
		steps = append(steps, refreshStep{Step: step, Status: status, Detail: detail})
		if !opts.jsonOutput {
			if detail != "" {
				fmt.Fprintf(out, "%s %s: %s (%s)\n", step, agent, status, detail)
			} else {
				fmt.Fprintf(out, "%s %s: %s\n", step, agent, status)
			}
		}
	}

	verifyAliveAfterStart := func() error {
		settle := refreshPostStartSettle
		if opts.quiet != nil {
			settle = quietStartSettle
		}
		if settle > 0 {
			select {
			case <-time.After(settle):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		alive, err := isAgentConfirmedRunning(runFWRaw, statusArgs(), agent)
		if err != nil {
			recordStep("start", "failed", fmt.Sprintf("could not verify session is running: %v", err))
			return refuse(codeRefreshStartFailed, "%s started but liveness could not be verified: %v", agent, err)
		}
		if !alive {
			recordStep("start", "failed", "harness is not running after start")
			return refuse(codeRefreshStartFailed, "%s failed to stay running after start (harness exited)", agent)
		}
		return nil
	}

	restartIfStopped := func() error {
		if !stopped {
			return nil
		}
		if opts.quiet != nil {
			opts.quiet.down = true
			if err := continueAgent(ctx, func() error { _, err := runFW(startArgs(true)...); return err }); err != nil {
				recordStep("start", "failed", err.Error())
				return refuse(codeRefreshContinueFailed, "%s is stopped: it could not start again with its conversation (%v), and it is never started with an empty one", agent, err)
			}
			if err := verifyAliveAfterStart(); err != nil {
				return err
			}
			opts.quiet.down = false
			started, conversation = true, "continued"
			recordStep("start", "started", "continued conversation; keeps name, identity, home and threads")
			return nil
		}
		if !opts.fresh {
			if _, contErr := runFW(startArgs(true)...); contErr == nil {
				if err := verifyAliveAfterStart(); err != nil {
					return err
				}
				started = true
				conversation = "continued"
				recordStep("start", "started", "continued conversation; keeps name, identity, home and threads")
				return nil
			} else {
				recordStep("continue", "fallback", fmt.Sprintf("%s; starting fresh", contErr))
			}
		}
		if _, startErr := runFW(startArgs(false)...); startErr != nil {
			return startErr
		}
		if err := verifyAliveAfterStart(); err != nil {
			return err
		}
		started = true
		conversation = "empty"
		if opts.fresh {
			recordStep("start", "started", "empty conversation (--fresh); keeps name, identity, home and threads")
		} else {
			recordStep("start", "started", "empty conversation (fallback); keeps name, identity, home and threads")
		}
		return nil
	}

	// moves: the plan brings files, so the restart brings more than the program.
	stopAgent := func(moves bool) error {
		if opts.quiet != nil {
			row, err := holdForRestart(runFW, agent, scopeArgs())
			if err != nil {
				return err
			}
			if !moves && !row.Program {
				releaseHold(runFW, agent, scopeArgs())
				return refuse(codeRefreshNothingMoves, "a restart does not bring what is old of it (%s): only a new agent gets it", strings.Join(row.Reasons, ", "))
			}
		}
		if _, stopErr := runFW(stopArgs()...); stopErr != nil {
			if opts.quiet != nil {
				releaseHold(runFW, agent, scopeArgs())
			}
			var stopFWErr *frameworkError
			if errors.As(stopErr, &stopFWErr) {
				if opts.quiet != nil && slices.Contains(frameworkBusy, stopFWErr.Code) {
					return &notDueError{reason: "another command works on it now", needs: true}
				}
				return refuse(stopFWErr.Code, "%s", stopFWErr.Message)
			}
			return stopErr
		}
		stopped = true
		recordStep("stop", "stopped", "")
		return nil
	}

	// Try planning before stopping so that if the framework can plan a running
	// agent (or the agent is already stopped) and nothing moves, we never stop it.
	rawPlan, planErr := runFW(planArgs()...)
	if planErr != nil {
		var fwErr *frameworkError
		if !errors.As(planErr, &fwErr) {
			return nil, planErr
		}
		if fwErr.Code != "E_SESSION_RUNNING" {
			return nil, refuse(fwErr.Code, "%s", fwErr.Message)
		}
		// Step 1: agent is running and framework requires a stopped home to plan.
		if err := stopAgent(true); err != nil {
			return nil, err
		}

		// Step 2a: plan now that the agent is stopped.
		rawPlan, planErr = runFW(planArgs()...)
		if planErr != nil {
			if restartErr := restartIfStopped(); restartErr != nil {
				fmt.Fprintf(errOut, "warning: could not restart %s after failed plan: %v\n", agent, restartErr)
			}
			var planFWErr *frameworkError
			if errors.As(planErr, &planFWErr) {
				return nil, refuse(planFWErr.Code, "%s", planFWErr.Message)
			}
			return nil, planErr
		}
	}

	var plan upgradePlanResult
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		if restartErr := restartIfStopped(); restartErr != nil {
			fmt.Fprintf(errOut, "warning: could not restart %s: %v\n", agent, restartErr)
		}
		return nil, fmt.Errorf("parse upgrade plan: %w", err)
	}

	// The apply refuses the whole plan when a provider refuses one module. Refuse here,
	// before the stop: a stop for nothing cuts the agent's turn.
	if refused := plan.refusals(); refused != "" {
		recordStep("plan", "refused", refused)
		if restartErr := restartIfStopped(); restartErr != nil {
			fmt.Fprintf(errOut, "warning: could not restart %s after refused plan: %v\n", agent, restartErr)
		}
		return nil, refuse("E_UPGRADE_REFUSED", "%s", refused)
	}
	for _, k := range plan.Kept {
		if k.NeedsRespawn {
			recordStep("keep", "kept", fmt.Sprintf("%s %s", k.Capability, k.Reason))
		}
	}

	behind := plan.stayedOld()
	if behind != "" {
		recordStep("keep", refreshBehind, behind)
	}

	if !plan.hasChanges() {
		status := "already_current"
		if behind != "" {
			status = refreshBehind
			recordStep("plan", "nothing to move", "")
		} else {
			recordStep("plan", "already current", "")
		}
		if opts.quiet != nil && !stopped {
			// What is old of it can be its program alone (a bridge from before the notices), which the
			// restart brings; its record, and then it needs none; or a module that cannot move. The
			// renewal reads which.
			if _, err := runFW(append([]string{"instance", "renew", agent, "--json"}, scopeArgs()...)...); err != nil {
				return nil, err
			}
			if err := stopAgent(false); err != nil {
				return nil, err
			}
		}
		if err := restartIfStopped(); err != nil {
			var startFWErr *frameworkError
			if errors.As(err, &startFWErr) {
				return nil, refuse(startFWErr.Code, "%s", startFWErr.Message)
			}
			return nil, err
		}
		return &refreshApplyOutput{
			Agent:        agent,
			Status:       status,
			Stopped:      stopped,
			Upgraded:     false,
			Started:      started,
			Conversation: conversation,
			Steps:        steps,
			Plan:         rawPlan,
		}, nil
	}

	// If pre-stop plan succeeded while the agent was running, check status and stop before applying.
	if opts.quiet != nil && !stopped {
		// The hold says whether it still runs.
		if err := stopAgent(true); err != nil {
			return nil, err
		}
	} else if !stopped {
		running, statusErr := isAgentRunning(runFWRaw, statusArgs(), agent)
		if statusErr != nil {
			var fwErr *frameworkError
			if errors.As(statusErr, &fwErr) {
				return nil, refuse(fwErr.Code, "%s", fwErr.Message)
			}
			return nil, statusErr
		}
		if running {
			if err := stopAgent(true); err != nil {
				return nil, err
			}
		}
	}

	// Step 2b: apply the upgrade with --members.
	key, err := refreshIdempotencyKey()
	if err != nil {
		if restartErr := restartIfStopped(); restartErr != nil {
			fmt.Fprintf(errOut, "warning: could not restart %s: %v\n", agent, restartErr)
		}
		return nil, err
	}
	rawReceipt, applyErr := runFW(applyArgs(plan.PlanRevision, key)...)
	nothingLeft := false
	// applyAgain plans once more and applies that plan, when accept takes it.
	applyAgain := func(accept func(*upgradePlanResult) bool) {
		rawAgain, againErr := runFW(planArgs()...)
		var again upgradePlanResult
		if againErr != nil || json.Unmarshal(rawAgain, &again) != nil || again.refusals() != "" || !accept(&again) {
			return
		}
		plan, rawPlan = again, rawAgain
		if !plan.hasChanges() {
			rawReceipt, applyErr, nothingLeft = nil, nil, true
		} else if key, err = refreshIdempotencyKey(); err != nil {
			applyErr = err
		} else {
			rawReceipt, applyErr = runFW(applyArgs(plan.PlanRevision, key)...)
		}
	}
	var staleErr *frameworkError
	if errors.As(applyErr, &staleErr) && staleErr.Code == "E_PLAN_STALE" {
		// What the plan read moved before the stop (a live renewal, a push of the rules): the agent
		// is stopped now, so the next plan holds.
		applyAgain(func(*upgradePlanResult) bool { return true })
	}
	if capability, said, ok := rolledBackByCheck(applyErr); ok {
		// A module's check passed in the plan and failed in the apply (aweb.messaging:
		// the new client cannot read the seat), and the kernel rolled the move back
		// whole. Plan once more: when that plan keeps the module, with its reason, the
		// rest applies and the agent starts with what it had. Never a third try.
		recordStep("upgrade", "rolled back", said)
		applyAgain(func(again *upgradePlanResult) bool {
			k, kept := again.keptEntry(capability)
			if kept {
				recordStep("keep", "kept", fmt.Sprintf("%s %s", k.Capability, k.Reason))
			}
			return kept
		})
	}
	if applyErr != nil {
		if restartErr := restartIfStopped(); restartErr != nil {
			fmt.Fprintf(errOut, "warning: could not restart %s after failed upgrade: %v\n", agent, restartErr)
		}
		var applyFWErr *frameworkError
		if errors.As(applyErr, &applyFWErr) {
			return nil, refuse(applyFWErr.Code, "%s", applyFWErr.Message)
		}
		return nil, applyErr
	}
	if nothingLeft {
		recordStep("upgrade", "nothing else to move", "")
	} else {
		upgraded = true
		recordStep("upgrade", "applied", summarizePlanChanges(&plan))
	}

	// Step 3: start again with --resume when step 1 stopped it.
	if err := restartIfStopped(); err != nil {
		var startFWErr *frameworkError
		if errors.As(err, &startFWErr) {
			return nil, refuse(startFWErr.Code, "%s", startFWErr.Message)
		}
		return nil, err
	}

	status := "refreshed"
	if plan.stayedOld() != "" {
		status = refreshBehind
	}
	return &refreshApplyOutput{
		Agent:        agent,
		Status:       status,
		Stopped:      stopped,
		Upgraded:     upgraded,
		Started:      started,
		Conversation: conversation,
		Steps:        steps,
		Plan:         rawPlan,
		Receipt:      rawReceipt,
	}, nil
}

func runFrameworkJSON(ctx context.Context, nodePath, launcher string, args []string) (json.RawMessage, error) {
	return frameworkJSON(exec.CommandContext(ctx, nodePath, append([]string{launcher}, args...)...), args)
}

// frameworkJSON runs cmd, the framework with args, and gives its answer's
// result.
func frameworkJSON(cmd *exec.Cmd, args []string) (json.RawMessage, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	trimmed := bytes.TrimSpace(stdout.Bytes())
	var env frameworkEnvelope
	if len(trimmed) > 0 && json.Unmarshal(trimmed, &env) == nil {
		if env.OK {
			return env.Result, nil
		}
		if env.Error != nil {
			return nil, env.Error
		}
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, fmt.Errorf("framework command %s failed: %s", strings.Join(args, " "), msg)
	}
	return nil, fmt.Errorf("framework command %s returned unexpected output: %s", strings.Join(args, " "), string(trimmed))
}

func runFrameworkRawJSON(ctx context.Context, nodePath, launcher string, args []string) (json.RawMessage, error) {
	cmd := exec.CommandContext(ctx, nodePath, append([]string{launcher}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	trimmed := bytes.TrimSpace(stdout.Bytes())
	if runErr != nil {
		var env frameworkEnvelope
		if len(trimmed) > 0 && json.Unmarshal(trimmed, &env) == nil && !env.OK && env.Error != nil {
			return nil, env.Error
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, fmt.Errorf("framework command %s failed: %s", strings.Join(args, " "), msg)
	}
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return nil, fmt.Errorf("framework command %s returned invalid JSON: %s", strings.Join(args, " "), string(trimmed))
	}
	return json.RawMessage(trimmed), nil
}

func isAgentRunning(runFW func(...string) (json.RawMessage, error), statusArgs []string, agent string) (bool, error) {
	raw, err := runFW(statusArgs...)
	if err != nil {
		return false, err
	}
	var st statusResult
	if err := json.Unmarshal(raw, &st); err != nil {
		return false, err
	}
	for _, row := range st.Instances {
		if row.Instance == agent {
			return row.Running == nil || *row.Running, nil
		}
	}
	for _, ag := range st.Agents {
		for _, row := range ag.Instances {
			if row.Instance == agent {
				return row.Running == nil || *row.Running, nil
			}
		}
	}
	return false, nil
}

// isAgentConfirmedRunning returns true only when `status --json` reports
// `running: true` for agent. Used after start to detect a harness that died
// immediately on launch.
func isAgentConfirmedRunning(runFW func(...string) (json.RawMessage, error), statusArgs []string, agent string) (bool, error) {
	raw, err := runFW(statusArgs...)
	if err != nil {
		return false, err
	}
	var st statusResult
	if err := json.Unmarshal(raw, &st); err != nil {
		return false, err
	}
	for _, row := range st.Instances {
		if row.Instance == agent {
			return row.Running != nil && *row.Running, nil
		}
	}
	for _, ag := range st.Agents {
		for _, row := range ag.Instances {
			if row.Instance == agent {
				return row.Running != nil && *row.Running, nil
			}
		}
	}
	return false, nil
}

func refreshIdempotencyKey() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate idempotency key: %w", err)
	}
	return "refresh-" + hex.EncodeToString(b[:]), nil
}

func shortCommit(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}

func summarizePlanChanges(p *upgradePlanResult) string {
	var parts []string
	if len(p.Modules) > 0 {
		parts = append(parts, fmt.Sprintf("%d module(s)", len(p.Modules)))
	}
	if len(p.Added) > 0 {
		parts = append(parts, fmt.Sprintf("+%d added", len(p.Added)))
	}
	if len(p.Removed) > 0 {
		parts = append(parts, fmt.Sprintf("-%d removed", len(p.Removed)))
	}
	if p.Soul != nil && p.Soul.Moved {
		parts = append(parts, "soul moved")
	}
	if p.TopLevelThreads != nil {
		parts = append(parts, "top-level threads recorded")
	}
	if p.ThreadStays != nil {
		parts = append(parts, "thread stays recorded")
	}
	if p.TeamTopLevelThreads != nil {
		parts = append(parts, "team's top-level threads recorded")
	}
	return strings.Join(parts, ", ")
}

// recordedTeamThreads is a record of the team's souls that hold top-level
// threads as a plan says it.
func recordedTeamThreads(souls []string) string {
	switch {
	case souls == nil:
		return "not recorded"
	case len(souls) == 0:
		return "none"
	}
	return strings.Join(souls, ", ")
}

// recordedThreads is a record of top-level threads as a plan says it.
func recordedThreads(value *bool) string {
	if value == nil {
		return "not recorded"
	}
	return fmt.Sprint(*value)
}

func writeRefreshPlanText(out io.Writer, agent string, p *upgradePlanResult) {
	behind := p.stayedOld()
	writeKept := func() {
		for _, k := range p.Kept {
			if k.NeedsRespawn {
				fmt.Fprintf(out, "  = %s: %s\n", k.Capability, k.Reason)
			}
		}
	}
	if !p.hasChanges() {
		if behind != "" {
			fmt.Fprintf(out, "%s: behind (%s)\n", agent, behind)
		} else {
			fmt.Fprintf(out, "%s: already current\n", agent)
		}
		writeKept()
		return
	}
	fmt.Fprintf(out, "refresh plan %s (%s):\n", agent, p.PlanRevision)
	if behind != "" {
		fmt.Fprintf(out, "  = behind: %s\n", behind)
	}
	defer writeKept()
	for _, m := range p.Modules {
		if m.From.Kind == "member" {
			fmt.Fprintf(out, "  %s (member): %s → %s\n", m.Capability, shortCommit(m.From.Commit), shortCommit(m.To.Commit))
		} else {
			fmt.Fprintf(out, "  %s: %s @ %s → %s @ %s\n", m.Capability, m.From.Version, shortCommit(m.From.Commit), m.To.Version, shortCommit(m.To.Commit))
		}
		keys := make([]string, 0, len(m.Settings))
		for k := range m.Settings {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(out, "    %s: %s → %s\n", k, settingText(m.Settings[k].From), settingText(m.Settings[k].To))
		}
	}
	for _, a := range p.Added {
		fmt.Fprintf(out, "  + %s: added (%s @ %s)\n", a.Capability, a.To.RepoKey, shortCommit(a.To.Commit))
	}
	for _, r := range p.Removed {
		fmt.Fprintf(out, "  - %s: removed (%s @ %s)\n", r.Capability, r.From.RepoKey, shortCommit(r.From.Commit))
	}
	if p.Soul != nil && p.Soul.Moved {
		fmt.Fprintf(out, "  soul %s: %s → %s\n", p.Soul.Name, shortCommit(p.Soul.From.Commit), shortCommit(p.Soul.To.Commit))
	}
	if p.TopLevelThreads != nil {
		fmt.Fprintf(out, "  top-level threads: %s → %s\n", recordedThreads(p.TopLevelThreads.From), recordedThreads(p.TopLevelThreads.To))
	}
	if p.ThreadStays != nil {
		fmt.Fprintf(out, "  thread stays: %s → %s\n", recordedThreads(p.ThreadStays.From), recordedThreads(p.ThreadStays.To))
	}
	if p.TeamTopLevelThreads != nil {
		fmt.Fprintf(out, "  team's top-level threads: %s → %s\n", recordedTeamThreads(p.TeamTopLevelThreads.From), recordedTeamThreads(p.TeamTopLevelThreads.To))
	}
}
