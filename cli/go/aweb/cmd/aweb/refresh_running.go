package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// aweb refresh --live and --when-quiet: what a change of the rules, or of aweb
// itself, brings to agents that run (docs/design/aweb-cli.md, "aweb refresh").
// Machines run both by themselves: --live after each deploy, --when-quiet on a
// timer. So their exit codes tell the outcomes apart: 0 done, 1 failed for one
// agent or more (the others are done) or the one agent is behind, 2 wrong use,
// 3 nothing to do, 4 switched off.
const (
	exitRefreshFailed      = 1
	exitRefreshNothing     = 3
	exitRefreshSwitchedOff = 4
)

// liveRulesEnv is the switch: "off" makes both commands do nothing.
const liveRulesEnv = "AWEB_LIVE_RULES"

const (
	codeSourcesUnreachable    = "sources_unreachable"
	codeRefreshContinueFailed = "refresh_continue_failed"
	codeRefreshNothingMoves   = "refresh_nothing_moves"
	frameworkNoDeployment     = "E_NO_DEPLOYMENT"
	// frameworkOldBridge is the restart's reason of a program from before the
	// notices (framework/lib/renewal-record.mjs OLD_BRIDGE).
	frameworkOldBridge = "old bridge"
)

// frameworkBusy are the framework's refusals of a stop beside another command
// on the same agent: nothing was stopped, and the next run looks again.
var frameworkBusy = []string{"E_LIFECYCLE_BUSY", "E_SESSION_START_BUSY", "E_INSTANCE_RETIRING"}

const refreshLong = `Refresh an agent's soul body, member capabilities, and skills.

The agent is stopped, its files are made again, and it starts with its conversation.

  aweb refresh <agent> --live         New rules for an agent that runs, with no stop. It is told
                                      what changed at the top of its next turn. What only a restart
                                      can bring (a newer aweb, a hook) is named and left.
  aweb refresh <agent> --when-quiet   Restart the agent with its conversation when it needs a restart
                                      and did nothing for an hour, or needed it for a day and is
                                      between two turns. A newer aweb client alone restarts it at
                                      most once a day. It never starts with an empty conversation.

--all in place of the agent takes every running agent of the deployment, one after the other.
AWEB_LIVE_RULES=off makes both do nothing.

Exit codes of --live and --when-quiet: 0 done, 1 failed for one agent or more, 2 wrong use,
3 nothing to do, 4 switched off. An agent that --live leaves with an old rule is "behind": 1 for
that agent by name, and with --all a count in the last line, which fails nothing.`

// quietRestartBudget is how long one run of --when-quiet begins further
// restarts. A timer's run has a limit, and the next run does the rest.
var quietRestartBudget = 2 * time.Minute

// quietStartSettle is how long a new program must live before the next agent is
// stopped: one that cannot load its conversation or sign in ends within seconds.
var quietStartSettle = 5 * time.Second

// continueRetryWait is the wait before the second try of a start with the
// conversation.
var continueRetryWait = 3 * time.Second

type runningRefresh struct {
	live, whenQuiet, all bool
	dir, home            string
	jsonOutput           bool
}

func (r runningRefresh) checkArgs(args []string, otherMode, home bool) error {
	one := len(args) == 1 && strings.TrimSpace(args[0]) != "" && !r.all
	every := len(args) == 0 && r.all && !home
	if r.live == r.whenQuiet || otherMode || (!one && !every) {
		return usage("usage: aweb refresh (<agent> [--home <abs>] | --all) (--live | --when-quiet) [--dir <d>] [--json]")
	}
	return nil
}

// refreshedAgent is one agent's row of the answer.
type refreshedAgent struct {
	Agent string `json:"agent"`
	// Status is "renewed", "current", "behind" (a rule of it stayed old, which
	// Reason names) or "failed" for --live, and "restarted",
	// "waiting" (it needs a restart and is not due), "current" (it needed none
	// after all) or "failed" for --when-quiet.
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Code   string `json:"code,omitempty"`
	// Told counts what the agent's notice names; nil when nothing changed.
	Told *struct {
		Rules  int `json:"rules"`
		Skills int `json:"skills"`
	} `json:"told,omitempty"`
	// Restart is what only a restart brings, Respawn what only a new agent gets.
	Restart []string `json:"restart,omitempty"`
	Respawn []string `json:"respawn,omitempty"`
	// Seconds is how long the restart took.
	Seconds float64       `json:"seconds,omitempty"`
	Steps   []refreshStep `json:"steps,omitempty"`
}

type runningRefreshOutput struct {
	// Status is "done", "nothing", "behind" (the one agent asked for is),
	// "failed" or "off".
	Status string `json:"status"`
	// Code says that the next run mends every failed row by itself:
	// "sources_unreachable", or "busy" (another command had the agent). A fault in
	// one row leaves it out.
	Code   string `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Behind counts the agents with that status. They do not fail a run over
	// all agents: no next run mends them, and a timer would fail each time.
	Behind int              `json:"behind,omitempty"`
	Agents []refreshedAgent `json:"agents"`
}

// restRow is the framework's answer on one agent's restart
// (framework/lib/quiet-restart.mjs restRow).
type restRow struct {
	Agent string `json:"agent"`
	Needs bool   `json:"needs"`
	Due   bool   `json:"due"`
	// Stopped: a restart was killed after its stop, and only the start is left.
	Stopped bool `json:"stopped"`
	// Failed: it is due and cannot be restarted with its conversation.
	Failed bool   `json:"failed"`
	Why    string `json:"why"`
	Reason string `json:"reason"`
	// Program: the program itself is old, so a restart helps also when no file
	// of its home moves.
	Program bool `json:"program"`
	// Turn: it may wait for something that the restart ends, so it gets a turn.
	Turn    bool     `json:"turn"`
	Reasons []string `json:"reasons"`
	// down: this run left it with no program that runs (refreshAgent sets it).
	down bool
}

func runRunningRefresh(ctx context.Context, out, errOut io.Writer, args []string, r runningRefresh) error {
	answer, err := func() (*runningRefreshOutput, error) {
		if strings.EqualFold(strings.TrimSpace(os.Getenv(liveRulesEnv)), "off") {
			return &runningRefreshOutput{Status: "off", Reason: "live rules are switched off (" + liveRulesEnv + "=off)"}, nil
		}
		fw, err := provenFramework(ctx)
		if err != nil {
			return nil, err
		}
		if r.live {
			return refreshLive(fw, r.scope(args))
		}
		return refreshWhenQuiet(ctx, fw, out, errOut, r, args)
	}()
	var fwErr *frameworkError
	if errors.As(err, &fwErr) && fwErr.Code == frameworkNoDeployment {
		answer, err = &runningRefreshOutput{Status: "nothing", Reason: fwErr.Message}, nil
	}
	if err != nil {
		// A refusal's own status says "wrong use" here: this is a failed run.
		code := "error"
		var typed *refusal
		if errors.As(err, &typed) {
			code = typed.code
		} else if fwErr != nil {
			code = fwErr.Code
		}
		return &refusal{code: code, message: err.Error(), exit: exitRefreshFailed}
	}
	if r.jsonOutput {
		if answer.Agents == nil {
			answer.Agents = []refreshedAgent{}
		}
		if err := json.NewEncoder(out).Encode(answer); err != nil {
			return err
		}
	} else {
		answer.writeText(out)
	}
	exits := map[string]int{"done": 0, "nothing": exitRefreshNothing, "off": exitRefreshSwitchedOff}
	exit, known := exits[answer.Status]
	if !known {
		exit = exitRefreshFailed
	}
	if exit == 0 {
		return nil
	}
	return &retainedResult{exit: exit, message: answer.Status}
}

// scope is the framework's name for the agents: one, or every running one.
func (r runningRefresh) scope(args []string) []string {
	scope := []string{"--running"}
	if !r.all {
		scope = args[:1:1]
	}
	scope = append(scope, "--json")
	if r.home != "" {
		scope = append(scope, "--home", r.home)
	}
	if r.dir != "" {
		scope = append(scope, "--dir", r.dir)
	}
	return scope
}

func refreshLive(fw frameworkRunner, scope []string) (*runningRefreshOutput, error) {
	raw, err := fw.json(append([]string{"instance", "renew"}, scope...)...)
	if err != nil {
		return nil, err
	}
	var answer runningRefreshOutput
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, fmt.Errorf("parse the renewal's answer: %w", err)
	}
	return &answer, nil
}

func refreshWhenQuiet(ctx context.Context, fw frameworkRunner, out, errOut io.Writer, r runningRefresh, args []string) (*runningRefreshOutput, error) {
	raw, err := fw.json(append([]string{"instance", "rest"}, r.scope(args)...)...)
	if err != nil {
		return nil, err
	}
	var rest struct {
		Agents []restRow `json:"agents"`
	}
	if err := json.Unmarshal(raw, &rest); err != nil {
		return nil, fmt.Errorf("parse the agents that need a restart: %w", err)
	}
	answer := &runningRefreshOutput{Status: "nothing", Reason: "no agent needs a restart"}
	// An agent that an earlier run left with no program comes first, and alone: it can be the sign
	// that no program starts here now, and then each further stop would end one more agent.
	unfinished := func(row restRow) bool { return row.Stopped && row.Due }
	slices.SortStableFunc(rest.Agents, func(a, b restRow) int {
		switch {
		case unfinished(a) == unfinished(b):
			return 0
		case unfinished(a):
			return -1
		default:
			return 1
		}
	})
	begun, wait := time.Now(), ""
	for _, row := range rest.Agents {
		if !row.Needs {
			continue
		}
		answer.Reason = "no agent that needs a restart is due"
		switch {
		case wait != "":
		case time.Since(begun) >= quietRestartBudget:
			wait = "it is due, and the time of this run is over: the next run restarts it"
		case !row.Stopped && slices.ContainsFunc(rest.Agents, unfinished):
			first := rest.Agents[slices.IndexFunc(rest.Agents, unfinished)].Agent
			wait = fmt.Sprintf("it is due, and %s comes first, whose restart did not end (when it cannot start, `aweb stop %s` ends that)", first, first)
		}
		agent := restartWhenQuiet(ctx, fw, out, errOut, r, &row, wait)
		answer.Agents = append(answer.Agents, agent)
		if row.down {
			wait = "it is due, and " + row.Agent + " did not start again: no further agent is stopped in this run"
		}
	}
	fault := false
	for _, agent := range answer.Agents {
		if agent.Status == "failed" {
			answer.Status, answer.Reason, answer.Code = "failed", "", codeSourcesUnreachable
			fault = fault || agent.Code != codeSourcesUnreachable
		} else if agent.Status == "restarted" && answer.Status == "nothing" {
			answer.Status, answer.Reason = "done", ""
		}
	}
	if fault {
		answer.Code = ""
	}
	return answer, nil
}

// restartWhenQuiet restarts one agent when it is due. `wait`: why this run
// begins no further restart, or "".
func restartWhenQuiet(ctx context.Context, fw frameworkRunner, out, errOut io.Writer, r runningRefresh, row *restRow, wait string) refreshedAgent {
	agent := refreshedAgent{Agent: row.Agent, Status: "waiting", Reason: row.Reason, Restart: row.Reasons}
	switch {
	case row.Failed:
		agent.Status = "failed"
		return agent
	case !row.Due:
		return agent
	case wait != "":
		agent.Reason = wait
		return agent
	}
	begun := time.Now()
	unreachable := false
	seen := frameworkRunner{raw: fw.raw, json: func(args ...string) (json.RawMessage, error) {
		raw, err := fw.json(args...)
		unreachable = unreachable || sourcesUnreachable(err)
		return raw, err
	}}
	done, err := refreshAgent(ctx, seen, out, errOut, row.Agent, refreshOptions{dir: r.dir, home: r.home, jsonOutput: r.jsonOutput, quiet: row})
	var held *notDueError
	switch {
	case errors.As(err, &held):
		// Since it was asked, a turn started, or somebody stopped or refreshed it.
		agent.Reason = held.reason
		if !held.needs {
			agent.Status, agent.Restart = "current", nil
		}
	case err != nil:
		agent.Status, agent.Reason = "failed", oneLine(err.Error())
		if unreachable {
			agent.Reason, agent.Code = "sources unreachable: "+agent.Reason, codeSourcesUnreachable
		}
		if row.down {
			// Never "the next run mends it": somebody must look at a program that does not start.
			agent.Reason, agent.Code = agent.Reason+" (it is stopped: the next run starts it with its conversation)", ""
		}
	default:
		agent.Status, agent.Reason, agent.Steps = "restarted", row.Why, done.Steps
		agent.Seconds = float64(time.Since(begun).Milliseconds()) / 1000
	}
	return agent
}

// sourcesUnreachable says that a plan could not be made because a repository did
// not answer: the agent was not stopped, and the next run may read it.
func sourcesUnreachable(err error) bool {
	var fwErr *frameworkError
	if !errors.As(err, &fwErr) || len(fwErr.Details) == 0 {
		return false
	}
	var details struct {
		SourcesUnreachable bool `json:"sourcesUnreachable"`
	}
	return json.Unmarshal(fwErr.Details, &details) == nil && details.SourcesUnreachable
}

func oneLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	return line
}

// notDueError is an agent whose moment passed before its stop: nothing was
// stopped.
type notDueError struct {
	reason string
	needs  bool
}

func (e *notDueError) Error() string { return e.reason }

// holdForRestart holds the agent's next turn back, or says why now is not the
// moment.
func holdForRestart(runFW func(...string) (json.RawMessage, error), agent string, scope []string) (restRow, error) {
	var row restRow
	raw, err := runFW(append([]string{"instance", "rest", agent, "--hold", "--json"}, scope...)...)
	if err != nil {
		return row, err
	}
	if err := json.Unmarshal(raw, &row); err != nil {
		return row, fmt.Errorf("parse the hold's answer: %w", err)
	}
	if row.Failed {
		return row, errors.New(row.Reason)
	}
	if !row.Due {
		return row, &notDueError{reason: row.Reason, needs: row.Needs}
	}
	return row, nil
}

// releaseHold lets the agent's turns go on after a stop that did not come. A
// hold that stays ends by itself.
func releaseHold(runFW func(...string) (json.RawMessage, error), agent string, scope []string) {
	_, _ = runFW(append([]string{"instance", "rest", agent, "--release", "--json"}, scope...)...)
}

// continueAgent starts the agent with its conversation, at the second try when
// the first one fails.
func continueAgent(ctx context.Context, start func() error) error {
	if start() == nil {
		return nil
	}
	select {
	case <-time.After(continueRetryWait):
	case <-ctx.Done():
		return ctx.Err()
	}
	return start()
}

func (a *runningRefreshOutput) writeText(out io.Writer) {
	switch a.Status {
	case "off":
		fmt.Fprintf(out, "%s: nothing was done\n", a.Reason)
	case "nothing":
		if a.Reason != "" {
			fmt.Fprintf(out, "nothing to do: %s\n", a.Reason)
		}
	}
	for _, agent := range a.Agents {
		line := agent.Agent + ": " + agent.Status
		if agent.Reason != "" {
			line += " (" + agent.Reason + ")"
		}
		if agent.Told != nil && slices.Contains(agent.Restart, frameworkOldBridge) {
			line += "; it is told after its restart"
		} else if agent.Told != nil {
			line += "; it is told at its next turn"
		}
		if len(agent.Restart) > 0 && agent.Status != "restarted" {
			line += "; needs a restart (" + strings.Join(agent.Restart, ", ") + ")"
		}
		if len(agent.Respawn) > 0 {
			line += "; only a new agent gets: " + strings.Join(agent.Respawn, "; ")
		}
		fmt.Fprintln(out, line)
	}
	if a.Behind > 0 {
		fmt.Fprintf(out, "behind: %d of %d\n", a.Behind, len(a.Agents))
	}
}
