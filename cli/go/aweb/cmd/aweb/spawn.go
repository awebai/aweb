package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// codeFrameworkRefused is the refusal of a foreground framework command whose
// framework cannot be selected or proved; nothing has run.
const codeFrameworkRefused = "framework_refused"

// foregroundFramework is the bound framework a command a person types runs:
// this executable's binding, the launcher wakeFramework names, and the host
// node selected for this invocation.
var foregroundFramework = func() (frameworkbundle.Framework, error) {
	node, err := hostNode()
	if err != nil {
		return frameworkbundle.Framework{}, err
	}
	return wakeFramework("", node)
}

// hostNode selects the host interpreter as install does
// (docs/design/aweb-cli.md section 2.8.1, The host interpreter): the node on
// the person's PATH, by its real path. Prove admits it with CheckNode, and
// that path is what runs the launcher. Nothing is pinned, so each invocation
// selects again.
func hostNode() (string, error) {
	found, err := exec.LookPath("node")
	if err != nil {
		return "", &frameworkbundle.Refusal{Step: frameworkbundle.StepInterpreter,
			Detail: "no node on PATH: the framework needs Node.js " + frameworkbundle.SupportedNode + " on PATH"}
	}
	real, err := filepath.EvalSymlinks(found)
	if err != nil {
		return "", &frameworkbundle.Refusal{Step: frameworkbundle.StepInterpreter,
			Detail: fmt.Sprintf("the node on PATH, %s, cannot be resolved: %v", found, err)}
	}
	return real, nil
}

// frameworkVerbs are the framework's commands aweb runs as given.
var frameworkVerbs = map[string]string{
	"spawn":  "Start a new agent",
	"status": "The agents here, and whether each runs",
	"stop":   "Stop an agent",
	"start":  "Start a stopped agent again",
	// Its contract is framework/docs/execution-targets.md, "Restart with the conversation".
	"restart": "Start an agent's program again, with its conversation",
	"retire":  "Retire an agent (its id ends and its home is removed), or end a permanent agent's run and its grant",
	// Only the subcommands in frameworkSubcommands are handed over.
	"session":     "Type a line into an agent's session, or inspect the session",
	"schedule":    "List the schedules here, or show or test one: when it runs next and its past runs",
	"trigger":     "List the triggers here, or show, test or see the status of one: its past runs",
	"automations": "Read the organisation's applied automations again",
	"program":     "Let a program that is no agent, such as a script on a timer, send you mail: add, list or remove it",
}

// frameworkSubcommands are the subcommands of the framework's verbs that aweb
// hands over, and how each verb's refusal names them. For `session`, what a
// wake needs to reach an agent's one home, and to see that its session is
// there; the others start, restart or attach a session, which here are
// `aweb start`, `aweb stop` and the app. For `schedule`, `trigger` and
// `automations`, the reads of what runs unattended on this machine (product
// spec section 12): what changes it is the organisation's file, applied. For
// `program`, all it has (docs/program-seats.md).
var frameworkSubcommands = map[string]struct {
	allowed map[string]bool
	says    string
}{
	"session":     {map[string]bool{"input": true, "inspect": true}, "aweb session takes input or inspect: aweb session input --home HOME --text-file FILE, aweb session inspect --home HOME"},
	"schedule":    {map[string]bool{"list": true, "show": true, "test": true}, "aweb schedule takes list, show ID or test ID: an automation changes in aweb-org.yaml, applied"},
	"trigger":     {map[string]bool{"list": true, "show": true, "status": true, "test": true}, "aweb trigger takes list, show ID, status [ID] or test ID: an automation changes in aweb-org.yaml, applied"},
	"automations": {map[string]bool{"refresh": true}, "aweb automations takes refresh"},
	"program":     {map[string]bool{"add": true, "list": true, "remove": true}, "aweb program takes add NAME, list or remove NAME"},
}

// frameworkReadOnlyRefused are the framework flags that would make a handed
// over read act: a trigger test that runs a capability's source, or a command
// sent to another machine.
var frameworkReadOnlyRefused = map[string]bool{"--run-source": true, "--server": true}

// checkFrameworkArgs refuses, before the framework runs, a framework command
// that aweb does not hand over: a subcommand outside frameworkSubcommands, or
// a read given a flag that makes it act.
func checkFrameworkArgs(verb string, args []string) error {
	sub, ok := frameworkSubcommands[verb]
	if !ok {
		return nil
	}
	// The framework reads the subcommand right after the verb, so aweb does too.
	if len(args) == 0 || !sub.allowed[args[0]] {
		return usage("%s", sub.says)
	}
	if verb != "session" && verb != "program" {
		for _, arg := range args[1:] {
			name, _, _ := strings.Cut(arg, "=")
			if frameworkReadOnlyRefused[name] {
				return usage("aweb %s %s does not take %s: it reads this machine's automations and changes nothing", verb, args[0], name)
			}
		}
	}
	return nil
}

// newFrameworkCommand is the framework's own verb, such as `aweb spawn`
// (product spec section 9), with every argument handed on unread. runCLI dispatches it
// before cobra (dispatchFrameworkCommand), so aweb reads its own flags given
// before the verb; registered here, it is listed in help and no installed
// app takes its name.
func newFrameworkCommand(verb string) *cobra.Command {
	return &cobra.Command{
		Use:                verb + " [arguments...]",
		Short:              frameworkVerbs[verb],
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFrameworkCommand(verb, args)
		},
	}
}

// retireAgentEnv names to the framework the agent whose run may be ended.
const retireAgentEnv = "AWEB_RETIRE_AGENT"

// dispatchFrameworkCommand runs args as a framework command when its first
// non-flag argument names one. aweb reads its own flags before the verb, as
// for an installed app; the framework receives every argument after it,
// unread, so `--team product` names the framework's team, never the root's
// AWID team id. aweb's --json before the verb asks the whole command for a
// machine answer: it shapes aweb's own refusal and is handed on as the
// framework's --json (withFrameworkJSON). It reports whether it dispatched,
// the exit code, and an error for the caller to report as any command error.
func dispatchFrameworkCommand(root *cobra.Command, args []string) (int, bool, error) {
	verb, index := firstNonFlagArg(args)
	if _, ours := frameworkVerbs[verb]; !ours {
		return 0, false, nil
	}
	globals, err := frameworkCommandGlobals(args)
	if err != nil {
		return 1, true, err
	}
	// aweb's --team names an AWID team the framework never reads.
	if globals.team != "" {
		return 1, true, usage("--team before %s is aweb's own flag, which %s does not read; give the framework's flags after %s", verb, verb, verb)
	}
	frameworkArgs := args[index+1:]
	// Outside an organization's directory aweb answers status itself.
	if verb == "status" && statusHereIsOurs(frameworkArgs, globals) {
		if err := runStatusAnywhere(root, globals.json || slices.Contains(frameworkArgs, "--json")); err != nil {
			return 1, true, err
		}
		return 0, true, nil
	}
	if err := os.Unsetenv(retireAgentEnv); err != nil {
		return 1, true, err
	}
	if globals.identityHome != nil {
		if (verb != "retire" && (verb != "spawn" || !slices.Contains(frameworkArgs, "--permanent"))) ||
			len(frameworkArgs) == 0 || frameworkArgs[0] == "" || strings.HasPrefix(frameworkArgs[0], "-") ||
			(verb == "retire" && (slices.Contains(frameworkArgs, "--plan") || slices.Contains(frameworkArgs, "--self"))) {
			return 1, true, usage("--identity-home before %s requires a declared permanent spawn or exact foreground retirement", verb)
		}
		if !filepath.IsAbs(*globals.identityHome) {
			return 1, true, usage("--identity-home must be an absolute standing home path")
		}
		home, err := standinghome.Resolve("", globals.identityHome)
		if err != nil {
			return 1, true, err
		}
		agent, err := keepResidentPlace(home, &awid.NetTXTResolver{})
		if err != nil {
			return 1, true, err
		}
		if verb == "retire" {
			// The framework ends this agent's run and no other's
			// (framework/bin/oats.mjs refuseAnotherAgent).
			if err := os.Setenv(retireAgentEnv, agent); err != nil {
				return 1, true, err
			}
		}
	} else {
		// An agent started on a machine since removed: aweb says so before
		// the framework, which knows nothing of machines (aweb-aehv).
		asJSON := globals.json || slices.Contains(frameworkArgs, "--json")
		if exit, handled, err := beforeFrameworkVerb(context.Background(), verb, frameworkArgs, asJSON, root.OutOrStdout(), root.ErrOrStderr()); err != nil || handled {
			return exit, true, err
		}
		if verb == "spawn" && len(frameworkArgs) > 0 && frameworkFlag(frameworkArgs, "--permanent") != "" {
			if err := makeDeclaredPermanentAgent(root, frameworkArgs); err != nil {
				return 1, true, err
			}
		}
	}
	if verb == "spawn" || verb == "start" || verb == "restart" {
		sayOrganizationKeysTracked(root.ErrOrStderr())
	}
	if verb == "spawn" {
		parsed, err := parseForThreadArgs(frameworkArgs, globals.json)
		if err != nil {
			return 1, true, err
		}
		if parsed.present {
			if globals.identityHome != nil {
				return 1, true, usage("--for-thread cannot be given with --identity-home before spawn")
			}
			if err := runSpawnForThread(root.Context(), root.OutOrStdout(), root.ErrOrStderr(), parsed); err != nil {
				return 1, true, err
			}
			return 0, true, nil
		}
	}
	if globals.json {
		frameworkArgs = withFrameworkJSON(verb, frameworkArgs)
	}
	if err := runFrameworkCommand(verb, frameworkArgs); err != nil {
		return 1, true, err
	}
	return 0, true, nil
}

// withFrameworkJSON is args with the framework's --json where its verbs
// take it: after the soul or instance, which the framework reads first, so it
// is never read as a flag's value or in that place. Before a first argument
// that is a flag, the framework refuses the command whatever follows, and
// --json right after the verb makes that refusal JSON. The schedule, trigger,
// automations and program commands take their ID or name right after the
// subcommand, so there it goes last.
func withFrameworkJSON(verb string, args []string) []string {
	if verb == "schedule" || verb == "trigger" || verb == "automations" || verb == "program" {
		return append(slices.Clone(args), "--json")
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return append([]string{"--json"}, args...)
	}
	return append([]string{args[0], "--json"}, args[1:]...)
}

// frameworkCommandGlobals are aweb's own flags of a framework command: those
// given before the verb. Every argument after it is the framework's.
func frameworkCommandGlobals(args []string) (dispatchGlobals, error) {
	_, index := firstNonFlagArg(args)
	return parseDispatchGlobals(args[:index])
}

// runFrameworkCommand proves the foreground framework, then hands aweb's
// process to it (docs/design/aweb-cli.md section 2.8.1): the proved node
// replaces aweb and runs the proved launcher with the verb and args as given,
// in aweb's environment, working directory and terminal streams. Every signal
// then reaches the framework once, from whoever sends it, and its ending is
// the command's. It returns only a refusal, before anything runs, or a
// handoff that failed to start.
func runFrameworkCommand(verb string, args []string) error {
	if err := checkFrameworkArgs(verb, args); err != nil {
		return err
	}
	framework, err := foregroundFramework()
	if err != nil {
		return refuse(codeFrameworkRefused, "%v", err)
	}
	// The proof runs before the launcher does (docs/design/aweb-cli.md
	// section 2.8.1, The proof), and only the proved paths are run.
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return refuse(codeFrameworkRefused, "%v", err)
	}
	argv := append([]string{interpreter.Path, proof.Launcher, verb}, args...)
	env := os.Environ()
	if err := syscall.Exec(interpreter.Path, argv, env); err != nil {
		return fmt.Errorf("start the framework %s: %w", proof.Launcher, err)
	}
	return nil
}
