package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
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
var frameworkVerbs = map[string]bool{"spawn": true}

// newSpawnCommand is `aweb spawn`, the framework's own spawn (product spec
// section 9), with every argument handed on unread. runCLI dispatches it
// before cobra (dispatchFrameworkCommand), so aweb reads its own flags given
// before the verb; registered here, it is listed in help and no installed
// app takes its name.
func newSpawnCommand() *cobra.Command {
	return &cobra.Command{
		Use:                "spawn [arguments...]",
		Short:              "Spawn an agent instance through the framework",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFrameworkCommand(cmd.Context(), "spawn", args, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
}

// dispatchFrameworkCommand runs args as a framework command when its first
// non-flag argument names one. aweb reads its own flags before the verb, as
// for an installed app; the framework receives every argument after it,
// unread, so `--team product` names the framework's team, never the root's
// AWID team id. It reports whether it dispatched, the exit code, and an error
// for the caller to report as any command error.
func dispatchFrameworkCommand(root *cobra.Command, args []string) (int, bool, error) {
	verb, index := firstNonFlagArg(args)
	if !frameworkVerbs[verb] {
		return 0, false, nil
	}
	globals, err := parseDispatchGlobals(args[:index])
	if err != nil {
		return 1, true, err
	}
	// aweb's --team and --identity-home name an AWID team and an identity
	// the framework never reads; refused rather than dropped.
	if globals.team != "" {
		return 1, true, usage("--team before %s is aweb's own flag, which %s does not read; give the framework's flags after %s", verb, verb, verb)
	}
	if globals.identityHome != nil {
		return 1, true, usage("--identity-home before %s is aweb's own flag, which %s does not read", verb, verb)
	}
	if err := runFrameworkCommand(context.Background(), verb, args[index+1:], root.InOrStdin(), root.OutOrStdout(), root.ErrOrStderr()); err != nil {
		return 1, true, err
	}
	return 0, true, nil
}

// runFrameworkCommand proves the foreground framework, then runs its verb
// with args as given and these streams. The framework's exit status is the
// command's.
func runFrameworkCommand(ctx context.Context, verb string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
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
	code, err := runFramework(ctx, interpreter.Path, proof.Launcher, append([]string{verb}, args...), stdin, stdout, stderr)
	if err != nil {
		return err
	}
	if code != 0 {
		return &retainedResult{exit: code}
	}
	return nil
}

// runFramework runs `node launcher args...` with the given streams and
// returns its exit status. An error is a run that did not start or was not
// waited for.
func runFramework(ctx context.Context, node, launcher string, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	run := exec.CommandContext(ctx, node, append([]string{launcher}, args...)...)
	run.Stdin = stdin
	run.Stdout = stdout
	run.Stderr = stderr
	err := run.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	if err != nil {
		return 0, err
	}
	return 0, nil
}
