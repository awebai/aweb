package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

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
// AWID team id. aweb's --json before the verb asks the whole command for a
// machine answer: it shapes aweb's own refusal and is handed on as the
// framework's --json (withFrameworkJSON). It reports whether it dispatched,
// the exit code, and an error for the caller to report as any command error.
func dispatchFrameworkCommand(root *cobra.Command, args []string) (int, bool, error) {
	verb, index := firstNonFlagArg(args)
	if !frameworkVerbs[verb] {
		return 0, false, nil
	}
	globals, err := frameworkCommandGlobals(args)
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
	frameworkArgs := args[index+1:]
	if globals.json {
		frameworkArgs = withFrameworkJSON(frameworkArgs)
	}
	if err := runFrameworkCommand(context.Background(), verb, frameworkArgs, root.InOrStdin(), root.OutOrStdout(), root.ErrOrStderr()); err != nil {
		return 1, true, err
	}
	return 0, true, nil
}

// withFrameworkJSON is args with the framework's --json where its spawn
// takes it: after the soul, which the framework reads first, so it is never
// read as a flag's value or in the soul's place. Before a first argument
// that is a flag, the framework refuses the command whatever follows, and
// --json right after the verb makes that refusal JSON.
func withFrameworkJSON(args []string) []string {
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
// returns its exit status, 128 plus the signal for one a signal ended. An
// error is a run that did not start or was not waited for.
func runFramework(ctx context.Context, node, launcher string, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	run := exec.CommandContext(ctx, node, append([]string{launcher}, args...)...)
	run.Stdin = stdin
	run.Stdout = underlyingFile(stdout)
	run.Stderr = underlyingFile(stderr)
	// A person's interrupt or quit reaches the framework itself, in the same
	// foreground process group. aweb discards its own copy, so it waits for
	// the framework's cleanup and ending. Caught, not ignored: exec resets a
	// caught signal to its default in the framework, and an ignored one would
	// stay ignored there.
	discarded := make(chan os.Signal, 1)
	signal.Notify(discarded, os.Interrupt, syscall.SIGQUIT)
	defer signal.Stop(discarded)
	err := run.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal()), nil
		}
		return exitErr.ExitCode(), nil
	}
	if err != nil {
		return 0, err
	}
	return 0, nil
}

// underlyingFile is the file aweb's tracked stdout writes to, when it writes
// to one, so the framework writes there itself and its output never depends
// on aweb copying it. aweb writes nothing of its own once the framework runs.
func underlyingFile(w io.Writer) io.Writer {
	if tracked, ok := w.(*trackedWriter); ok {
		if file, ok := tracked.w.(*os.File); ok {
			return file
		}
	}
	return w
}
