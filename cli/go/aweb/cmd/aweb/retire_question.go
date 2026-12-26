package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

// confirmRetire asks the person at their terminal; a test gives its own.
var confirmRetire = confirmAtTerminal

// retireAnswered is what the framework is handed for `aweb retire args`, once
// the person has said yes: at their terminal, or with --yes, which is aweb's
// own word and goes no further. A run that ends itself (--self), a plan, and
// the carrying out of a plan that was shown (--plan-revision) are not asked
// about, and neither is a name that the framework doesn't know: it says so.
// before is what the person typed before `retire`, for the command that a
// refusal names.
func retireAnswered(ctx context.Context, before string, args []string) ([]string, error) {
	yes := slices.Contains(args, "--yes")
	args = slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return arg == "--yes" })
	if yes || len(args) == 0 || strings.HasPrefix(args[0], "-") || slices.ContainsFunc(args, func(arg string) bool {
		flag, _, _ := strings.Cut(arg, "=")
		return slices.Contains([]string{"--self", "--plan", "--plan-revision", "--help", "-h"}, flag)
	}) {
		return args, nil
	}
	name := args[0]
	kind, known := retiredKind(ctx, name, args)
	if !known {
		return args, nil
	}
	question := fmt.Sprintf("Retire %s? This ends the agent permanently. It will no longer receive mail. To pause it instead, run `aweb stop %s`. [y/N] ", name, name)
	script := "To retire it permanently in a script"
	if kind == permanentRunKind {
		// The agent itself stays: its ID, its team and its mail.
		question = fmt.Sprintf("Retire %s? This ends the run of a permanent agent and removes its files here. The agent keeps its name and its mail. To pause it instead, run `aweb stop %s`. [y/N] ", name, name)
		script = "To retire it in a script"
	}
	confirmed, err := confirmRetire(question)
	if err != nil {
		return nil, refuse("retire_needs_yes", "%s was not retired. %s, run `aweb%s retire %s --yes`.", name, script, before, name)
	}
	if !confirmed {
		return nil, refuse("retire_declined", "%s was not retired.", name)
	}
	return args, nil
}

// permanentRunKind is what a permanent agent's home records of its messaging
// (framework/lib/pair-hook.mjs isPermanentRun).
const permanentRunKind = "permanent-run"

// retiredKind is what the home named name records of its messaging, from the
// framework's own status, and false where the framework lists no such home. A
// status that cannot be read, or one of another computer (--server), is no
// reason not to ask.
func retiredKind(ctx context.Context, name string, args []string) (string, bool) {
	if slices.ContainsFunc(args, func(arg string) bool { return arg == "--server" || strings.HasPrefix(arg, "--server=") }) {
		return "", true
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", true
	}
	status := []string{"status", "--json"}
	if at := frameworkFlag(args, "--dir"); at != "" {
		status = append(status, "--dir", at)
	}
	stdout, _, exit, err := runFrameworkCapture(ctx, dir, status...)
	var answer struct {
		Agents []struct {
			Instances []struct {
				Instance       string `json:"instance"`
				CapabilityMeta struct {
					Messaging struct {
						Kind string `json:"kind"`
					} `json:"aweb.messaging"`
				} `json:"capabilityMeta"`
			} `json:"instances"`
		} `json:"agents"`
	}
	if err != nil || exit != 0 || json.Unmarshal(stdout, &answer) != nil {
		return "", true
	}
	for _, agent := range answer.Agents {
		for _, instance := range agent.Instances {
			if instance.Instance == name {
				return instance.CapabilityMeta.Messaging.Kind, true
			}
		}
	}
	return "", false
}
