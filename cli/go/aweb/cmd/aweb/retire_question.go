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
	home, known := retiredHome(ctx, name, args)
	if !known {
		return args, nil
	}
	stop := "aweb stop " + shellQuoteIfNeeded(name) + placeWords(args)
	question := fmt.Sprintf("Retire %s? This ends the agent permanently. It will no longer receive mail.", name)
	pause, script := "To pause it instead", "To retire it permanently in a script"
	if home.permanent {
		// The agent itself stays: its ID, its team and its mail.
		ends := "This stops " + name + " and removes its local notes and files."
		if home.stopped {
			ends = "This removes its local notes and files."
		}
		question = fmt.Sprintf("Retire %s on this computer? %s It keeps its address, team membership and mail.", name, ends)
		pause, script = "To pause it and keep its files", "To retire it on this computer in a script"
	}
	if !home.stopped {
		question += fmt.Sprintf(" %s, run `%s`.", pause, stop)
	}
	question += " [y/N] "
	confirmed, err := confirmRetire(question)
	if err != nil {
		// Every word as it was typed: another place or computer is another agent.
		words := make([]string, len(args))
		for i, arg := range args {
			words[i] = shellQuoteIfNeeded(arg)
		}
		return nil, refuse("retire_needs_yes", "%s was not retired. %s, run `aweb%s retire %s --yes`.", name, script, before, strings.Join(words, " "))
	}
	if !confirmed {
		return nil, refuse("retire_declined", "%s was not retired.", name)
	}
	return args, nil
}

// placeWords is where args say that the agent is, for another command on it.
func placeWords(args []string) string {
	words := ""
	for _, flag := range []string{"--dir", "--home", "--server"} {
		if value := frameworkFlag(args, flag); value != "" {
			words += " " + flag + " " + shellQuoteIfNeeded(value)
		}
	}
	return words
}

// permanentRunKind is what a permanent agent's home records of its messaging
// (framework/lib/pair-hook.mjs isPermanentRun).
const permanentRunKind = "permanent-run"

// retiredAgent is what the question to retire a home depends on.
type retiredAgent struct {
	permanent bool
	// stopped is said of one that does not run; false also where that is not
	// known.
	stopped bool
}

// retiredHome is the home named name as the framework's own status has it,
// and false where it lists no such home. A status that cannot be read, one of
// another computer (--server), or a --home that it does not list is no reason
// not to ask.
func retiredHome(ctx context.Context, name string, args []string) (retiredAgent, bool) {
	if slices.ContainsFunc(args, func(arg string) bool { return arg == "--server" || strings.HasPrefix(arg, "--server=") }) {
		return retiredAgent{}, true
	}
	dir, err := os.Getwd()
	if err != nil {
		return retiredAgent{}, true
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
				Home           string `json:"home"`
				Running        *bool  `json:"running"`
				CapabilityMeta struct {
					Messaging struct {
						Kind string `json:"kind"`
					} `json:"aweb.messaging"`
				} `json:"capabilityMeta"`
			} `json:"instances"`
		} `json:"agents"`
	}
	if err != nil || exit != 0 || json.Unmarshal(stdout, &answer) != nil {
		return retiredAgent{}, true
	}
	// --home names the one, and the framework retires no other.
	at := frameworkFlag(args, "--home")
	for _, agent := range answer.Agents {
		for _, instance := range agent.Instances {
			if instance.Instance == name && (at == "" || samePath(at, instance.Home)) {
				return retiredAgent{
					permanent: instance.CapabilityMeta.Messaging.Kind == permanentRunKind,
					stopped:   instance.Running != nil && !*instance.Running,
				}, true
			}
		}
	}
	return retiredAgent{}, at != ""
}

// samePath reports whether a and b are one place on this computer.
func samePath(a, b string) bool {
	one, err := os.Stat(a)
	if err != nil {
		return false
	}
	other, err := os.Stat(b)
	return err == nil && os.SameFile(one, other)
}
