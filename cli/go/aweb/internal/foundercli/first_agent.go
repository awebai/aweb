package foundercli

import (
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// FirstAgentCommand starts the agent that comes with aweb on an agent
// program that this computer has: Claude Code, which a start takes by
// itself, or else Codex or Pi, by name.
func FirstAgentCommand() string {
	command, _ := firstAgent(wakeservice.HarnessFound)
	return command
}

// FirstAgent is FirstAgentCommand as an answer prints it, and what is needed
// first on a computer that has none of the three.
func FirstAgent() string {
	command, needs := firstAgent(wakeservice.HarnessFound)
	return "  " + command + "\n" + needs
}

func firstAgent(found func(harness string) bool) (command, needs string) {
	command = "aweb spawn " + orgcreate.FirstSoul
	if found("claude") {
		return command, ""
	}
	for _, harness := range []string{"codex", "pi"} {
		if found(harness) {
			return command + " --harness " + harness, ""
		}
	}
	return command, "\nInstall Claude Code, Codex or Pi first: an agent runs in one of them. With Codex or Pi, add --harness codex or --harness pi.\n"
}
