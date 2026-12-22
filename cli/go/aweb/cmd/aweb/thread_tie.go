package main

import "strings"

// An agent is tied to its thread (docs/mail-and-chat.md, "An agent tied to
// a thread"). `aweb spawn --for-thread <id> --doing <what it does>` starts an
// agent that works for the thread and opens none, and sends its agent line
// into the thread (runSpawnForThread).

const agentLinePrefix = "agent: "

// formatAgentLine is the agent line of an agent that works for a thread and
// opens none: `agent: <name> | <doing>`, with `task: <slug>` as its second
// line when it names a Task. doing is cut as a starting line's title.
func formatAgentLine(agentName, doing, task string) string {
	line := agentLinePrefix + strings.TrimSpace(agentName) + " | " + normalizeStartingTitle(doing)
	if task = strings.TrimSpace(task); task != "" {
		line += "\n" + taskLinePrefix + task
	}
	return line
}
