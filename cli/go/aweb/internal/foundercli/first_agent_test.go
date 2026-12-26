package foundercli

import (
	"slices"
	"testing"
)

// The command for a person's first agent fits what their computer has
// (aweb-fable 14c17c7f).
func TestTheFirstAgentInWords(t *testing.T) {
	const none = "\nInstall Claude Code, Codex or Pi first: an agent runs in one of them. With Codex or Pi, add --harness codex or --harness pi.\n"
	for name, c := range map[string]struct {
		has            []string
		command, needs string
	}{
		"Claude Code":       {[]string{"claude"}, "aweb spawn aweb-agent", ""},
		"all three":         {[]string{"claude", "codex", "pi"}, "aweb spawn aweb-agent", ""},
		"Codex":             {[]string{"codex"}, "aweb spawn aweb-agent --harness codex", ""},
		"Pi":                {[]string{"pi"}, "aweb spawn aweb-agent --harness pi", ""},
		"Codex and Pi":      {[]string{"codex", "pi"}, "aweb spawn aweb-agent --harness codex", ""},
		"none of the three": {nil, "aweb spawn aweb-agent", none},
	} {
		command, needs := firstAgent(func(harness string) bool { return slices.Contains(c.has, harness) })
		if command != c.command || needs != c.needs {
			t.Errorf("%s: %q, %q; want %q, %q", name, command, needs, c.command, c.needs)
		}
	}
}
