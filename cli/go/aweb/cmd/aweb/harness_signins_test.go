package main

import (
	"reflect"
	"strings"
	"testing"
)

// TestTheSignInsAMachineRunsAreAClosedList: the commands a machine runs to
// sign a harness in, read its state and sign it out are these and no
// others, each the harness's own. None prints a credential: no entry runs
// `claude setup-token`, or pi's `auth print-bearer-token` or
// `auth print-api-key`. pi has its ChatGPT sign-in only.
func TestTheSignInsAMachineRunsAreAClosedList(t *testing.T) {
	want := map[string]harnessCommands{
		"codex": {
			methods: map[string]harnessMethod{"chatgpt-device": {command: []string{"codex", "login", "--device-auth"}}},
			status:  []string{"codex", "login", "status"},
			logout:  []string{"codex", "logout"},
		},
		"claude": {
			methods: map[string]harnessMethod{
				"claudeai": {command: []string{"claude", "auth", "login", "--claudeai"}, typed: true},
				"console":  {command: []string{"claude", "auth", "login", "--console"}, typed: true},
			},
			status: []string{"claude", "auth", "status"},
			logout: []string{"claude", "auth", "logout"},
		},
		"pi": {
			methods: map[string]harnessMethod{
				"chatgpt-device": {command: []string{"pi", "auth", "login", "openai-codex", "--no-browser"}, terminal: true},
			},
			status: []string{"pi", "auth", "check", "--provider", "openai-codex"},
			logout: []string{"pi", "auth", "logout", "openai-codex"},
		},
	}
	if !reflect.DeepEqual(harnessSignIns, want) {
		t.Fatalf("a machine runs %+v, want %+v", harnessSignIns, want)
	}
	for harness, commands := range harnessSignIns {
		all := [][]string{commands.status, commands.logout}
		for _, method := range commands.methods {
			all = append(all, method.command)
		}
		for _, command := range all {
			if command[0] != harness {
				t.Errorf("%s's entry runs %q, not the harness's own command", harness, command)
			}
			for _, word := range command {
				if word == "setup-token" || strings.HasPrefix(word, "print-") || word == "export" || word == "anthropic" {
					t.Errorf("%s's entry runs %q", harness, command)
				}
			}
		}
	}
}
