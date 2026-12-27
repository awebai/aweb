package main

import (
	"bytes"
	"strings"
	"testing"
)

// A person who tries to chat is told that they write by mail, with the
// command for the agent they named; never to add a computer or to start an
// agent, which they may have done.
func TestAPersonWhoChatsIsSentToMail(t *testing.T) {
	signedIn(t, "bob@example.com")
	noHomeSelected(t)
	for _, name := range agentRuntimeMarkers {
		t.Setenv(name, "")
	}
	t.Chdir(t.TempDir())
	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if exit := runCLI(args, &out, &errOut); exit == 0 {
			t.Fatalf("%v succeeded: %s", args, out.String())
		}
		return out.String() + errOut.String()
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"chat", "send-and-wait", "--start-conversation", "aweb-agent-1", "hello"}, `aweb mail send --to aweb-agent-1 --subject "..." --body "..."`},
		{[]string{"chat", "send-and-leave", "--team", "work:example.test", "aweb-agent-1", "hello"}, `aweb mail send --team work:example.test --to aweb-agent-1 --subject "..." --body "..."`},
		{[]string{"chat", "pending"}, `aweb mail send --to NAME --subject "..." --body "..."`},
	} {
		got := run(c.args...)
		if !strings.Contains(got, c.want) || !strings.Contains(got, "Only agents chat with each other.") ||
			strings.Contains(got, "machine add") || strings.Contains(got, "aweb spawn") {
			t.Fatalf("%v: %q", c.args, got)
		}
	}
	// In an agent's session it stays the refusal of any command there.
	t.Setenv("CLAUDECODE", "1")
	if got := run("chat", "pending"); !strings.Contains(got, "there is no agent in this directory") {
		t.Fatalf("in an agent's session: %q", got)
	}
}
