//go:build unix

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
)

// A person who joins a team is connected to its service by the same command,
// with one passphrase; a connect that fails leaves them in the team, and
// says how to try again.
func TestJoiningConnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePerson(t, ctx)
	resolver := w.op.stack.TXTResolver()
	var errOut bytes.Buffer
	invited, err := executeTeamInvite(ctx, resolvedHome(t, w.op.home), teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: w.op.teamID, Name: "bob", Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	prompts := 0
	person := personTerminal(w.person)
	ask := person.Prompt
	person.Prompt = func(prompt string) ([]byte, error) { prompts++; return ask(prompt) }
	forget := askPassphraseOnce(person)
	defer forget()
	if _, err := executeTeamJoin(ctx, person, invited.Invitation, resolver); err != nil {
		t.Fatal(err)
	}

	// A team that has published no service is one they are simply in.
	if connectJoined(ctx, person, "", w.op.teamID, resolver, &errOut) || errOut.Len() != 0 {
		t.Fatalf("a team with no service: %s", errOut.String())
	}
	w.op.register(t, w.op.base).answer(t, registerKeys...)
	w.op.setServer(t, w.op.base).answer(t, serverKeys...)
	if connectJoined(ctx, person, "https://other.example/api", w.op.teamID, resolver, &errOut) ||
		!strings.Contains(errOut.String(), "aweb workspace connect --team "+w.op.teamID) {
		t.Fatalf("another service than the team's: %s", errOut.String())
	}
	errOut.Reset()
	for range 2 {
		if !connectJoined(ctx, person, w.op.base, w.op.teamID, resolver, &errOut) || errOut.Len() != 0 {
			t.Fatalf("connect: %s", errOut.String())
		}
	}
	if prompts != 1 {
		t.Fatalf("the passphrase was asked for %d times", prompts)
	}
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	teams, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil || teams.Membership(w.op.teamID).AwebURL != w.op.base {
		t.Fatalf("recorded: %+v, %v", teams, err)
	}
}
