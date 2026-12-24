//go:build unix

package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	// The first-run analysis, J15: what could not happen, the cause on its
	// own Detail line, then the command. Nobody is selected here, so the
	// command names the person who joined (aweb-expert-reviewer's return of
	// PR 594, item 2).
	noHomeSelected(t)
	retry := "aweb team connect --team " + w.op.teamID + " --human " + w.person.Person.StableID + " --human-domain " + w.person.Domain
	if connectJoined(ctx, person, "https://other.example/api", w.op.teamID, resolver, &errOut) ||
		!strings.HasPrefix(errOut.String(), "You are in "+w.op.teamID+", but this machine could not connect to its service.\nDetail: ") ||
		!strings.HasSuffix(errOut.String(), "\nTo try again, run:\n\n  "+retry+"\n") {
		t.Fatalf("another service than the team's: %s\nwant the command %q", errOut.String(), retry)
	}
	// Run as printed, through the command line, it connects that person.
	previousPerson, previousResolver := personAt, teamServiceResolver
	personAt = func(p *personSelection) {
		p.Keychain, p.Prompt, p.Terminal = w.person.Keychain, func(string) ([]byte, error) { return []byte(personPassphrase), nil }, func() error { return nil }
	}
	teamServiceResolver = resolver
	t.Cleanup(func() { personAt, teamServiceResolver = previousPerson, previousResolver })
	words, err := shellWords(strings.TrimPrefix(retry, "aweb "))
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if exit := runCLI(words, &stdout, &stderr); exit != 0 {
		t.Fatalf("%s: exit %d\n%s%s", retry, exit, stdout.String(), stderr.String())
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

	// A second team joined and connected leaves them acting in the first.
	if _, err := w.op.teamCreate(t, ctx, "second", resolver); err != nil {
		t.Fatal(err)
	}
	second := awid.BuildTeamID(w.op.domain, "second")
	w.op.run(t, w.op.home, "id", "team", "register", "--team", second, "--service", w.op.base).answer(t, registerKeys...)
	w.op.run(t, w.op.home, "id", "team", "set-server", "--team", "second", "--namespace", w.op.domain, "--url", w.op.base).answer(t, serverKeys...)
	invited, err = executeTeamInvite(ctx, resolvedHome(t, w.op.home), teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: second, Name: "bob", Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamJoin(ctx, person, invited.Invitation, resolver); err != nil {
		t.Fatal(err)
	}
	if !connectJoined(ctx, person, "", second, resolver, &errOut) {
		t.Fatalf("connect the second team: %s", errOut.String())
	}
	teams, err = awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil || teams.ActiveTeam != w.op.teamID || teams.Membership(second).AwebURL != w.op.base {
		t.Fatalf("after the second team: %+v, %v", teams, err)
	}
	// Connecting by name is choosing it.
	if _, err := executePersonConnect(ctx, person, "", second, resolver); err != nil {
		t.Fatal(err)
	}
	if teams, err = awconfig.LoadTeamStateFromIdentityHome(dir); err != nil || teams.ActiveTeam != second {
		t.Fatalf("after team connect: %+v, %v", teams, err)
	}
}

// J15's retry, pasted where the directory holds an agent's home, acts as the
// person who joined even when they are the one selected: a bare connect
// would act as the home (aweb-expert-reviewer's second return of PR 594).
func TestTheConnectRetryActsAsThePersonBesideAnAgentsHome(t *testing.T) {
	selected := signedIn(t, "bob@example.com")
	t.Chdir(t.TempDir())
	mkdir(t, standinghome.DefaultDirName)
	writeMarker(t, standinghome.DefaultDirName)
	said := connectAgain(&personSelection{ID: selected.ID, Domain: selected.Domain}, "main:acme.aweb.ai")
	want := "To try again, run:\n\n  aweb team connect --team main:acme.aweb.ai --human did:aw:bob --human-domain issuer.test\n"
	if said != want {
		t.Fatalf("said:\n%s\nwant:\n%s", said, want)
	}
	words, err := shellWords(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(said, "To try again, run:")), "aweb "))
	if err != nil {
		t.Fatal(err)
	}
	c, rest, err := newRootCommand(io.Discard, io.Discard).Find(words)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ParseFlags(rest); err != nil {
		t.Fatalf("%q does not parse: %v", said, err)
	}
	if !personRequested(c) || c.Flag("human").Value.String() != selected.ID || c.Flag("human-domain").Value.String() != selected.Domain {
		t.Fatalf("%q does not name the person who joined", said)
	}
}
