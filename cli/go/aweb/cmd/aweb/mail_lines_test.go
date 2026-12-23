package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// Two conversation IDs that a test names as parents.
const (
	testParentUUID1 = "11111111-2222-4333-8444-555555555555"
	testParentUUID2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

// plainMailOf is a signed plain mail of a thread, as threadMailOf is an act.
func plainMailOf(id string, from, to threadIdentity, body string) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID,
		ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: "thread", Body: body,
	})
	return awid.InboxMessage{
		MessageID: id, ConversationID: "thread",
		FromDID: from.did, FromStableID: from.stableID,
		Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		CreatedAt: "2026-12-19T10:00:00Z",
	}
}

// helperWorld is personAndHelper's world, with each side's commands also in
// text, as a reader sees them.
type helperWorld struct {
	w                     personTeamWorld
	agent, person         func(...string) commandRun
	agentText, personText func(...string) commandRun
	// newAgent joins one more agent of the person to the team, under the
	// same machine, and gives its mail command, in JSON and in text.
	newAgent func(name string) (mail, mailText func(...string) commandRun)
}

func newHelperWorld(t *testing.T, ctx context.Context) helperWorld {
	t.Helper()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := new(int)
	w.asPerson(t, prompts)
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	resolver := w.op.stack.TXTResolver()
	text := func(args ...string) commandRun {
		var stdout, stderr bytes.Buffer
		exit := runCLI(args, &stdout, &stderr)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	mailOf := func(seat standinghome.Home) func(...string) commandRun {
		return func(args ...string) commandRun {
			return runCommandLine(t, resolver, seat.Root, append([]string{"mail"}, args...)...)
		}
	}
	mailTextOf := func(seat standinghome.Home) func(...string) commandRun {
		return func(args ...string) commandRun {
			t.Helper()
			previous := teamServiceResolver
			teamServiceResolver = resolver
			defer func() { teamServiceResolver = previous }()
			return text(append([]string{"--identity-home", seat.Root, "mail"}, args...)...)
		}
	}
	return helperWorld{
		w:     w,
		agent: mailOf(seat),
		newAgent: func(name string) (func(...string) commandRun, func(...string) commandRun) {
			t.Helper()
			other := w.person.seatUnderMachine(t, ctx, machine, machineID)
			joined(t, ctx, w.op, other, name)
			return mailOf(other), mailTextOf(other)
		},
		// The person's commands find the test stack's registry through its
		// DNS too: the person's read of a parent line checks the agent's ID
		// against the registry of the agent's domain (verifiedParentAgent).
		person: func(args ...string) commandRun {
			defer withTeamServiceResolver(resolver)()
			return w.personRun(t, prompts, append([]string{"mail"}, args...)...)
		},
		agentText: mailTextOf(seat),
		personText: func(args ...string) commandRun {
			t.Helper()
			defer withTeamServiceResolver(resolver)()
			return text(append(append([]string{"mail"}, args...), "--human", w.person.Person.StableID, "--human-domain", w.person.Domain)...)
		},
	}
}

// withTeamServiceResolver makes resolver the DNS of the commands that run
// until the function it gives back is called.
func withTeamServiceResolver(resolver awid.TXTResolver) func() {
	previous := teamServiceResolver
	teamServiceResolver = resolver
	return func() { teamServiceResolver = previous }
}

func (r commandRun) ok(t *testing.T) string {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d: %s %s", r.exit, r.stdout, r.stderr)
	}
	return string(r.stdout)
}

// threadItem is a thread of `mail threads --state --json`.
func threadItem(t *testing.T, run commandRun, conversation string) mailThreadItem {
	t.Helper()
	var page mailThreadsAnswer
	if run.exit != 0 || json.Unmarshal(run.stdout, &page) != nil {
		t.Fatalf("threads: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	for _, item := range page.Conversations {
		if item.ConversationID == conversation {
			return item
		}
	}
	t.Fatalf("thread %s is not listed: %s", conversation, run.stdout)
	return mailThreadItem{}
}
