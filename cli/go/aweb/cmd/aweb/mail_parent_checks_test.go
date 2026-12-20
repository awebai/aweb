package main

import (
	"context"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// A command keeps one status reader for each pinned domain and authority, so
// that a list of threads asks the registry once for each sender's domain. A
// reader lives parentCheckLife at most, so a long-lived process reads again.
func TestParentChecksKeepOneStatusReaderForEachDomain(t *testing.T) {
	made := 0
	previous := newParentStatus
	newParentStatus = func(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) *awid.IDStatusClient {
		made++
		return previous(registry, domain, authority)
	}
	t.Cleanup(func() { newParentStatus = previous })
	at := time.Unix(1_800_000_000, 0)
	checks := &parentChecks{now: func() time.Time { return at }}
	const registry, domain = "https://registry.one.test", "one.test"
	authority := awid.DomainAuthority{ControllerDID: "did:key:z6MkOne", RegistryURL: registry, DNSName: "_awid.one.test"}
	read := func(registry, domain string, authority awid.DomainAuthority) *awid.IDStatusClient {
		t.Helper()
		status, err := checks.statusFor(registry, domain, authority)
		if err != nil || status == nil {
			t.Fatalf("statusFor(%s, %s): %v", registry, domain, err)
		}
		return status
	}

	first := read(registry, domain, authority)
	if again := read(registry, domain, authority); again != first || made != 1 {
		t.Fatalf("the same domain made %d readers; want the first one again", made)
	}
	other := authority
	other.ControllerDID = "did:key:z6MkOther"
	for name, status := range map[string]*awid.IDStatusClient{
		"another domain":    read(registry, "two.test", authority),
		"another authority": read(registry, domain, other),
		"another registry":  read("https://registry.two.test", domain, authority),
	} {
		if status == first {
			t.Fatalf("%s reused the first domain's reader", name)
		}
	}
	at = at.Add(parentCheckLife - time.Second)
	if read(registry, domain, authority) != first {
		t.Fatal("a reader younger than parentCheckLife was not reused")
	}
	at = at.Add(time.Second)
	if read(registry, domain, authority) == first {
		t.Fatal("a reader of parentCheckLife was reused")
	}

	// A client with no checks keeps nothing and still reads.
	var none *parentChecks
	if status, err := none.statusFor(registry, domain, authority); err != nil || status == nil {
		t.Fatalf("no checks: %v", err)
	}
}

// A command keeps one answer for each exact signed sender and the participant
// it was checked against: a check that could not be made too, so the command
// does not ask again. An answer lives parentCheckLife at most.
func TestParentChecksKeepOneAnswerForEachSender(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	checks := &parentChecks{now: func() time.Time { return at }}
	asked := 0
	unchecked := func() (parentProof, string) { asked++; return parentUnchecked, "evidence_unavailable" }
	key := parentSenderKey{did: "did:key:z6MkAgent", stableID: "did:aw:agent", other: "did:aw:person"}

	for range 2 {
		if proof, reason := checks.verdict(key, unchecked); proof != parentUnchecked || reason != "evidence_unavailable" {
			t.Fatalf("the kept answer is %v (%s); want unchecked, with its reason", proof, reason)
		}
	}
	if asked != 1 {
		t.Fatalf("a failed check was made %d times in one command; want once", asked)
	}
	for name, other := range map[string]parentSenderKey{
		"another key":         {did: "did:key:z6MkOther", stableID: key.stableID, other: key.other},
		"another stable ID":   {did: key.did, stableID: "did:aw:other", other: key.other},
		"another participant": {did: key.did, stableID: key.stableID, other: "did:aw:someone"},
	} {
		before := asked
		checks.verdict(other, unchecked)
		if asked != before+1 {
			t.Fatalf("%s took the first sender's answer", name)
		}
	}
	at = at.Add(parentCheckLife - time.Second)
	checks.verdict(key, unchecked)
	if asked != 4 {
		t.Fatal("an answer younger than parentCheckLife was asked again")
	}
	at = at.Add(time.Second)
	checks.verdict(key, unchecked)
	if asked != 5 {
		t.Fatal("an answer of parentCheckLife was kept")
	}
}

// A line that could not be checked makes the parent unknown, never absent:
// the parent of the proven line before it stays. Here the agent's key changed
// between its two lines, and only the new key's check could not be made.
func TestAParentLineThatCannotBeCheckedKeepsTheOlderParent(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: 11111111-1111-4111-8111-111111111111"),
		parentMailOf("m2", newer, person, "parent: 22222222-2222-4222-8222-222222222222"),
	}
	c.parentChecks.verdicts = map[parentSenderKey]parentVerdict{
		{older.did, older.stableID, person.stableID}: {proof: parentProven, at: time.Now()},
		{newer.did, newer.stableID, person.stableID}: {proof: parentUnchecked, reason: "evidence_unavailable", at: time.Now()},
	}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	if state.ParentConversationID != "11111111-1111-4111-8111-111111111111" || !state.parentUnknown ||
		!strings.Contains(state.Unknown, "parent line m2 cannot be checked now (evidence_unavailable)") {
		t.Fatalf("the person reads parent %q, unknown %q; want the older parent, and the newer line unknown", state.ParentConversationID, state.Unknown)
	}

	// A proven line after it decides the parent: nothing is unknown.
	rows = append(rows, parentMailOf("m3", older, person, "parent: none"))
	state = threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	if state.ParentConversationID != "" || state.Unknown != "" {
		t.Fatalf("after a newer proven line the person reads parent %q, unknown %q; want none, and nothing unknown", state.ParentConversationID, state.Unknown)
	}
}

// A definite answer that the sender is not the thread's agent (revoked, a
// mismatch, a kind that is not agent) still drops its line: the parent stays
// as it was, and nothing is unknown.
func TestANonAgentParentLineStillCountsForNothing(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: 11111111-1111-4111-8111-111111111111"),
		parentMailOf("m2", newer, person, "parent: 22222222-2222-4222-8222-222222222222"),
	}
	c.parentChecks.verdicts = map[parentSenderKey]parentVerdict{
		{older.did, older.stableID, person.stableID}: {proof: parentProven, at: time.Now()},
		{newer.did, newer.stableID, person.stableID}: {proof: parentRefused, at: time.Now()},
	}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	if state.ParentConversationID != "11111111-1111-4111-8111-111111111111" || state.Unknown != "" || state.parentUnknown {
		t.Fatalf("the person reads parent %q, unknown %q; want the older parent, and nothing unknown", state.ParentConversationID, state.Unknown)
	}
}

// parentFoldWorld is the person's reader of the thread "thread" with its
// agent, whose key changed: older and newer are the agent's two keys.
func parentFoldWorld(t *testing.T) (c messaging, indexed *awid.ConversationItem, person, older, newer threadIdentity) {
	t.Helper()
	person = threadIdentity{did: "did:key:person", stableID: "did:aw:person"}
	older = threadIdentity{did: "did:key:agent-older", stableID: "did:aw:agent"}
	newer = threadIdentity{did: "did:key:agent-newer", stableID: "did:aw:agent"}
	indexed = &awid.ConversationItem{
		ConversationType: "mail", ConversationID: "thread",
		ParticipantDetails: []awid.ConversationParticipant{
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: person.stableID}},
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: older.stableID}},
		},
	}
	// No request may leave: the kept answers decide every line.
	raw, err := awid.New("http://127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	c = messaging{Client: &aweb.Client{Client: raw}, person: &humanSigningSession{}, parentChecks: &parentChecks{}}
	c.Client.SetStableID(person.stableID)
	return c, indexed, person, older, newer
}

// parentMailOf is a signed plain mail of the thread "thread".
func parentMailOf(id string, from, to threadIdentity, body string) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID,
		ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: "thread", Body: body,
	})
	return awid.InboxMessage{
		MessageID: id, ConversationID: "thread",
		FromDID: from.did, FromStableID: from.stableID,
		Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		CreatedAt: "2026-12-20T10:00:00Z",
	}
}

// Only a proven agent is a parent; evidence that could not be read is no
// answer, and anything else counts for nothing.
func TestParentAgentProof(t *testing.T) {
	const sender = "did:key:z6MkAgent"
	for _, c := range []struct {
		name   string
		who    whoAnswer
		paired bool
		want   parentProof
	}{
		{"the agent", checkedWho(sender, "agent", true, "verified"), true, parentProven},
		{"the agent of another pair", checkedWho(sender, "agent", true, "verified"), false, parentRefused},
		{"another sender", checkedWho("did:key:z6MkOther", "agent", true, "verified"), true, parentRefused},
		{"a person", checkedWho(sender, "human", true, "verified"), true, parentRefused},
		{"a revoked agent", checkedWho(sender, "agent", false, "revoked"), true, parentRefused},
		{"unread evidence", checkedWho(sender, "", false, string(awid.IDChainOutcomeUnavailable)), true, parentUnchecked},
	} {
		got, reason := parentAgentProof(c.who, sender, c.paired)
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if got == parentUnchecked && reason != "evidence_unavailable" {
			t.Errorf("%s: reason %q, want the check's reason", c.name, reason)
		}
	}
}

// A parent that cannot be told leaves the questions told and the acts open;
// questions that cannot be told stop both, as before.
func TestAParentThatCannotBeToldLeavesTheQuestions(t *testing.T) {
	text := "What?"
	open := threadQuestion{MessageID: "q1", To: "did:aw:person", Text: &text, Choices: []string{"Yes"}, State: questionOpen}
	parent := threadState{
		Questions:            []threadQuestion{open},
		ParentConversationID: "11111111-1111-4111-8111-111111111111",
		Unknown:              "parent line m1 cannot be checked now (evidence_unavailable)",
		parentUnknown:        true,
	}
	if err := unknownThread(parent); err != nil {
		t.Fatalf("an act was refused for a parent that cannot be told: %v", err)
	}
	shown := formatThreadState(parent)
	for _, want := range []string{"Open question q1", "Parent: " + parent.ParentConversationID, "The parent cannot be told now: parent line m1"} {
		if !strings.Contains(shown, want) {
			t.Fatalf("the text does not say %q:\n%s", want, shown)
		}
	}
	questions := threadState{Questions: []threadQuestion{open}, Unknown: "message m2 cannot be checked (unverified)"}
	if err := unknownThread(questions); err == nil {
		t.Fatal("an act went on while the questions cannot be told")
	}
	if shown := formatThreadState(questions); !strings.HasPrefix(shown, "What this thread's questions have come to cannot be told now") {
		t.Fatalf("questions that cannot be told read:\n%s", shown)
	}
}

func checkedWho(id, kind string, valid bool, outcome string) whoAnswer {
	who := whoAnswer{ID: id}
	who.Outcome = outcome
	if outcome == string(awid.IDChainOutcomeUnavailable) {
		who.Reason = "evidence_unavailable"
	}
	if kind != "" {
		who.Kind = ptrTo(kind)
	}
	if outcome != string(awid.IDChainOutcomeUnavailable) {
		who.IdentityValid = ptrTo(valid)
	}
	return who
}

func ptrTo[T any](v T) *T { return &v }
