package main

import (
	"strings"
	"testing"
	"time"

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

// The agent's proof of itself is kept only when it proves that agent, and for
// parentCheckLife at most. A line of another key never reads it as its own.
func TestParentChecksKeepOnlyTheAgentsOwnProof(t *testing.T) {
	const self, other, person = "did:key:z6MkSelf", "did:key:z6MkOther", "did:aw:person"
	at := time.Unix(1_800_000_000, 0)
	checks := &parentChecks{now: func() time.Time { return at }}
	for name, who := range map[string]whoAnswer{
		"a person":         checkedWho(self, "human", true, "verified"),
		"an invalid agent": checkedWho(self, "agent", false, "revoked"),
		"another agent":    checkedWho(other, "agent", true, "verified"),
		"unread evidence":  checkedWho(self, "", false, "unavailable"),
	} {
		checks.keepSelf(who, self)
		if _, kept := checks.selfProof(); kept {
			t.Fatalf("%s was kept as the agent's proof", name)
		}
	}
	proof := checkedWho(self, "agent", true, "verified")
	proof.HumanID = ptrTo(person)
	checks.keepSelf(proof, self)
	kept, ok := checks.selfProof()
	if !ok {
		t.Fatal("the agent's own proof was not kept")
	}
	if got, _ := parentAgentProof(kept, self, *kept.HumanID == person); got != parentProven {
		t.Fatalf("the kept proof reads %v for its own agent; want proven", got)
	}
	if got, _ := parentAgentProof(kept, other, *kept.HumanID == person); got != parentRefused {
		t.Fatalf("the kept proof reads %v for a line of another key; want refused", got)
	}
	at = at.Add(parentCheckLife)
	if _, ok := checks.selfProof(); ok {
		t.Fatal("the proof was kept for parentCheckLife")
	}
	var none *parentChecks
	none.keepSelf(proof, self)
	if _, ok := none.selfProof(); ok {
		t.Fatal("a client with no checks kept a proof")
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
