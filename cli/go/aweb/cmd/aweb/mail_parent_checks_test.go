package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// A command keeps one status reader for each checked registry authority, so
// that a list of threads reuses what the registry answered. A reader lives
// parentStatusLife at most, so a long-lived process reads again.
func TestParentStatusKeepsOneReaderForEachAuthority(t *testing.T) {
	made := 0
	previous := newParentStatus
	newParentStatus = func(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) parentEvidence {
		made++
		return previous(registry, domain, authority)
	}
	t.Cleanup(func() { newParentStatus = previous })
	at := time.Unix(1_800_000_000, 0)
	status := &parentStatus{now: func() time.Time { return at }}
	const registry, domain = "https://registry.one.test", "one.test"
	authority := awid.DomainAuthority{ControllerDID: "did:key:z6MkOne", RegistryURL: registry, DNSName: "_awid.one.test"}
	read := func(registry, domain string, authority awid.DomainAuthority) *parentStatusReader {
		t.Helper()
		reader, err := status.reader(registry, domain, authority)
		if err != nil || reader == nil {
			t.Fatalf("reader(%s, %s): %v", registry, domain, err)
		}
		return reader
	}

	first := read(registry, domain, authority)
	if again := read(registry, domain, authority); again != first || made != 1 {
		t.Fatalf("the same authority made %d readers; want the first one again", made)
	}
	other := authority
	other.ControllerDID = "did:key:z6MkOther"
	for name, reader := range map[string]*parentStatusReader{
		"another domain":    read(registry, "two.test", authority),
		"another authority": read(registry, domain, other),
		"another registry":  read("https://registry.two.test", domain, authority),
	} {
		if reader == first {
			t.Fatalf("%s reused the first authority's reader", name)
		}
	}
	at = at.Add(parentStatusLife - time.Second)
	if read(registry, domain, authority) != first {
		t.Fatal("a reader younger than parentStatusLife was not reused")
	}
	at = at.Add(time.Second)
	if read(registry, domain, authority) == first {
		t.Fatal("a reader of parentStatusLife was reused")
	}

	// A client with no parentStatus keeps nothing and still reads.
	var none *parentStatus
	if reader, err := none.reader(registry, domain, authority); err != nil || reader == nil {
		t.Fatalf("no parentStatus: %v", err)
	}
}

// One command asks the registry once for each distinct status request: the
// evidence of a request that was read is reused, and so is the failure of one
// that could not be read, with the HTTP status the registry gave. Another
// request is asked for itself.
func TestParentStatusReadsEachRequestOnce(t *testing.T) {
	var asked atomic.Int64
	var refuse atomic.Bool
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/id-certificates/status" {
			http.NotFound(w, r)
			return
		}
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if refuse.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":{"code":"rate_limited","message":"too many requests"}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(registry.Close)
	const domain = "one.test"
	authority := awid.DomainAuthority{ControllerDID: "did:key:z6MkOne", RegistryURL: registry.URL, DNSName: "_awid.one.test"}
	status := &parentStatus{}
	reader, err := status.reader(registry.URL, domain, authority)
	if err != nil {
		t.Fatal(err)
	}
	subject := func(id string) awid.IDChainSubject { return awid.IDChainSubject{ID: id, DIDKey: "did:key:z6MkAgent"} }
	read := func(id string) error {
		t.Helper()
		_, err := reader.read(context.Background(), nil, subject(id), domain)
		return err
	}

	for range 2 {
		if err := read("did:aw:agent"); err != nil {
			t.Fatalf("a read of the registry failed: %v", err)
		}
	}
	if got := asked.Load(); got != 1 {
		t.Fatalf("two reads of one request asked the registry %d times; want once", got)
	}
	_ = read("did:aw:other")
	if got := asked.Load(); got != 2 {
		t.Fatalf("another request asked the registry %d times in all; want 2", got)
	}

	refuse.Store(true)
	_ = read("did:aw:refused")
	kept := read("did:aw:refused")
	if got := asked.Load(); got != 3 {
		t.Fatalf("two reads of one refused request asked the registry %d times in all; want 3", got)
	}
	if code, ok := awid.HTTPStatusCode(kept); !ok || code != http.StatusTooManyRequests {
		t.Fatalf("the kept failure is %v (HTTP %d, %t); want the registry's 429", kept, code, ok)
	}
	// The kept evidence stays: a request that was read is not asked again.
	_ = read("did:aw:agent")
	if got := asked.Load(); got != 3 {
		t.Fatalf("a request that was read asked the registry again (%d in all)", got)
	}

	// The check of one line sees its read's failure, for the line's reason.
	call := &parentStatusCall{reader: reader}
	if evidence := call.IDChainEvidence(context.Background(), nil, subject("did:aw:refused"), domain); evidence == nil || len(evidence.Status) != 0 {
		t.Fatalf("a failed read gave the evidence %+v; want the empty evidence of a read that failed", evidence)
	}
	unread := checkedWho("did:aw:refused", "", false, string(awid.IDChainOutcomeUnavailable))
	if proof, reason := parentAgentProof(unread, "did:aw:refused", true, call.err); proof != parentLineUnchecked || reason != "registry_limited" {
		t.Fatalf("the line's answer is %v, %q; want unchecked, registry_limited", proof, reason)
	}
}

// Only an answer that the sender is the agent gives a parent. A definite
// answer that it is not (a person, a revoked agent, another ID, the agent of
// another pair) is refused; evidence that could not be read is unchecked.
func TestParentAgentProof(t *testing.T) {
	const sender = "did:key:z6MkAgent"
	for _, c := range []struct {
		name   string
		who    whoAnswer
		paired bool
		want   parentProof
	}{
		{"the agent", checkedWho(sender, "agent", true, "verified"), true, parentLineProven},
		{"the agent of another pair", checkedWho(sender, "agent", true, "verified"), false, parentLineRefused},
		{"another sender", checkedWho("did:key:z6MkOther", "agent", true, "verified"), true, parentLineRefused},
		{"a person", checkedWho(sender, "human", true, "verified"), true, parentLineRefused},
		{"a revoked agent", checkedWho(sender, "agent", false, "revoked"), true, parentLineRefused},
		{"unread evidence", checkedWho(sender, "", false, string(awid.IDChainOutcomeUnavailable)), true, parentLineUnchecked},
	} {
		got, reason := parentAgentProof(c.who, sender, c.paired, nil)
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if want := map[bool]string{true: parentRegistryUnreachable, false: ""}[got == parentLineUnchecked]; reason != want {
			t.Errorf("%s: reason %q, want %q", c.name, reason, want)
		}
	}
}

// A reason is one fixed word: the registry's rate limit, or any other read
// that failed. It never holds the text of the error.
func TestUncheckedParentReasons(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"the rate limit", &awid.RegistryError{StatusCode: http.StatusTooManyRequests, Detail: "slow down"}, parentRegistryLimited},
		{"the limit, wrapped", fmt.Errorf("status: %w", &awid.RegistryError{StatusCode: http.StatusTooManyRequests}), parentRegistryLimited},
		{"another HTTP status", &awid.RegistryError{StatusCode: http.StatusServiceUnavailable, Detail: "down"}, parentRegistryUnreachable},
		{"no answer", errors.New("dial tcp: connection refused"), parentRegistryUnreachable},
		{"no failure known", nil, parentRegistryUnreachable},
	} {
		if got := uncheckedParentReason(c.err); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Test 1 of the rule: a newer parent line that cannot be checked keeps the
// last verified parent and says so; with no verified parent before it, the
// thread has none, and says so. The line stays mail, the questions and the
// thread's acts are untouched, and a verified line after it ends the
// uncertainty. Here the agent's key changed between its lines, and only the
// new key's check could not be made.
func TestANewerParentLineThatCannotBeCheckedKeepsTheOlderParent(t *testing.T) {
	const first, second = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	c, indexed, person, older, newer := parentFoldWorld(t)
	answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnchecked})
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: "+first),
		parentMailOf("m2", newer, person, "parent: "+second),
	}
	state := threadState{Questions: []threadQuestion{}}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	want := &uncheckedParentLine{MessageID: "m2", Reason: "registry_limited"}
	// parent_conversation_id stays the last verified parent beside it.
	if state.ParentConversationID != first || state.ParentUnchecked == nil || *state.ParentUnchecked != *want {
		t.Fatalf("the person reads parent %q, unchecked %+v; want the last verified parent %q, and m2 unchecked", state.ParentConversationID, state.ParentUnchecked, first)
	}
	if raw, err := json.Marshal(state); err != nil || !strings.Contains(string(raw), `"parent_conversation_id":"`+first+`"`) {
		t.Fatalf("the JSON state is %s (%v); want parent_conversation_id %s beside parent_unchecked", raw, err, first)
	}
	if state.Unknown != "" || unknownThread(state) != nil {
		t.Fatalf("a parent line that could not be checked made the thread unknown: %q", state.Unknown)
	}
	if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 || visible[0].MessageID != "m2" {
		t.Fatalf("the mail shown is %d rows; want only m2, the line that could not be checked", len(visible))
	}
	shown := formatThreadState(state)
	if !strings.Contains(shown, "Parent: "+first+"\nParent line m2 could not be checked now (registry_limited)") {
		t.Fatalf("the text does not name the parent and, under it, the line that could not be checked:\n%s", shown)
	}
	raw, err := json.Marshal(state)
	if err != nil || !strings.Contains(string(raw), `"parent_unchecked":{"message_id":"m2","reason":"registry_limited"}`) {
		t.Fatalf("the JSON state is %s (%v); want parent_unchecked", raw, err)
	}

	// A clear that could not be checked takes no verified parent away.
	state = threadState{}
	foldThreadParents(context.Background(), c, "thread", []awid.InboxMessage{rows[0], parentMailOf("m5", newer, person, "parent: none")}, indexed, &state)
	if state.ParentConversationID != first || state.ParentUnchecked == nil || state.ParentUnchecked.MessageID != "m5" {
		t.Fatalf("after a parent: none that could not be checked the person reads parent %q, unchecked %+v; want %q, and m5 unchecked", state.ParentConversationID, state.ParentUnchecked, first)
	}

	// With no verified parent before it: none, and the line named.
	state = threadState{}
	foldThreadParents(context.Background(), c, "thread", rows[1:], indexed, &state)
	if state.ParentConversationID != "" || state.ParentUnchecked == nil || state.ParentUnchecked.MessageID != "m2" {
		t.Fatalf("with no older parent the person reads parent %q, unchecked %+v; want none, and m2 unchecked", state.ParentConversationID, state.ParentUnchecked)
	}

	// A verified line after it sets or clears the parent: nothing is unchecked.
	for _, later := range []string{"none", first} {
		state = threadState{}
		foldThreadParents(context.Background(), c, "thread", append(rows[:2:2], parentMailOf("m3", older, person, "parent: "+later)), indexed, &state)
		if state.ParentUnchecked != nil || (later == first) != (state.ParentConversationID == first) {
			t.Fatalf("after a verified %q the person reads parent %q, unchecked %+v; want no unchecked line", later, state.ParentConversationID, state.ParentUnchecked)
		}
	}

	// A line that is no setting or clear says nothing, checked or not.
	state = threadState{}
	foldThreadParents(context.Background(), c, "thread", []awid.InboxMessage{rows[0], parentMailOf("m4", newer, person, "parent: soon")}, indexed, &state)
	if state.ParentConversationID != first || state.ParentUnchecked != nil {
		t.Fatalf("after an invalid line the person reads parent %q, unchecked %+v; want %q, and nothing unchecked", state.ParentConversationID, state.ParentUnchecked, first)
	}
}

// Test 3 of the rule: a definite answer that the sender is not the thread's
// agent leaves its line as ordinary mail: the parent stays as it was, and
// nothing is unchecked.
func TestANonAgentParentLineLeavesOrdinaryMail(t *testing.T) {
	const first = "11111111-1111-4111-8111-111111111111"
	c, indexed, person, older, newer := parentFoldWorld(t)
	answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineRefused})
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: "+first),
		parentMailOf("m2", newer, person, "parent: 22222222-2222-4222-8222-222222222222"),
	}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	if state.ParentConversationID != first || state.ParentUnchecked != nil || state.Unknown != "" {
		t.Fatalf("the person reads parent %q, unchecked %+v, unknown %q; want %q, and nothing else", state.ParentConversationID, state.ParentUnchecked, state.Unknown, first)
	}
	if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 || visible[0].MessageID != "m2" {
		t.Fatalf("the mail shown is %d rows; want only m2, the refused line", len(visible))
	}
}

// answerParentLines gives each sender key's answer to the parent check until
// the test ends; an unchecked answer comes with the registry's 429.
func answerParentLines(t *testing.T, answers map[string]parentProof) {
	t.Helper()
	previous := checkParentLine
	checkParentLine = func(_ context.Context, _ messaging, message awid.InboxMessage, _, _ string) (parentProof, string) {
		proof, ok := answers[message.FromDID]
		if !ok {
			t.Errorf("no answer for the line %s of %s", message.MessageID, message.FromDID)
		}
		if proof == parentLineUnchecked {
			return proof, "registry_limited"
		}
		return proof, ""
	}
	t.Cleanup(func() { checkParentLine = previous })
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
	// No request may leave: the test's answers decide every line.
	raw, err := awid.New("http://127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	c = messaging{Client: &aweb.Client{Client: raw}, person: &humanSigningSession{}, parentStatus: &parentStatus{}}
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
