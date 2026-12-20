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
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	if proof, code := parentAgentProof(unread, "did:aw:refused", true, call.err); proof != parentLineUnverified || code != http.StatusTooManyRequests {
		t.Fatalf("the line's answer is %v, HTTP %d; want unverified, HTTP 429", proof, code)
	}
}

// Only an answer that the sender is the agent gives a parent. A definite
// answer that it is not (a person, a revoked agent, another ID, the agent of
// another pair) is refused; evidence that could not be read is unverified.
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
		{"unread evidence", checkedWho(sender, "", false, string(awid.IDChainOutcomeUnavailable)), true, parentLineUnverified},
	} {
		got, code := parentAgentProof(c.who, sender, c.paired, nil)
		if got != c.want || code != 0 {
			t.Errorf("%s: %v, HTTP %d; want %v, and no HTTP status", c.name, got, code, c.want)
		}
	}
}

// The HTTP status of a failed read is kept when its answer was one, and only
// the number: never the text of the error.
func TestFailedReadHTTPStatus(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"the rate limit", &awid.RegistryError{StatusCode: http.StatusTooManyRequests, Detail: "slow down"}, http.StatusTooManyRequests},
		{"the limit, wrapped", fmt.Errorf("status: %w", &awid.RegistryError{StatusCode: http.StatusTooManyRequests}), http.StatusTooManyRequests},
		{"another HTTP status", &awid.RegistryError{StatusCode: http.StatusServiceUnavailable, Detail: "down"}, http.StatusServiceUnavailable},
		{"no answer", errors.New("dial tcp: connection refused"), 0},
		{"no failure known", nil, 0},
	} {
		if got := failedReadHTTPStatus(c.err); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

const (
	firstParent  = "11111111-1111-4111-8111-111111111111"
	secondParent = "22222222-2222-4222-8222-222222222222"
)

// Test 1: a first read that fails on a thread's only parent line gives no
// parent, and parent_unverified names the line, with its status and the
// HTTP status of the failed read. The line stays mail; the thread's unknown,
// its questions and its acts are untouched.
func TestAFirstReadFailureOnTheOnlyParentLine(t *testing.T) {
	c, indexed, person, _, newer := parentFoldWorld(t)
	answerParentLines(t, map[string]parentProof{"did:key:agent-newer": parentLineUnverified})
	rows := []awid.InboxMessage{parentMailOf("m1", newer, person, "parent: "+firstParent)}
	state := threadState{Questions: []threadQuestion{}}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	want := *unverifiedParent("m1", http.StatusTooManyRequests)
	if state.ParentConversationID != "" || state.ParentUnverified == nil || *state.ParentUnverified != want {
		t.Fatalf("the person reads parent %q, unverified %+v; want none, and %+v", state.ParentConversationID, state.ParentUnverified, want)
	}
	if state.Unknown != "" || unknownThread(state) != nil {
		t.Fatalf("a parent line that could not be verified made the thread unknown: %q", state.Unknown)
	}
	if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 {
		t.Fatal("the line that could not be verified was taken out of the mail")
	}
	// The one place of the field's name and shape in the tests.
	if field := parentFieldJSON(t, state); field != `{"message_id":"m1","status":"verification_stale","http_status":429}` {
		t.Fatalf("the JSON state's parent field is %s", field)
	}
	if shown := formatThreadState(state); !strings.Contains(shown, "Parent line m1 could not be verified now (verification_stale, HTTP 429)") {
		t.Fatalf("the text does not name the line that could not be verified:\n%s", shown)
	}
}

// Test 2: a later valid parent line, whether it sets or clears the parent,
// clears parent_unverified. A later line that is no setting or clear does
// not.
func TestALaterValidParentLineClearsTheUnverifiedOne(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnverified})
	unverified := parentMailOf("m1", newer, person, "parent: "+firstParent)
	for later, parent := range map[string]string{"parent: " + secondParent: secondParent, "parent: none": ""} {
		state := threadState{}
		foldThreadParents(context.Background(), c, "thread", []awid.InboxMessage{unverified, parentMailOf("m2", older, person, later)}, indexed, &state)
		if state.ParentConversationID != parent || state.ParentUnverified != nil {
			t.Fatalf("after a verified %q the person reads parent %q, unverified %+v; want %q, and nothing unverified", later, state.ParentConversationID, state.ParentUnverified, parent)
		}
		if field := parentFieldJSON(t, state); field != "null" {
			t.Fatalf("the JSON state's parent field is %s; want null", field)
		}
	}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", []awid.InboxMessage{unverified, parentMailOf("m2", older, person, "parent: soon")}, indexed, &state)
	if state.ParentUnverified == nil || state.ParentUnverified.MessageID != "m1" {
		t.Fatalf("after a verified line that is no setting or clear the person reads unverified %+v; want m1", state.ParentUnverified)
	}
	// A line that is no setting or clear sets nothing, verified or not.
	state = threadState{}
	foldThreadParents(context.Background(), c, "thread", []awid.InboxMessage{parentMailOf("m3", newer, person, "parent: soon")}, indexed, &state)
	if state.ParentUnverified != nil {
		t.Fatalf("an invalid line that could not be verified gives %+v; want nothing unverified", state.ParentUnverified)
	}
}

// Test 3: a definite answer that the sender is not the thread's agent leaves
// its line as ordinary mail: the parent stays as it was, and
// parent_unverified stays null.
func TestANonAgentParentLineLeavesOrdinaryMail(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineRefused})
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: "+firstParent),
		parentMailOf("m2", newer, person, "parent: "+secondParent),
	}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	if state.ParentConversationID != firstParent || state.ParentUnverified != nil || state.Unknown != "" {
		t.Fatalf("the person reads parent %q, unverified %+v, unknown %q; want %q, and nothing else", state.ParentConversationID, state.ParentUnverified, state.Unknown, firstParent)
	}
	if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 || visible[0].MessageID != "m2" {
		t.Fatalf("the mail shown is %d rows; want only m2, the refused line", len(visible))
	}
}

// Test 4: with an older verified parent, a newer setting or clear that could
// not be verified sets parent_unverified, and parent_conversation_id stays
// the last verified parent. Here the agent's key changed between its lines,
// and only the new key's check could not be made.
func TestANewerParentLineThatCannotBeVerifiedKeepsTheOlderParent(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnverified})
	for _, newest := range []string{"parent: " + secondParent, "parent: none"} {
		rows := []awid.InboxMessage{
			parentMailOf("m1", older, person, "parent: "+firstParent),
			parentMailOf("m2", newer, person, newest),
		}
		state := threadState{Questions: []threadQuestion{}}
		foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
		if state.ParentConversationID != firstParent || state.ParentUnverified == nil || state.ParentUnverified.MessageID != "m2" {
			t.Fatalf("after a %q that could not be verified the person reads parent %q, unverified %+v; want the last verified parent %q, and m2 unverified", newest, state.ParentConversationID, state.ParentUnverified, firstParent)
		}
		raw, err := json.Marshal(state)
		if err != nil || !strings.Contains(string(raw), `"parent_conversation_id":"`+firstParent+`"`) || parentFieldJSON(t, state) == "null" {
			t.Fatalf("the JSON state is %s (%v); want the parent beside the parent field", raw, err)
		}
		if shown := formatThreadState(state); !strings.Contains(shown, "Parent: "+firstParent+"\n"+state.ParentUnverified.text()) {
			t.Fatalf("the text does not say, under the parent, that m2 could not be verified:\n%s", shown)
		}
	}
}

// The agent's own read of its line: a failed check of itself (here, a home
// with no identity) sets parent_unverified, and never drops the line
// silently.
func TestTheAgentsOwnFailedCheckSetsTheUnverifiedLine(t *testing.T) {
	c, indexed, person, older, _ := parentFoldWorld(t)
	c.person = nil
	c.Client.SetStableID(older.stableID)
	c.Home = standinghome.Home{Root: t.TempDir()}
	rows := []awid.InboxMessage{parentMailOf("m1", older, person, "parent: "+firstParent)}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	want := *unverifiedParent("m1", 0)
	if state.ParentConversationID != "" || state.ParentUnverified == nil || *state.ParentUnverified != want {
		t.Fatalf("the agent reads parent %q, unverified %+v; want none, and %+v", state.ParentConversationID, state.ParentUnverified, want)
	}
}

// parentFieldJSON is the parent field of state's JSON, as it is printed.
func parentFieldJSON(t *testing.T, state threadState) string {
	t.Helper()
	var fields map[string]json.RawMessage
	raw, err := json.Marshal(state)
	if err == nil {
		err = json.Unmarshal(raw, &fields)
	}
	field, ok := fields["parent_unverified"]
	if err != nil || !ok {
		t.Fatalf("the JSON state %s has no parent field (%v)", raw, err)
	}
	return string(field)
}

// answerParentLines gives each sender key's answer to the parent check until
// the test ends; an unverified answer comes with the registry's 429.
func answerParentLines(t *testing.T, answers map[string]parentProof) {
	t.Helper()
	previous := checkParentLine
	checkParentLine = func(_ context.Context, _ messaging, message awid.InboxMessage, _, _ string) (parentProof, int) {
		proof, ok := answers[message.FromDID]
		if !ok {
			t.Errorf("no answer for the line %s of %s", message.MessageID, message.FromDID)
		}
		if proof == parentLineUnverified {
			return proof, http.StatusTooManyRequests
		}
		return proof, 0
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
