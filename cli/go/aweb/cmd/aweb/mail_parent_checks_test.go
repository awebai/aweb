package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
// that could not be read. Another request is asked for itself. (The HTTP
// status of a failed read is kept with the failure, for logs; it is never
// in a thread's state.)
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

	// The check of one line gets the status client's empty evidence for a
	// read that failed, and the registry is not asked again.
	if evidence := reader.IDChainEvidence(context.Background(), nil, subject("did:aw:refused"), domain); evidence == nil || len(evidence.Status) != 0 {
		t.Fatalf("a failed read gave the evidence %+v; want the empty evidence of a read that failed", evidence)
	}
	if got := asked.Load(); got != 3 {
		t.Fatalf("the check of a refused request asked the registry again (%d in all)", got)
	}
}

// Only an answer that the sender is the agent gives a parent. A definite
// answer that it is not (a person, a revoked agent, another ID, the agent of
// another pair) is refused; evidence that could not be got is unavailable.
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
		{"evidence not got", checkedWho(sender, "", false, string(awid.IDChainOutcomeUnavailable)), true, parentLineUnavailable},
	} {
		if got := parentAgentProof(c.who, sender, c.paired); got != c.want {
			t.Errorf("%s: %v; want %v", c.name, got, c.want)
		}
	}
}

const (
	firstParent  = "11111111-1111-4111-8111-111111111111"
	secondParent = "22222222-2222-4222-8222-222222222222"
)

// Test 1: an unavailable line that is the only one gives parent_check, and
// no parent and no source. An unavailable "parent: none" is the same. The
// line stays mail; the thread's unknown, its questions and its acts are
// untouched.
func TestAnUnavailableOnlyParentLine(t *testing.T) {
	c, indexed, person, _, newer := parentFoldWorld(t)
	check := answerParentLines(t, map[string]parentProof{"did:key:agent-newer": parentLineUnavailable})
	for _, body := range []string{"parent: " + firstParent, "parent: none"} {
		rows := []awid.InboxMessage{parentMailOf("m1", newer, person, body)}
		state := threadState{Questions: []threadQuestion{}}
		foldParentLines(context.Background(), c, "thread", rows, indexed, &state, check)
		want := *unavailableParent("m1")
		if state.ParentConversationID != "" || state.ParentSourceID != "" || state.ParentCheck == nil || *state.ParentCheck != want {
			t.Fatalf("after an unavailable %q the person reads parent %q, source %q, check %+v; want none, none, and %+v", body, state.ParentConversationID, state.ParentSourceID, state.ParentCheck, want)
		}
		if state.Unknown != "" || unknownThread(state) != nil {
			t.Fatalf("an unavailable parent line made the thread unknown: %q", state.Unknown)
		}
		if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 {
			t.Fatal("the unavailable line was taken out of the mail")
		}
		// The one place of the fields' names and shape in the tests.
		fields := parentFieldsJSON(t, state)
		if fields["parent_check"] != `{"message_id":"m1","status":"unavailable"}` || fields["parent_source_id"] != "" || fields["parent_conversation_id"] != "" {
			t.Fatalf("the JSON state's parent fields are %v", fields)
		}
		if shown := formatThreadState(state); !strings.Contains(shown, "Parent line m1 could not be verified now (unavailable)") || strings.Contains(shown, "Parent: ") {
			t.Fatalf("the text does not name the unavailable line alone:\n%s", shown)
		}
	}
}

// Test 2: a verified clear, then an unavailable line: parent_check, no
// parent, and a source that names the clear.
func TestAVerifiedClearThenAnUnavailableLine(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	check := answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnavailable})
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: none"),
		parentMailOf("m2", newer, person, "parent: "+firstParent),
	}
	state := threadState{}
	foldParentLines(context.Background(), c, "thread", rows, indexed, &state, check)
	if state.ParentConversationID != "" || state.ParentSourceID != "m1" || state.ParentCheck == nil || state.ParentCheck.MessageID != "m2" {
		t.Fatalf("the person reads parent %q, source %q, check %+v; want none, m1, and m2", state.ParentConversationID, state.ParentSourceID, state.ParentCheck)
	}
	fields := parentFieldsJSON(t, state)
	if fields["parent_source_id"] != `"m1"` || fields["parent_check"] != `{"message_id":"m2","status":"unavailable"}` || fields["parent_conversation_id"] != "" {
		t.Fatalf("the JSON state's parent fields are %v", fields)
	}
	if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 || visible[0].MessageID != "m2" {
		t.Fatalf("the mail shown is %d rows; want only m2, the unavailable line", len(visible))
	}
}

// Test 3: a verified set, then an unavailable setting or clear: the parent
// and its source are kept, and parent_check names the newer line. Here the
// agent's key changed between its lines, and only the new key's evidence
// could not be got.
func TestAVerifiedSetThenAnUnavailableLine(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	check := answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnavailable})
	for _, newest := range []string{"parent: " + secondParent, "parent: none"} {
		rows := []awid.InboxMessage{
			parentMailOf("m1", older, person, "parent: "+firstParent),
			parentMailOf("m2", newer, person, newest),
		}
		state := threadState{Questions: []threadQuestion{}}
		foldParentLines(context.Background(), c, "thread", rows, indexed, &state, check)
		if state.ParentConversationID != firstParent || state.ParentSourceID != "m1" || state.ParentCheck == nil || state.ParentCheck.MessageID != "m2" {
			t.Fatalf("after an unavailable %q the person reads parent %q, source %q, check %+v; want %q, m1, and m2", newest, state.ParentConversationID, state.ParentSourceID, state.ParentCheck, firstParent)
		}
		fields := parentFieldsJSON(t, state)
		if fields["parent_conversation_id"] != `"`+firstParent+`"` || fields["parent_source_id"] != `"m1"` || fields["parent_check"] != `{"message_id":"m2","status":"unavailable"}` {
			t.Fatalf("the JSON state's parent fields are %v", fields)
		}
		if shown := formatThreadState(state); !strings.Contains(shown, "Parent: "+firstParent+"\n"+state.ParentCheck.text()) {
			t.Fatalf("the text does not say, under the parent, that m2 is unavailable:\n%s", shown)
		}
	}
}

// Test 4: a later verified line, whether it sets or clears the parent,
// removes parent_check and is the new source. A later line that is no
// setting or clear does neither, and an invalid line sets nothing.
func TestALaterVerifiedLineClearsTheCheck(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	check := answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnavailable})
	unavailable := parentMailOf("m1", newer, person, "parent: "+firstParent)
	for later, parent := range map[string]string{"parent: " + secondParent: secondParent, "parent: none": ""} {
		state := threadState{}
		foldParentLines(context.Background(), c, "thread", []awid.InboxMessage{unavailable, parentMailOf("m2", older, person, later)}, indexed, &state, check)
		if state.ParentConversationID != parent || state.ParentSourceID != "m2" || state.ParentCheck != nil {
			t.Fatalf("after a verified %q the person reads parent %q, source %q, check %+v; want %q, m2, and no check", later, state.ParentConversationID, state.ParentSourceID, state.ParentCheck, parent)
		}
		if fields := parentFieldsJSON(t, state); fields["parent_check"] != "" || fields["parent_source_id"] != `"m2"` {
			t.Fatalf("the JSON state's parent fields are %v; want no parent_check, and the source m2", fields)
		}
	}
	state := threadState{}
	foldParentLines(context.Background(), c, "thread", []awid.InboxMessage{unavailable, parentMailOf("m2", older, person, "parent: soon")}, indexed, &state, check)
	if state.ParentCheck == nil || state.ParentCheck.MessageID != "m1" || state.ParentSourceID != "" {
		t.Fatalf("after a verified line that is no setting or clear the person reads source %q, check %+v; want no source, and m1", state.ParentSourceID, state.ParentCheck)
	}
	state = threadState{}
	foldParentLines(context.Background(), c, "thread", []awid.InboxMessage{parentMailOf("m3", newer, person, "parent: soon")}, indexed, &state, check)
	if state.ParentCheck != nil {
		t.Fatalf("an invalid unavailable line gives %+v; want no check", state.ParentCheck)
	}
}

// Test 5: a proven mismatch of the sender or of the responsible person is a
// refusal: its line is ordinary mail, the parent and its source stay as they
// were, and there is no parent_check.
func TestAMismatchGivesNoCheck(t *testing.T) {
	c, indexed, person, older, newer := parentFoldWorld(t)
	check := answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineRefused})
	rows := []awid.InboxMessage{
		parentMailOf("m1", older, person, "parent: "+firstParent),
		parentMailOf("m2", newer, person, "parent: "+secondParent),
	}
	state := threadState{}
	foldParentLines(context.Background(), c, "thread", rows, indexed, &state, check)
	if state.ParentConversationID != firstParent || state.ParentSourceID != "m1" || state.ParentCheck != nil || state.Unknown != "" {
		t.Fatalf("the person reads parent %q, source %q, check %+v, unknown %q; want %q, m1, and nothing else", state.ParentConversationID, state.ParentSourceID, state.ParentCheck, state.Unknown, firstParent)
	}
	if fields := parentFieldsJSON(t, state); fields["parent_check"] != "" {
		t.Fatalf("a refused line printed parent_check %s", fields["parent_check"])
	}
	if visible := visibleParentMail(rows, state.parentLines); len(visible) != 1 || visible[0].MessageID != "m2" {
		t.Fatalf("the mail shown is %d rows; want only m2, the refused line", len(visible))
	}
	// A refused line alone sets nothing at all.
	state = threadState{}
	foldParentLines(context.Background(), c, "thread", rows[1:], indexed, &state, check)
	if state.ParentConversationID != "" || state.ParentSourceID != "" || state.ParentCheck != nil {
		t.Fatalf("a refused line alone gives parent %q, source %q, check %+v; want nothing", state.ParentConversationID, state.ParentSourceID, state.ParentCheck)
	}
}

// Test 6: on the agent's own path, an executeWho error (here, a home with no
// identity) gives parent_check, and never drops the line silently.
func TestAnAgentsWhoErrorGivesTheCheck(t *testing.T) {
	c, indexed, person, older, _ := parentFoldWorld(t)
	c.person = nil
	c.Client.SetStableID(older.stableID)
	c.Home = standinghome.Home{Root: t.TempDir()}
	rows := []awid.InboxMessage{parentMailOf("m1", older, person, "parent: "+firstParent)}
	state := threadState{}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	want := *unavailableParent("m1")
	if state.ParentConversationID != "" || state.ParentSourceID != "" || state.ParentCheck == nil || *state.ParentCheck != want {
		t.Fatalf("the agent reads parent %q, source %q, check %+v; want none, none, and %+v", state.ParentConversationID, state.ParentSourceID, state.ParentCheck, want)
	}
}

// The loop case: a verified parent that the client drops because it would
// close a loop gives parent_check with the status cycle, names the dropped
// line by its message id (never a conversation id), and keeps its source.
// A thread that names itself is a cycle of length one, beside the loop of
// two; both are found with no read. The neighbouring verified clear has no
// parent_check: no parent and no parent_check is a clear. A newer line whose
// evidence could not be got stays the check.
func TestALoopParentGivesACycleCheck(t *testing.T) {
	ctx := context.Background()
	c, indexed, person, older, newer := parentFoldWorld(t)
	check := answerParentLines(t, map[string]parentProof{"did:key:agent-older": parentLineProven, "did:key:agent-newer": parentLineUnavailable})
	fold := func(rows ...awid.InboxMessage) threadState {
		state := threadState{Questions: []threadQuestion{}}
		foldParentLines(ctx, c, "thread", rows, indexed, &state, check)
		return state
	}
	set := parentMailOf("m1", older, person, "parent: "+firstParent)

	// The thread under test is the conversation loopThread. Its known
	// parents stand in for reads: the walk makes none.
	const loopThread = "33333333-3333-4333-8333-333333333333"
	inLoop := *indexed
	inLoop.ConversationID = loopThread
	for _, loop := range []struct {
		name, parent string
		known        map[string]string
	}{
		{"a thread that names itself (a cycle of length one)", loopThread, nil},
		{"a loop of two", firstParent, map[string]string{firstParent: loopThread}},
	} {
		line := parentMailIn(loopThread, "m1", older, person, "parent: "+loop.parent)
		looped := threadState{Questions: []threadQuestion{}}
		foldParentLines(ctx, c, loopThread, []awid.InboxMessage{line}, &inLoop, &looped, check)
		if looped.ParentConversationID != loop.parent || looped.ParentSourceID != "m1" {
			t.Fatalf("%s: the fold reads parent %q, source %q; want %q and m1", loop.name, looped.ParentConversationID, looped.ParentSourceID, loop.parent)
		}
		if closes, err := walkThreadParents(ctx, c, loopThread, looped.ParentConversationID, loop.known); !closes || err != nil {
			t.Fatalf("%s: loop %t, %v; want a loop", loop.name, closes, err)
		}
		looped.dropLoopParent()
		fields := parentFieldsJSON(t, looped)
		if fields["parent_conversation_id"] != "" || fields["parent_source_id"] != `"m1"` || fields["parent_check"] != `{"message_id":"m1","status":"cycle"}` {
			t.Fatalf("%s: the parent fields are %v; want no parent, the source m1, and parent_check m1 cycle", loop.name, fields)
		}
		if shown := formatThreadState(looped); !strings.Contains(shown, "Parent line m1 gives no parent: its parent would close a loop of parents.") || strings.Contains(shown, "Parent: ") {
			t.Fatalf("%s: the text does not name the dropped line alone:\n%s", loop.name, shown)
		}
	}

	cleared := fold(parentMailOf("m1", older, person, "parent: none"))
	if fields := parentFieldsJSON(t, cleared); fields["parent_conversation_id"] != "" || fields["parent_source_id"] != `"m1"` || fields["parent_check"] != "" {
		t.Fatalf("a verified clear gives the parent fields %v; want no parent, the source m1, and no parent_check", fields)
	}

	pending := fold(set, parentMailOf("m2", newer, person, "parent: "+secondParent))
	pending.dropLoopParent()
	if pending.ParentConversationID != "" || pending.ParentSourceID != "m1" || pending.ParentCheck == nil || *pending.ParentCheck != *unavailableParent("m2") {
		t.Fatalf("a loop under a pending line reads parent %q, source %q, check %+v; want none, m1, and m2 unavailable", pending.ParentConversationID, pending.ParentSourceID, pending.ParentCheck)
	}
}

// Test 8, the part with no registry: send --parent and ask --parent refuse
// before anything is sent. A check of the agent that could not be made (here,
// a home with no identity) is the retryable parent_check_unavailable, with an
// exit status of its own; a person is the definite parent_requires_agent.
// The refusal comes before the walk of the parents: the client's service
// would fail any request.
func TestParentAgentCheckRefusals(t *testing.T) {
	c, _, _, older, _ := parentFoldWorld(t)
	var refused *refusal
	if err := checkThreadParent(context.Background(), c, "thread", firstParent); !errors.As(err, &refused) || refused.code != "parent_requires_agent" || refused.exit != 2 {
		t.Fatalf("a person's --parent: %v; want parent_requires_agent, exit 2", err)
	}
	c.person = nil
	c.Client.SetStableID(older.stableID)
	c.Home = standinghome.Home{Root: t.TempDir()}
	for _, parent := range []string{firstParent, "none"} {
		err := checkThreadParent(context.Background(), c, "thread", parent)
		if !errors.As(err, &refused) || refused.code != "parent_check_unavailable" || refused.exit != exitParentCheckUnavailable ||
			refused.message != "the selected agent could not be checked now; nothing was sent; run the command again" {
			t.Fatalf("--parent %s with no check of the agent: %v; want parent_check_unavailable, exit %d", parent, err, exitParentCheckUnavailable)
		}
	}
	if exitParentCheckUnavailable == refuse("parent_requires_agent", "").exit {
		t.Fatal("the retryable refusal has the exit status of the definite one")
	}
}

// The agent's check of itself, for --parent: the agent; a check that failed
// or whose evidence could not be got; or a definite answer that it is not
// the agent.
func TestSelfProof(t *testing.T) {
	const self = "did:aw:agent"
	for _, c := range []struct {
		name string
		who  whoAnswer
		err  error
		want parentProof
	}{
		{"the agent", checkedWho(self, "agent", true, "verified"), nil, parentLineProven},
		{"a person", checkedWho(self, "human", true, "verified"), nil, parentLineRefused},
		{"a revoked agent", checkedWho(self, "agent", false, "revoked"), nil, parentLineRefused},
		{"another ID", checkedWho("did:aw:other", "agent", true, "verified"), nil, parentLineRefused},
		{"evidence not got", checkedWho(self, "", false, string(awid.IDChainOutcomeUnavailable)), nil, parentLineUnavailable},
		{"a check that failed", whoAnswer{}, errors.New("lookup _awid.one.test: no such host"), parentLineUnavailable},
	} {
		if got := selfProof(c.who, c.err, self); got != c.want {
			t.Errorf("%s: %v; want %v", c.name, got, c.want)
		}
	}
}

// The agent's check of itself is made once for each command, for
// parentStatusLife at most, and a check that failed is kept as that: a send
// and the parent lines that its walk reads cost one check. With no
// parentStatus, each check is made again.
func TestParentStatusChecksTheAgentOnce(t *testing.T) {
	ctx := context.Background()
	at := time.Unix(1_800_000_000, 0)
	status := &parentStatus{now: func() time.Time { return at }}
	home := standinghome.Home{Root: t.TempDir()}
	_, first := status.checkSelf(ctx, home)
	if first == nil {
		t.Fatal("a home with no identity was checked")
	}
	// The home changes; the command keeps its check.
	if err := os.WriteFile(filepath.Join(home.Root, "identity.yaml"), []byte("did: [not an identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, again := status.checkSelf(ctx, home); again == nil || again.Error() != first.Error() {
		t.Fatalf("a second check in the command gave %v; want the first, %v", again, first)
	}
	at = at.Add(parentStatusLife)
	later := func(status *parentStatus) {
		t.Helper()
		if _, err := status.checkSelf(ctx, home); err == nil || err.Error() == first.Error() {
			t.Fatalf("a new check gave %v; want the changed home's answer", err)
		}
	}
	later(status)
	later(nil)
}

// parentFieldsJSON is each parent field of state's JSON, as it is printed:
// "" for a field that is absent.
func parentFieldsJSON(t *testing.T, state threadState) map[string]string {
	t.Helper()
	var fields map[string]json.RawMessage
	raw, err := json.Marshal(state)
	if err == nil {
		err = json.Unmarshal(raw, &fields)
	}
	if err != nil {
		t.Fatalf("the JSON state %s: %v", raw, err)
	}
	parent := map[string]string{}
	for _, key := range []string{"parent_conversation_id", "parent_source_id", "parent_check"} {
		parent[key] = string(fields[key])
	}
	return parent
}

// answerParentLines is the proof of each sender key's lines, as data for
// the fold: a line of any other key fails the test.
func answerParentLines(t *testing.T, answers map[string]parentProof) parentLineCheck {
	t.Helper()
	return func(_ context.Context, _ messaging, message awid.InboxMessage, _, _ string) parentProof {
		proof, ok := answers[message.FromDID]
		if !ok {
			t.Errorf("no answer for the line %s of %s", message.MessageID, message.FromDID)
		}
		return proof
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
	return parentMailIn("thread", id, from, to, body)
}

// parentMailIn is a signed plain mail of the given thread.
func parentMailIn(conversation, id string, from, to threadIdentity, body string) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID,
		ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: conversation, Body: body,
	})
	return awid.InboxMessage{
		MessageID: id, ConversationID: conversation,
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
