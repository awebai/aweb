package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

func TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	previousResolver := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previousResolver })
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	agent := func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat.Root, append([]string{"mail"}, args...)...)
	}
	person := func(args ...string) commandRun {
		return w.personRun(t, &prompts, append([]string{"mail"}, args...)...)
	}

	parent := agent("ask", "--subject", "Parent", "--body", "Plan?", "--choice", "Continue").thread(t)
	child := agent("ask", "--subject", "Child", "--body", "Child question?", "--choice", "Yes", "--parent", parent.ConversationID).thread(t)
	show := func(actor func(...string) commandRun, id, wantParent string, window ...string) threadRun {
		t.Helper()
		run := actor(append([]string{"show", "--conversation-id", id}, window...)...)
		reply := run.thread(t)
		var projection struct {
			Thread struct {
				Parent string `json:"parent_conversation_id"`
			} `json:"thread"`
		}
		if err := json.Unmarshal(run.stdout, &projection); err != nil || projection.Thread.Parent != wantParent {
			for _, row := range reply.Messages {
				sender, recipient := signedParentParties(row)
				t.Logf("row %s: body=%q status=%s from=%s/%s signed parties=%q,%q chain=%t", row.MessageID, row.Body, row.VerificationStatus, row.FromStableID, row.FromDID, sender, recipient, row.IDChain != nil)
			}
			t.Fatalf("parent projection %s: got %q, want %q, err %v", id, projection.Thread.Parent, wantParent, err)
		}
		return reply
	}
	for _, actor := range []func(...string) commandRun{agent, person} {
		rows := show(actor, child.ConversationID, parent.ConversationID).Messages
		if len(rows) != 2 || rows[0].Body != "parent: "+parent.ConversationID || rows[0].VerificationStatus != awid.Verified ||
			rows[1].MessageID != child.MessageID || rows[1].ThreadAct() == nil {
			t.Fatalf("child was not opened by its verified parent line: %+v", rows)
		}
		newest := show(actor, child.ConversationID, parent.ConversationID, "--newest", "1").Messages
		if len(newest) != 1 || newest[0].MessageID != child.MessageID {
			t.Fatalf("newest window should contain only the question: %+v", newest)
		}
	}
	var count struct {
		UnreadCount int `json:"unread_count"`
	}
	unread := person("inbox", "--count-only")
	if unread.exit != 0 || json.Unmarshal(unread.stdout, &count) != nil || count.UnreadCount != 2 {
		t.Fatalf("the two questions, without the parent line, should count as unread: %s %s", unread.stdout, unread.stderr)
	}
	humanText := person("send", "--conversation-id", child.ConversationID, "--body", "parent: none").thread(t)
	rows := show(agent, child.ConversationID, parent.ConversationID).Messages
	if last := rows[len(rows)-1]; last.MessageID != humanText.MessageID || strings.TrimSpace(last.Body) != "parent: none" {
		t.Fatalf("human parent text did not remain ordinary mail: %+v", last)
	}
	agent("send", "--conversation-id", child.ConversationID, "--parent", child.ConversationID).refused(t, "parent_is_thread")
	agent("send", "--conversation-id", parent.ConversationID, "--parent", child.ConversationID).refused(t, "parent_loop")
	if got := show(agent, child.ConversationID, parent.ConversationID); len(got.Messages) != 3 {
		t.Fatalf("a refused parent operation added a row: %+v", got.Messages)
	}
	agent("send", "--conversation-id", child.ConversationID, "--parent", "none").thread(t)
	show(person, child.ConversationID, "")

	// Another agent's thread with the person really exists, but the
	// first agent cannot read it before or after linking to its ID.
	secondSeat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, secondSeat, "second-helper")
	other := func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), secondSeat.Root, append([]string{"mail"}, args...)...)
	}
	privateParent := other("ask", "--subject", "Private parent", "--body", "Private?", "--choice", "Yes").thread(t)
	show(person, privateParent.ConversationID, "")
	private := agent("ask", "--subject", "Another parent", "--body", "Continue?", "--choice", "Yes", "--parent", privateParent.ConversationID).thread(t)
	show(agent, private.ConversationID, privateParent.ConversationID)
	if run := agent("show", "--conversation-id", privateParent.ConversationID); run.exit == 0 {
		t.Fatal("the parent ID supplied access to another agent's thread")
	}

	// Historic control lines can contain loops. They affect only the read
	// projection, so the original row is still available in JSON.
	historic := agent("send", "--conversation-id", child.ConversationID, "--body", "parent: "+child.ConversationID).thread(t)
	history := show(person, child.ConversationID, "")
	last := history.Messages[len(history.Messages)-1]
	if last.MessageID != historic.MessageID {
		t.Fatal("the projected loop changed the signed history")
	}
	newest := show(person, child.ConversationID, "", "--newest", "1").Messages
	if len(newest) != 1 || newest[0].MessageID != historic.MessageID {
		t.Fatal("the projected loop changed the newest signed message")
	}
	sender, _ := signedParentParties(last)
	proof := map[string]verifiedParentLine{last.MessageID: {sender: sender, body: last.Body}}
	if len(visibleParentMail([]awid.InboxMessage{last}, proof)) != 0 {
		t.Fatal("the verified agent's parent line remained in the text view")
	}
	last.VerificationStatus = awid.VerificationStale
	if len(visibleParentMail([]awid.InboxMessage{last}, proof)) != 1 {
		t.Fatal("unverified parent-looking text disappeared even with a previous proof")
	}
}

// A person's read of many child threads of one agent asks the registry once
// for each distinct status request, as for one thread: not once for each
// thread. Each line is still checked against its own chain.
func TestPersonChecksOneAgentOnceForManyChildThreads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	withStackDNS(t, w)
	to := w.person.Person.StableID
	parent := agent("send", "--to-did", to, "--subject", "Plan", "--body", "The plan.").thread(t).ConversationID
	children := make([]string, 4)
	for i := range children {
		children[i] = agent("send", "--to-did", to, "--subject", fmt.Sprintf("Step %d", i+1), "--body", "A step.", "--parent", parent).thread(t).ConversationID
	}
	reads := watchParentStatusReads(t)

	one := person("show", "--conversation-id", children[0]).thread(t)
	if one.Thread.ParentConversationID != parent || one.Thread.ParentSourceID == "" || one.Thread.ParentCheck != nil {
		t.Fatalf("the person reads the first step's parent %q, source %q, check %+v; want %q, its line, and no check (failed status reads: %v)", one.Thread.ParentConversationID, one.Thread.ParentSourceID, one.Thread.ParentCheck, parent, reads.failures())
	}
	single := reads.count.Swap(0)
	if single < 1 {
		t.Fatal("the person's read of a child thread made no status read")
	}
	listed := stateOfThreads(t, person("threads", "--state"))
	for _, child := range children {
		if item, ok := listed[child]; !ok || item.ParentConversationID != parent {
			t.Fatalf("the person's threads --state reads %s as %+v (listed %t); want parent %s (failed status reads: %v)", child, item, ok, parent, reads.failures())
		}
	}
	if got := reads.count.Load(); got != single {
		t.Fatalf("the person's threads --state made %d status reads for %d child threads of one agent; one thread takes %d", got, len(children), single)
	}
}

// A status read that the registry refuses is asked once in a command, not
// once for each thread. In that command the parent line counts for nothing:
// the threads have no parent and no source, and every output of their state
// names the line whose evidence could not be got (parent_check), with no
// unknown: show, threads --state, and the answer of an act, which is not
// refused. The next command asks again, gives the parent with its source, and
// no check. The test logs each output's JSON as it is.
func TestPersonAsksOnceForAStatusThatCannotBeRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	withStackDNS(t, w)
	to := w.person.Person.StableID
	parent := agent("send", "--to-did", to, "--subject", "Plan", "--body", "The plan.").thread(t).ConversationID
	child := agent("send", "--to-did", to, "--subject", "Step", "--body", "A step.", "--parent", parent).thread(t).ConversationID
	sibling := agent("send", "--to-did", to, "--subject", "Next step", "--body", "Another step.", "--parent", parent).thread(t).ConversationID
	reads := watchParentStatusReads(t)
	reads.refuse.Store(true)

	line := ""
	unavailable := func(where string, state threadState) {
		t.Helper()
		got := state.ParentCheck
		if state.ParentConversationID != "" || state.ParentSourceID != "" || state.Unknown != "" || got == nil || got.Status != parentCheckUnavailable || (line != "" && got.MessageID != line) {
			t.Fatalf("while the status read is refused %s reads parent %q, source %q, check %+v, unknown %q; want no parent, no source, the line %q unavailable, and nothing unknown", where, state.ParentConversationID, state.ParentSourceID, got, state.Unknown, line)
		}
	}
	shownRun := person("show", "--conversation-id", child)
	shown := shownRun.thread(t)
	unavailable("show", shown.Thread)
	for _, row := range shown.Messages {
		if row.MessageID == shown.Thread.ParentCheck.MessageID {
			if value, ok := parentLine(row.Body); ok && value == parent {
				line = row.MessageID
			}
		}
	}
	if line == "" {
		t.Fatalf("show names %s as the unavailable line; it is not the parent line of the thread", shown.Thread.ParentCheck.MessageID)
	}
	logJSONField(t, "mail show --json, its thread", shownRun.stdout, "thread")
	// The check of the line reads the registry beside the row, and changes
	// nothing of it: the row of the parent line is the same, verified, with
	// the same sender, while the check fails and after.
	refusedRow := rowOf(t, shown.Messages, line)
	logMessageRow(t, shownRun.stdout, line)
	if refusedRow.VerificationStatus != awid.Verified {
		t.Fatalf("while the parent check is refused the parent line's row reads %q; want verified", refusedRow.VerificationStatus)
	}
	if reads.count.Swap(0) == 0 {
		t.Fatal("no status read was refused")
	}
	listedRun := person("threads", "--state")
	listed := stateOfThreads(t, listedRun)
	unavailable("threads --state of the child", listed[child])
	if item := listed[sibling]; item.ParentCheck == nil || item.ParentConversationID != "" || item.ParentSourceID != "" {
		t.Fatalf("while the status read is refused threads --state reads the sibling as %+v; want no parent, no source, and its line unavailable", item)
	}
	if got := reads.count.Swap(0); got != 1 {
		t.Fatalf("threads --state asked %d times for one refused status request; want once", got)
	}
	logThreadsItem(t, listedRun.stdout, child)

	// An act is not refused, and its answer says the same.
	resolvedRun := person("resolve", child)
	resolved := resolvedRun.thread(t)
	unavailable("the answer of resolve", resolved.Thread)
	if !resolved.Thread.Resolved {
		t.Fatalf("the answer of resolve says the thread is not resolved: %+v", resolved.Thread)
	}
	t.Logf("mail resolve --json:\n%s", bytes.TrimSpace(resolvedRun.stdout))

	reads.refuse.Store(false)
	again := person("show", "--conversation-id", child).thread(t)
	if row := rowOf(t, again.Messages, line); row.VerificationStatus != refusedRow.VerificationStatus || row.FromDID != refusedRow.FromDID ||
		row.FromStableID != refusedRow.FromStableID || row.FromAlias != refusedRow.FromAlias || row.FromAddress != refusedRow.FromAddress ||
		row.Body != refusedRow.Body || row.SignedPayload != refusedRow.SignedPayload {
		t.Fatalf("the parent line's row changed when the check could be made: %+v, then %+v", refusedRow, row)
	}
	if again.Thread.ParentConversationID != parent || again.Thread.ParentSourceID != line || again.Thread.ParentCheck != nil || !again.Thread.Resolved {
		t.Fatalf("once the status can be read the person reads parent %q, source %q, check %+v, resolved %t; want %q, the source %s, no check, resolved (failed status reads: %v)", again.Thread.ParentConversationID, again.Thread.ParentSourceID, again.Thread.ParentCheck, again.Thread.Resolved, parent, line, reads.failures())
	}
}

// Test 8: with status reads refused, the agent's send --parent and ask
// --parent send nothing, and exit with the retryable parent_check_unavailable
// and its own exit status. One command makes one status read for the agent's
// check of itself: also a send whose walk reads a parent line of the agent.
func TestParentSendWithStatusReadsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	withStackDNS(t, w)
	to := w.person.Person.StableID
	grand := agent("send", "--to-did", to, "--subject", "Plan", "--body", "The plan.").thread(t).ConversationID
	parent := agent("send", "--to-did", to, "--subject", "Part", "--body", "A part.", "--parent", grand).thread(t).ConversationID
	threads := len(stateOfThreads(t, person("threads", "--state")))
	mailOf := func(conversation string) int {
		t.Helper()
		return len(agent("show", "--conversation-id", conversation).thread(t).Messages)
	}
	inParent := mailOf(parent)
	reads := watchParentStatusReads(t)

	reads.refuse.Store(true)
	for _, args := range [][]string{
		{"send", "--to-did", to, "--subject", "Step", "--body", "A step.", "--parent", parent},
		{"send", "--conversation-id", parent, "--body", "Moved.", "--parent", grand},
		{"send", "--conversation-id", parent, "--parent", "none"},
		{"ask", "--subject", "Step?", "--body", "Go?", "--choice", "Yes", "--parent", parent},
		{"ask", "--conversation-id", parent, "--body", "Go?", "--choice", "Yes", "--parent", grand},
	} {
		reads.count.Store(0)
		run := agent(args...)
		var refused struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if run.exit != exitParentCheckUnavailable || json.Unmarshal(run.stdout, &refused) != nil || refused.Error.Code != "parent_check_unavailable" {
			t.Fatalf("%v with status reads refused: exit %d, %s %s; want exit %d, parent_check_unavailable", args, run.exit, run.stdout, run.stderr, exitParentCheckUnavailable)
		}
		t.Logf("%v: exit %d, %s", args[:1], run.exit, bytes.TrimSpace(run.stdout))
		if got := reads.count.Load(); got != 1 {
			t.Fatalf("%v made %d status reads; want 1, for the agent's check of itself", args, got)
		}
	}
	reads.refuse.Store(false)
	if got := len(stateOfThreads(t, person("threads", "--state"))); got != threads {
		t.Fatalf("the person has %d threads after the refused sends; want %d: something was sent", got, threads)
	}
	if got := mailOf(parent); got != inParent {
		t.Fatalf("the parent thread has %d mails after the refused sends; want %d: something was sent", got, inParent)
	}

	// Once the status can be read, the send goes, and its walk reads the
	// parent's line of the agent with the same check.
	reads.count.Store(0)
	child := agent("send", "--to-did", to, "--subject", "Step", "--body", "A step.", "--parent", parent).thread(t).ConversationID
	if got := reads.count.Load(); got != 1 {
		t.Fatalf("a send whose walk reads the agent's parent line made %d status reads; want 1", got)
	}
	if state := person("show", "--conversation-id", child).thread(t).Thread; state.ParentConversationID != parent || state.ParentSourceID == "" || state.ParentCheck != nil {
		t.Fatalf("the person reads the sent child with parent %q, source %q, check %+v; want %q, its line, no check (failed status reads: %v)", state.ParentConversationID, state.ParentSourceID, state.ParentCheck, parent, reads.failures())
	}
}

// rowOf is the mail of messageID among messages.
func rowOf(t *testing.T, messages []awid.InboxMessage, messageID string) awid.InboxMessage {
	t.Helper()
	for _, row := range messages {
		if row.MessageID == messageID {
			return row
		}
	}
	t.Fatalf("no mail %s", messageID)
	return awid.InboxMessage{}
}

// logMessageRow logs the row of messageID in `mail show --json`, as the
// command printed it.
func logMessageRow(t *testing.T, raw []byte, messageID string) {
	t.Helper()
	var answer struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatalf("show: %v", err)
	}
	for _, row := range answer.Messages {
		var id struct {
			MessageID string `json:"message_id"`
		}
		if json.Unmarshal(row, &id) == nil && id.MessageID == messageID {
			t.Logf("mail show --json, the parent line's row:\n%s", row)
			return
		}
	}
	t.Fatalf("show has no row %s", messageID)
}

// logJSONField logs one field of a JSON answer, as the command printed it.
func logJSONField(t *testing.T, what string, raw []byte, field string) {
	t.Helper()
	var answer map[string]json.RawMessage
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	t.Logf("%s:\n%s", what, answer[field])
}

// logThreadsItem logs the item of one conversation in a page of
// `mail threads --state --json`, as the command printed it.
func logThreadsItem(t *testing.T, raw []byte, conversation string) {
	t.Helper()
	var page struct {
		Conversations []json.RawMessage `json:"conversations"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("threads --state: %v", err)
	}
	for _, item := range page.Conversations {
		var id struct {
			ConversationID string `json:"conversation_id"`
		}
		if json.Unmarshal(item, &id) == nil && id.ConversationID == conversation {
			t.Logf("mail threads --state --json, the child's item:\n%s", item)
			return
		}
	}
	t.Fatalf("threads --state does not list %s", conversation)
}

// withStackDNS makes the test stack's DNS the commands' DNS until the test
// ends: the person's check of a parent line finds the agent's registry there.
func withStackDNS(t *testing.T, w personTeamWorld) {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
}

// parentStatusReads counts the registry status reads that parent checks make
// after it, one for each fetch, refuses them while refuse is set, and keeps
// each read that failed, with the HTTP status of its request.
type parentStatusReads struct {
	count  atomic.Int64
	refuse atomic.Bool
	mu     sync.Mutex
	failed []string
}

// failures says each status read that failed: its subject, and the HTTP
// status of its request, or the error when no request was answered.
func (r *parentStatusReads) failures() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.failed...)
}

func watchParentStatusReads(t *testing.T) *parentStatusReads {
	t.Helper()
	reads := &parentStatusReads{}
	previous := newParentStatus
	newParentStatus = func(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) parentEvidence {
		evidence := previous(registry, domain, authority)
		status, ok := evidence.(*awid.IDStatusClient)
		if !ok {
			t.Errorf("the parent status reader is a %T; want *awid.IDStatusClient", evidence)
			return evidence
		}
		find := status.Authority
		// The status client asks for the authority once before each fetch.
		status.Authority = func(ctx context.Context, asked string) (awid.DomainAuthority, error) {
			reads.count.Add(1)
			if reads.refuse.Load() {
				return awid.DomainAuthority{}, errors.New("the test refuses this status read")
			}
			return find(ctx, asked)
		}
		return watchedParentEvidence{status, reads}
	}
	t.Cleanup(func() { newParentStatus = previous })
	return reads
}

// watchedParentEvidence keeps each read that failed.
type watchedParentEvidence struct {
	parentEvidence
	reads *parentStatusReads
}

func (w watchedParentEvidence) ReadIDChainEvidence(ctx context.Context, bundle map[string]any, subject awid.IDChainSubject, domain string) (*awid.IDChainEvidence, error) {
	evidence, err := w.parentEvidence.ReadIDChainEvidence(ctx, bundle, subject, domain)
	if err != nil {
		what := "no HTTP status: " + err.Error()
		if code, ok := awid.HTTPStatusCode(err); ok {
			what = fmt.Sprintf("HTTP %d: %v", code, err)
		}
		w.reads.mu.Lock()
		w.reads.failed = append(w.reads.failed, fmt.Sprintf("%s in %s: %s", subject.ID, domain, what))
		w.reads.mu.Unlock()
	}
	return evidence, err
}

// stateOfThreads is each thread's state in `mail threads --state --json`.
func stateOfThreads(t *testing.T, run commandRun) map[string]threadState {
	t.Helper()
	var page mailThreadsAnswer
	if run.exit != 0 || json.Unmarshal(run.stdout, &page) != nil {
		t.Fatalf("threads --state: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	states := make(map[string]threadState, len(page.Conversations))
	for _, item := range page.Conversations {
		states[item.ConversationID] = item.Thread
	}
	return states
}

// The registry answers 429 to the status read of a parent line's sender.
// The check is the real one, against the real registry: DNS, the pin, the
// status read, the verifier; only the registry's answer to that one request
// is replaced on its way back. The thread then has no parent, and
// parent_check names the line: its evidence could not be got. A check that
// read the 429 as "not the agent" would leave no parent and nothing to say
// why. Once the registry answers, the same line gives the parent. A command
// sends the registry one status request for one sender, refused or
// answered, however many threads read it.
func TestARegistryThatRefusesTheStatusReadGivesParentCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	withStackDNS(t, w)
	to := w.person.Person.StableID
	parent := agent("send", "--to-did", to, "--subject", "Plan", "--body", "The plan.").thread(t).ConversationID
	child := agent("send", "--to-did", to, "--subject", "Step", "--body", "A step.", "--parent", parent).thread(t).ConversationID
	sibling := agent("send", "--to-did", to, "--subject", "Next step", "--body", "Another step.", "--parent", parent).thread(t).ConversationID
	limited := limitParentStatusReads(t)
	limited.refuse.Store(true)

	shown := person("show", "--conversation-id", child).thread(t)
	state := shown.Thread
	if got := limited.refused.Swap(0); got != 1 {
		t.Fatalf("show sent the registry %d status requests that it refused; want 1", got)
	}
	if state.ParentConversationID != "" || state.ParentSourceID != "" || state.Unknown != "" || state.ParentCheck == nil || state.ParentCheck.Status != parentCheckUnavailable {
		t.Fatalf("after a 429 for the line's status read the person reads parent %q, source %q, check %+v, unknown %q; want no parent, no source, the line unavailable, and nothing unknown", state.ParentConversationID, state.ParentSourceID, state.ParentCheck, state.Unknown)
	}
	line := state.ParentCheck.MessageID
	if value, ok := parentLine(rowOf(t, shown.Messages, line).Body); !ok || value != parent {
		t.Fatalf("parent_check names %s, which is not the thread's parent line", line)
	}
	listed := stateOfThreads(t, person("threads", "--state"))
	for _, thread := range []string{child, sibling} {
		if item := listed[thread]; item.ParentConversationID != "" || item.ParentCheck == nil || item.ParentCheck.Status != parentCheckUnavailable {
			t.Fatalf("after a 429 threads --state reads %s as %+v; want no parent, and its line unavailable", thread, item)
		}
	}
	if got := limited.refused.Swap(0); got != 1 {
		t.Fatalf("threads --state sent the registry %d refused status requests for one sender; want 1", got)
	}

	limited.refuse.Store(false)
	limited.answered.Store(0)
	listed = stateOfThreads(t, person("threads", "--state"))
	for _, thread := range []string{child, sibling} {
		if item := listed[thread]; item.ParentConversationID != parent || item.ParentCheck != nil {
			t.Fatalf("once the registry answers threads --state reads %s as %+v; want the parent %s and no check", thread, item, parent)
		}
	}
	if got := limited.answered.Load(); got != 1 {
		t.Fatalf("threads --state sent the registry %d answered status requests for one sender; want 1", got)
	}
	again := person("show", "--conversation-id", child).thread(t).Thread
	if again.ParentConversationID != parent || again.ParentSourceID != line || again.ParentCheck != nil {
		t.Fatalf("once the registry answers the person reads parent %q, source %q, check %+v; want %q, the source %s, and no check", again.ParentConversationID, again.ParentSourceID, again.ParentCheck, parent, line)
	}
}

// limitedStatusReads answers 429, as a registry that limits its callers
// does, to each status read that parent checks make while refuse is set.
// Every other request, and every status read while refuse is not set, goes
// to the registry. It counts the status reads it refused and those the
// registry answered.
type limitedStatusReads struct {
	refused, answered atomic.Int64
	refuse            atomic.Bool
}

type limitedStatusTransport struct {
	registry http.RoundTripper
	reads    *limitedStatusReads
}

func (l limitedStatusTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/id-certificates/status" {
		return l.registry.RoundTrip(r)
	}
	if !l.reads.refuse.Load() {
		l.reads.answered.Add(1)
		return l.registry.RoundTrip(r)
	}
	l.reads.refused.Add(1)
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
	}
	return &http.Response{
		Status: "429 Too Many Requests", StatusCode: http.StatusTooManyRequests,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Request: r,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(strings.NewReader(`{"detail":{"code":"rate_limited","message":"too many requests"}}`)),
	}, nil
}

func limitParentStatusReads(t *testing.T) *limitedStatusReads {
	t.Helper()
	reads := &limitedStatusReads{}
	previous := newParentStatus
	newParentStatus = func(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) parentEvidence {
		client := http.Client{Timeout: awid.APITimeout(), Transport: awid.NewAPITransport()}
		if registry.HTTPClient != nil {
			client = *registry.HTTPClient
		}
		if client.Transport == nil {
			client.Transport = http.DefaultTransport
		}
		client.Transport = limitedStatusTransport{registry: client.Transport, reads: reads}
		registry.HTTPClient = &client
		return previous(registry, domain, authority)
	}
	t.Cleanup(func() { newParentStatus = previous })
	return reads
}
