package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// indexRow is the conversation index's row of a mail thread of two parties,
// as nativeThreadPair reads it.
func indexRow(conversation string, a, b threadIdentity) awid.ConversationItem {
	return awid.ConversationItem{
		ConversationType: "mail", ConversationID: conversation,
		ParticipantDIDs: []string{a.id(), b.id()},
		ParticipantDetails: []awid.ConversationParticipant{
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: a.id()}},
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: b.id()}},
		},
	}
}

// lineReads counts what a count asked of the service.
type lineReads struct {
	mu                                 sync.Mutex
	inbox, index, newest, exact, whole int
}

func (r *lineReads) add(n *int) {
	r.mu.Lock()
	*n++
	r.mu.Unlock()
}

// lineService is reader's messaging on a fake service: rows are its unread
// inbox as the service stores them (no identity check), index the
// conversation index, and copies the reader's checked copy of each mail
// (readCheckedNewest, readCheckedMessage, readCheckedConversation), oldest
// first, which the test writes as the client would verify it: a mail with no
// copy is not found. A read that would give a mail that failing names fails.
func lineService(t *testing.T, reader threadIdentity, rows []awid.InboxMessage, index []awid.ConversationItem, copies []awid.InboxMessage, failing ...string) (messaging, *lineReads) {
	t.Helper()
	reads := &lineReads{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/messages/inbox":
			reads.add(&reads.inbox)
			_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: rows})
		case "/v1/conversations":
			reads.add(&reads.index)
			// The index gives only the conversations with the asked
			// participant, as the service does.
			var out []awid.ConversationItem
			for _, item := range index {
				for _, part := range item.ParticipantDetails {
					if want := r.URL.Query().Get("participant_did"); want == "" || (part.ParticipantRef != nil && part.ParticipantRef.DID == want) {
						out = append(out, item)
						break
					}
				}
			}
			_ = json.NewEncoder(w).Encode(awid.ConversationsResponse{Conversations: out})
		default:
			// One conversation by its ID, 404 when the reader has none.
			if id, one := strings.CutPrefix(r.URL.Path, "/v1/conversations/"); one {
				reads.add(&reads.index)
				for _, item := range index {
					if item.ConversationID == id {
						_ = json.NewEncoder(w).Encode(item)
						return
					}
				}
				http.NotFound(w, r)
				return
			}
			t.Errorf("an unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw.SetStableID(reader.stableID)
	useCheckedCopies(t, reads, copies, failing...)
	return messaging{Client: &aweb.Client{Client: raw}}, reads
}

// useCheckedCopies makes copies, oldest first, the reader's checked copy of
// each mail (readCheckedNewest, checkNewest, readCheckedMessage,
// readCheckedConversation) for the test, and counts the reads in reads: a mail with no copy is not
// found, and a read that would give a mail that failing names fails.
func useCheckedCopies(t *testing.T, reads *lineReads, copies []awid.InboxMessage, failing ...string) {
	t.Helper()
	fails := map[string]bool{}
	for _, id := range failing {
		fails[id] = true
	}
	newest, check, exact, whole := readCheckedNewest, checkNewest, readCheckedMessage, readCheckedConversation
	t.Cleanup(func() {
		readCheckedNewest, checkNewest, readCheckedMessage, readCheckedConversation = newest, check, exact, whole
	})
	// The copies of a page that the command fetched: no read of the service.
	checkNewest = func(ctx context.Context, c messaging, conversationID string, _ *awid.InboxResponse) ([]awid.InboxMessage, bool, error) {
		return readCheckedNewest(ctx, c, conversationID, checkedNewestPage)
	}
	readCheckedNewest = func(_ context.Context, _ messaging, conversationID string, limit int) ([]awid.InboxMessage, bool, error) {
		reads.add(&reads.newest)
		var out []awid.InboxMessage
		for i := len(copies) - 1; i >= 0; i-- {
			if m := copies[i]; m.ConversationID == conversationID {
				out = append(out, m)
			}
		}
		more := len(out) > limit
		if more {
			out = out[:limit]
		}
		for _, m := range out {
			if fails[m.MessageID] {
				return nil, false, errors.New("the service did not answer")
			}
		}
		return out, more, nil
	}
	readCheckedMessage = func(_ context.Context, _ messaging, conversationID, messageID string) (awid.InboxMessage, bool, error) {
		reads.add(&reads.exact)
		if fails[messageID] {
			return awid.InboxMessage{}, false, errors.New("the service did not answer")
		}
		for _, m := range copies {
			if m.MessageID == messageID && m.ConversationID == conversationID {
				return m, true, nil
			}
		}
		return awid.InboxMessage{}, false, nil
	}
	readCheckedConversation = func(_ context.Context, _ messaging, conversationID string) ([]awid.InboxMessage, error) {
		reads.add(&reads.whole)
		var out []awid.InboxMessage
		for _, m := range copies {
			if m.ConversationID != conversationID {
				continue
			}
			if fails[m.MessageID] {
				return nil, errors.New("the service did not answer")
			}
			out = append(out, m)
		}
		return out, nil
	}
}

// mailIn is plainMailOf in conversation.
func mailIn(conversation, id string, from, to threadIdentity, body string) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID,
		ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: conversation, Body: body,
	})
	return awid.InboxMessage{
		MessageID: id, ConversationID: conversation,
		FromDID: from.did, FromStableID: from.stableID, ToStableID: to.stableID,
		Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		CreatedAt: "2026-12-22T10:00:00Z",
	}
}

// What a row, read with no identity check, may be: only a candidate may count,
// after its check.
func TestLineClassOfARow(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	for _, tc := range []struct {
		name string
		row  awid.InboxMessage
		want mayBeLine
	}{
		{"a message", mailIn("c", "m", agent, person, "Hello"), shown},
		{"a line to the person", mailIn("c", "m", agent, person, "thinking: x"), candidate},
		{"an unverified line to the person", func() awid.InboxMessage {
			m := mailIn("c", "m", agent, person, "thinking: x")
			m.VerificationStatus = awid.Unverified
			return m
		}(), candidate},
		{"a third sender's line to the person", mailIn("c", "m", other, person, "state: working"), candidate},
		{"the person's rename", mailIn("c", "m", person, agent, "title: New"), candidate},
		{"the person's words that start with a key", mailIn("c", "m", person, agent, "thinking: mine"), shown},
		{"a line between two agents", mailIn("c", "m", agent, other, "thinking: x"), undecided},
	} {
		if got := lineClass(tc.row, person.id()); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.name, got, tc.want)
		}
	}
	if got := lineClass(mailIn("c", "m", agent, person, "thinking: x"), ""); got != shown {
		t.Errorf("with no person, a line is %v; want shown", got)
	}
}

// inbox --count-only counts each unread row, and takes a row out only when
// the reader's checked copy of its mail counts as a line: a row whose copy
// does not verify, a third sender's line in the person's thread, a row whose
// check fails and a mail between two agents all stay counted (Task
// task-hermione-100). The person reads their own inbox here.
func TestCountUnreadMailChecksEachLine(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	const thread, otherThread = "thread-1", "thread-2"
	line := mailIn(thread, "line", agent, person, "state: waiting for the review\non: task:fix-the-count")
	unverified := mailIn(thread, "unverified", agent, person, "state: working")
	unverifiedCopy := unverified
	unverifiedCopy.VerificationStatus = awid.Unverified
	third := mailIn(thread, "third", other, person, "thinking: I am not this thread's agent")
	failing := mailIn(thread, "failing", agent, person, "points: Two to go")
	words := mailIn(thread, "words", agent, person, "Here it is.")
	ownThread := mailIn(otherThread, "own", other, person, "thinking: my own thread")
	rows := []awid.InboxMessage{line, unverified, third, failing, words, ownThread}
	copies := []awid.InboxMessage{line, unverifiedCopy, third, failing, words, ownThread}
	index := []awid.ConversationItem{indexRow(thread, agent, person), indexRow(otherThread, other, person)}

	c, reads := lineService(t, person, rows, index, copies, "failing")
	count, err := countUnreadMail(context.Background(), c, func() string { return person.id() })
	if err != nil {
		t.Fatal(err)
	}
	// The verified line of the thread's agent and the other agent's line in
	// its own thread count as lines; the rest are counted. The thread with a
	// check that failed keeps all its rows counted.
	if count != 5 {
		t.Fatalf("count %d; want 5: the failed check keeps thread-1 counted, and only %q of thread-2 is a line", count, ownThread.Body)
	}
	if reads.newest != 2 || reads.exact != 0 || reads.whole != 0 || reads.index != 1 {
		t.Fatalf("the count read %+v; want each thread's newest copies once, nothing else, and thread-2's pair", reads)
	}
	c, reads = lineService(t, person, rows, index, copies)
	if count, err = countUnreadMail(context.Background(), c, func() string { return person.id() }); err != nil || count != 3 {
		t.Fatalf("count (%d, %v); want 3: the unverified row, the third sender's row and the words", count, err)
	}
	if reads.newest != 2 || reads.exact != 0 || reads.whole != 0 || reads.index != 3 {
		t.Fatalf("the count read %+v; want each thread's newest copies once, the index once for each thread and sender, and nothing else", reads)
	}

	// A third sender's line before the agent's: the index has no thread of
	// the person with the third sender, and the agent's line still finds its
	// pair.
	c, _ = lineService(t, person, []awid.InboxMessage{third, line}, index, copies)
	if count, err = countUnreadMail(context.Background(), c, func() string { return person.id() }); err != nil || count != 1 {
		t.Fatalf("count (%d, %v); want 1: the third sender's row, and not the agent's line", count, err)
	}

	// Many lines among a thread's newest mails: one read of them.
	var many []awid.InboxMessage
	for i := 0; i < lineChecksPerThread+3; i++ {
		many = append(many, mailIn(thread, fmt.Sprintf("t%02d", i), agent, person, fmt.Sprintf("thinking: step %d", i)))
	}
	c, reads = lineService(t, person, many, index, many)
	if count, err = countUnreadMail(context.Background(), c, func() string { return person.id() }); err != nil || count != 0 {
		t.Fatalf("count (%d, %v); want 0", count, err)
	}
	if reads.newest != 1 || reads.exact != 0 || reads.whole != 0 || reads.index != 1 {
		t.Fatalf("reads %+v; want one read of the newest copies and one index read", reads)
	}

	// Lines older than the newest checked page: up to lineChecksPerThread of
	// them are read one by one, and more by one whole read.
	newer := func(n int) []awid.InboxMessage {
		var out []awid.InboxMessage
		for i := 0; i < n; i++ {
			out = append(out, mailIn(thread, fmt.Sprintf("w%03d", i), agent, person, "Words."))
		}
		return out
	}
	for _, old := range []int{lineChecksPerThread, lineChecksPerThread + 1} {
		lines := many[:old]
		all := append(append([]awid.InboxMessage{}, lines...), newer(checkedNewestPage)...)
		c, reads = lineService(t, person, lines, index, all)
		if count, err = countUnreadMail(context.Background(), c, func() string { return person.id() }); err != nil || count != 0 {
			t.Fatalf("%d old lines: count (%d, %v); want 0", old, count, err)
		}
		exact, whole := old, 0
		if old > lineChecksPerThread {
			exact, whole = 0, 1
		}
		if reads.newest != 1 || reads.exact != exact || reads.whole != whole {
			t.Fatalf("%d old lines: reads %+v; want the newest page, then %d one by one and %d whole", old, reads, exact, whole)
		}
	}

	// No row that looks like a line: the person is not asked, and nothing is
	// checked.
	c, reads = lineService(t, person, []awid.InboxMessage{words}, index, copies)
	asked := false
	if count, err = countUnreadMail(context.Background(), c, func() string { asked = true; return person.id() }); err != nil || count != 1 || asked {
		t.Fatalf("count (%d, %v), asked %v; want 1, the person not asked", count, err, asked)
	}
	if reads.exact+reads.whole+reads.index != 0 {
		t.Fatalf("a count with no line read %+v", reads)
	}

	// An agent reads its inbox: only the person's verified rename is a line;
	// another agent's line to it is a message, and needs no check.
	rename := mailIn(thread, "rename", person, agent, "title: A better title")
	forged := mailIn(thread, "forged", person, agent, "title: Forged")
	forgedCopy := forged
	forgedCopy.VerificationStatus = awid.Failed
	peer := mailIn(otherThread, "peer", other, agent, "state: working")
	c, reads = lineService(t, agent, []awid.InboxMessage{rename, forged, peer}, index, []awid.InboxMessage{rename, forgedCopy, peer})
	if count, err = countUnreadMail(context.Background(), c, func() string { return person.id() }); err != nil || count != 2 {
		t.Fatalf("the agent's count (%d, %v); want 2: the forged rename and the other agent's line", count, err)
	}
	if reads.newest != 1 || reads.exact != 0 || reads.index != 0 {
		t.Fatalf("the agent's count read %+v; want the renames' thread read once, and no index read", reads)
	}
}

// The checks of `mail threads`' walk: a row that may be a line counts only
// when its copy does, and the walk gives a thread whose check fails, or that
// has too many to check, to its whole read.
func TestWalkChecksEachLine(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	const thread = "33333333-2222-4333-8444-555555555555"
	line := mailIn(thread, "line", agent, person, "thinking: Let me look.")
	unverified := mailIn(thread, "unverified", agent, person, "state: working")
	unverifiedCopy := unverified
	unverifiedCopy.VerificationStatus = awid.Unverified
	third := mailIn(thread, "third", other, person, "state: working")
	row := indexRow(thread, agent, person)
	row.UnreadCount = 3

	c, reads := lineService(t, person, nil, nil, []awid.InboxMessage{third, unverifiedCopy, line})
	checks := newLineChecks(c)
	walked := map[string]*unreadLines{thread: {unread: 3, candidates: []awid.InboxMessage{line, unverified, third}}}
	checkUnreadLines(context.Background(), checks, []*awid.ConversationItem{&row}, walked, person.id())
	if got := walked[thread]; got.hidden != 1 || got.undecided {
		t.Fatalf("walked %+v; want one hidden line, decided", got)
	}
	if reads.newest != 1 || reads.exact+reads.whole != 0 {
		t.Fatalf("the checks read %+v; want the thread's newest copies once", reads)
	}
	// The last line, with the same checks: the newest rows are read until one
	// does not count, and the thread is not read again.
	last, ok := settleLastMessage(context.Background(), checks, &row, []awid.InboxMessage{line, unverified}, person.id())
	if !ok || !last.lastIsLine || last.message == nil || last.message.MessageID != "unverified" {
		t.Fatalf("last %+v, ok %v; want the unverified row as the last message", last, ok)
	}
	if reads.newest != 1 {
		t.Fatalf("the last line read the thread again: %+v", reads)
	}

	c, _ = lineService(t, person, nil, nil, []awid.InboxMessage{third, unverifiedCopy, line}, "third")
	walked = map[string]*unreadLines{thread: {unread: 3, candidates: []awid.InboxMessage{line, unverified, third}}}
	checkUnreadLines(context.Background(), newLineChecks(c), []*awid.ConversationItem{&row}, walked, person.id())
	if got := walked[thread]; got.hidden != 0 || !got.undecided {
		t.Fatalf("walked %+v; want undecided, nothing hidden, when a check fails", got)
	}

	// Many unread lines: one read of the thread's newest copies checks them
	// all.
	var many []awid.InboxMessage
	for i := 0; i <= lineChecksPerThread; i++ {
		many = append(many, mailIn(thread, fmt.Sprintf("t%02d", i), agent, person, "thinking: x"))
	}
	c, reads = lineService(t, person, nil, nil, many)
	walked = map[string]*unreadLines{thread: {unread: len(many), candidates: many}}
	checkUnreadLines(context.Background(), newLineChecks(c), []*awid.ConversationItem{&row}, walked, person.id())
	if got := walked[thread]; got.hidden != len(many) || got.undecided || reads.newest != 1 || reads.exact+reads.whole != 0 {
		t.Fatalf("walked %+v after the reads %+v; want all %d hidden after one read of the newest copies", got, reads, len(many))
	}

	// Every newest row a line: the last line is the thread's whole read's.
	words := mailIn(thread, "words", agent, person, "Here it is.")
	c, _ = lineService(t, person, nil, nil, []awid.InboxMessage{words, line})
	if last, ok := settleLastMessage(context.Background(), newLineChecks(c), &row, []awid.InboxMessage{line}, person.id()); !ok || !last.lastIsLine || last.message != nil {
		t.Fatalf("last %+v, ok %v; want a line with no message read", last, ok)
	}
	c, _ = lineService(t, person, nil, nil, []awid.InboxMessage{words, line}, "line")
	if _, ok := settleLastMessage(context.Background(), newLineChecks(c), &row, []awid.InboxMessage{line, words}, person.id()); ok {
		t.Fatal("a check that fails settles the last line")
	}
}

// A page of the inbox: each mail counts as a line by the pair of its own
// thread, and only the verified line of the thread's agent does. The pair is
// looked up for each sender: a third sender's line, which finds none, leaves
// the agent's to find its own.
func TestInboxPageLinesByEachThreadsPair(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	const thread = "thread-1"
	third := mailIn(thread, "third", other, person, "state: working")
	line := mailIn(thread, "line", agent, person, "state: working")
	unverified := mailIn(thread, "unverified", agent, person, "thinking: forged")
	unverified.VerificationStatus = awid.Unverified
	words := mailIn(thread, "words", agent, person, "Here it is.")
	messages := []awid.InboxMessage{third, line, unverified, words}
	c, reads := lineService(t, person, nil, []awid.ConversationItem{indexRow(thread, agent, person)}, nil)
	pairs := newThreadPairs(c)
	var lines []string
	for _, msg := range messages {
		if lineCounts(msg, person.id(), pairs.of(context.Background(), msg), person) {
			lines = append(lines, msg.MessageID)
		}
	}
	if strings.Join(lines, ",") != "line" {
		t.Fatalf("lines %q; want only the verified line of the thread's agent", lines)
	}
	if reads.index != 2 {
		t.Fatalf("%d reads of the index; want 2, one for each sender", reads.index)
	}
}

// When the client cannot establish the person, nothing is hidden: a question
// in the thread never names the person for hiding, as an agent's mail can ask
// another agent, whose read would then hide the asker's line
// (moody-aweb-pr-62). Plain `mail threads` reads no thread then.
func TestAQuestionNeverNamesThePersonForHiding(t *testing.T) {
	a := threadIdentity{"did:key:a", "did:aw:a"}
	b := threadIdentity{"did:key:b", "did:aw:b"}
	ask := threadMailOf("q", a, b, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes"}})
	line := plainMailOf("l", a, b, "thinking: please stop the deploy")
	all := []awid.InboxMessage{ask, line}
	if resolveThreadPersonID(all, "") != b.id() {
		t.Fatal("the question does not name its addressee; the test would show nothing")
	}
	pair := [2]string{a.id(), b.id()}
	if got := filterVisibleMessages(all, threadLines("", pair, b)); len(got) != 2 {
		t.Fatalf("%d of 2 mails shown; want both", len(got))
	}
	item := awid.ConversationItem{ConversationID: "thread", UnreadCount: 2, LastMessagePreview: line.Body}
	applyVisibleThreadSummary(&item, all, threadLines("", pair, b), b, false)
	if item.UnreadCount != 2 || item.LastMessagePreview != line.Body {
		t.Fatalf("the summary: unread %d, last %q; want 2 and the line", item.UnreadCount, item.LastMessagePreview)
	}
	c, reads := lineService(t, b, all, nil, all)
	resp := &awid.ConversationsResponse{Conversations: []awid.ConversationItem{item}}
	adjustVisibleThreadSummaries(context.Background(), c, resp)
	if got := resp.Conversations[0]; got.UnreadCount != 2 || got.LastMessagePreview != line.Body || reads.inbox+reads.index+reads.newest+reads.exact+reads.whole != 0 {
		t.Fatalf("plain threads: %+v after the reads %+v; want the row as the service gave it, and no read", got, reads)
	}
}
