package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// fakeMailService is the part of the service that `mail threads` reads, over
// a fixed set of threads, for one reader: the list, the reader's unread
// inbox, and each thread in either order, each in pages, as the service gives
// them. It counts each kind of request.
type fakeMailService struct {
	threads [][]awid.InboxMessage // each in time order
	// reader is the reader's stable ID, and readerDID its key: the service
	// gives a mail to the reader when its row names either.
	reader, readerDID string
	mu                sync.Mutex
	requests          map[string]int
}

// count notes one request of a kind.
func (f *fakeMailService) count(kind string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests[kind]++
}

// take is the requests counted so far, and starts a new count.
func (f *fakeMailService) take() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.requests
	f.requests = map[string]int{}
	return out
}

func (f *fakeMailService) rows() awid.ConversationsResponse {
	var page awid.ConversationsResponse
	for _, thread := range f.threads {
		last := thread[len(thread)-1]
		// The pair of the thread, as the index gives it (nativeThreadPair).
		first := thread[0]
		item := awid.ConversationItem{ConversationType: "mail", ConversationID: last.ConversationID, Title: last.ConversationID,
			LastMessageAt: last.CreatedAt, LastMessageFrom: last.FromAlias, LastMessagePreview: last.Body,
			ParticipantDetails: []awid.ConversationParticipant{
				{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: first.FromStableID}},
				{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: first.ToStableID}},
			}}
		if last.Encrypted != nil {
			item.LastMessagePreview = ""
		}
		for _, msg := range thread {
			if f.toReader(msg) && msg.ReadAt == nil {
				item.UnreadCount++
			}
		}
		page.Conversations = append(page.Conversations, item)
	}
	return page
}

func (f *fakeMailService) toReader(msg awid.InboxMessage) bool {
	return msg.ToStableID == f.reader || (msg.ToDID != "" && msg.ToDID == f.readerDID)
}

// checkedCopies makes the service's mail the reader's checked copies for the
// test (readCheckedNewest, checkNewest, readCheckedMessage,
// readCheckedConversation), as the client would verify the signed mail of this
// fake, each verified: a check of a page that the client fetched is counted as
// "check of a page", which asks the service nothing, a read of a thread's
// newest copies as "checked newest", an exact read as "exact", and a whole
// read is a read of the thread from the service, counted there.
func (f *fakeMailService) checkedCopies(t *testing.T) {
	t.Helper()
	newest, check, exact, whole := readCheckedNewest, checkNewest, readCheckedMessage, readCheckedConversation
	t.Cleanup(func() {
		readCheckedNewest, checkNewest, readCheckedMessage, readCheckedConversation = newest, check, exact, whole
	})
	checkNewest = func(_ context.Context, _ messaging, _ string, fetched *awid.InboxResponse) ([]awid.InboxMessage, bool, error) {
		f.count("check of a page")
		out := append([]awid.InboxMessage{}, fetched.Messages...)
		for i := range out {
			out[i].VerificationStatus = awid.Verified
		}
		return out, fetched.HasMore, nil
	}
	readCheckedNewest = func(_ context.Context, _ messaging, conversationID string, limit int) ([]awid.InboxMessage, bool, error) {
		f.count("checked newest")
		for _, thread := range f.threads {
			if thread[0].ConversationID != conversationID {
				continue
			}
			var out []awid.InboxMessage
			for i := len(thread) - 1; i >= 0 && len(out) < limit; i-- {
				out = append(out, thread[i])
			}
			return out, len(thread) > limit, nil
		}
		return nil, false, nil
	}
	readCheckedMessage = func(_ context.Context, _ messaging, conversationID, messageID string) (awid.InboxMessage, bool, error) {
		f.count("exact")
		for _, thread := range f.threads {
			for _, m := range thread {
				if m.MessageID == messageID && m.ConversationID == conversationID {
					return m, true, nil
				}
			}
		}
		return awid.InboxMessage{}, false, nil
	}
	readCheckedConversation = func(ctx context.Context, c messaging, conversationID string) ([]awid.InboxMessage, error) {
		var out []awid.InboxMessage
		for cursor := ""; ; {
			var page awid.InboxResponse
			if err := c.Client.Get(ctx, "/v1/messages/conversations/"+conversationID+"?limit=500&cursor="+cursor, &page); err != nil {
				return nil, err
			}
			for _, m := range page.Messages {
				m.VerificationStatus = awid.Verified
				out = append(out, m)
			}
			if !page.HasMore {
				return out, nil
			}
			cursor = page.NextCursor
		}
	}
}

// signedRow gives msg the signed payload of its own fields, as a client
// signs a mail (signedParentParties reads it).
func signedRow(msg awid.InboxMessage) awid.InboxMessage {
	msg.SignedPayload = awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: msg.FromDID, FromStableID: msg.FromStableID, ToDID: msg.ToDID, ToStableID: msg.ToStableID,
		Type: "mail", MessageID: msg.MessageID, ConversationID: msg.ConversationID, Body: msg.Body,
	})
	return msg
}

// paged answers one page of messages from offset cursor, as the service
// stores them: with no verification, which only a client makes.
func paged(w http.ResponseWriter, messages []awid.InboxMessage, limit int, cursor string) {
	from, _ := strconv.Atoi(cursor)
	to := min(from+limit, len(messages))
	page := append([]awid.InboxMessage{}, messages[from:to]...)
	for i := range page {
		page[i].VerificationStatus = ""
	}
	out := awid.InboxResponse{Messages: page, HasMore: to < len(messages)}
	if out.HasMore {
		out.NextCursor = strconv.Itoa(to)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeMailService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	switch {
	case r.URL.Path == "/v1/conversations":
		f.count("list")
		_ = json.NewEncoder(w).Encode(f.rows())
	case r.URL.Path == "/v1/messages/inbox":
		f.count("inbox")
		var unread []awid.InboxMessage
		for _, thread := range f.threads {
			for _, msg := range thread {
				if f.toReader(msg) && msg.ReadAt == nil {
					unread = append(unread, msg)
				}
			}
		}
		sort.SliceStable(unread, func(i, j int) bool { return unread[i].CreatedAt > unread[j].CreatedAt })
		paged(w, unread, limit, q.Get("cursor"))
	case strings.HasPrefix(r.URL.Path, "/v1/messages/conversations/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/messages/conversations/")
		for _, thread := range f.threads {
			if thread[0].ConversationID != id {
				continue
			}
			messages := append([]awid.InboxMessage{}, thread...)
			if q.Get("order") == "desc" {
				f.count("newest mails")
				for i, j := 0, len(messages)-1; i < j; i, j = i+1, j-1 {
					messages[i], messages[j] = messages[j], messages[i]
				}
			} else {
				f.count("whole read")
			}
			paged(w, messages, limit, q.Get("cursor"))
			return
		}
		http.NotFound(w, r)
	default:
		f.count("other " + r.URL.Path)
		http.NotFound(w, r)
	}
}

// The walk gives each row exactly the unread count and the last line that
// the whole reads give, on the same threads, for the person and for an agent,
// and makes far fewer requests: one walk of the unread inbox, one read of the
// newest mails of each thread with an unread row or a last line that may be a
// line, and a whole read only of what they cannot settle (Task
// task-hermione-86).
func TestThreadSummariesWalkMatchesWholeReads(t *testing.T) {
	const person, agent, peer = "did:aw:person", "did:aw:agent", "did:aw:peer"
	const personKey = "did:key:z6MkPerson"
	read := "2026-12-19T09:00:00Z"
	clock := 0
	keys := map[string]string{person: personKey, agent: "did:key:z6MkAgent", peer: "did:key:z6MkPeer"}
	// Each mail is signed and verified, as the reader's checked copy of it
	// is (checkedCopies): a line counts only so (Task task-hermione-100).
	mailTo := func(conversation, from, to, body string, unread bool) awid.InboxMessage {
		clock++
		msg := awid.InboxMessage{MessageID: fmt.Sprintf("m%05d", clock), ConversationID: conversation,
			FromDID: keys[from], FromStableID: from, FromAlias: strings.TrimPrefix(from, "did:aw:"), ToStableID: to,
			Body: body, CreatedAt: fmt.Sprintf("2026-12-19T10:%02d:%02dZ", clock/60, clock%60), VerificationStatus: awid.Verified}
		if !unread {
			msg.ReadAt = &read
		}
		return signedRow(msg)
	}
	// mail is a mail of the agent to the person, or of the person to the
	// agent.
	mail := func(conversation, from, body string, unread bool) awid.InboxMessage {
		if from == person {
			return mailTo(conversation, person, agent, body, unread)
		}
		return mailTo(conversation, agent, person, body, unread)
	}
	f := &fakeMailService{requests: map[string]int{}}
	kinds := map[string]int{}
	names := []string{"opened with a parent", "last is a parent line", "the person's parent: words", "read, plain",
		"every mail a line", "encrypted", "encrypted first", "many unread", "thinking lines to the person",
		"between two agents", "some lines read", "the person's rename", "a row without the person", "an unread row without the person"}
	for i := 0; i < 120; i++ {
		id := fmt.Sprintf("%08x-2222-4333-8444-555555555555", i+1)
		var thread []awid.InboxMessage
		kind := names[i%len(names)]
		kinds[kind]++
		switch kind {
		case "opened with a parent":
			thread = append(thread, mail(id, agent, "parent: "+testParentUUID1, true), mail(id, agent, "Work starts.", true), mail(id, agent, "Step one.", true))
		case "last is a parent line":
			thread = append(thread, mail(id, agent, "Hello.", true), mail(id, person, "Hi.", false), mail(id, agent, "parent: "+testParentUUID2, true))
		case "the person's parent: words":
			thread = append(thread, mail(id, agent, "Hello.", false), mail(id, person, "parent: is what I mean", false))
		case "read, plain":
			thread = append(thread, mail(id, agent, "Hello.", false), mail(id, person, "Hi.", false))
		case "every mail a line":
			thread = append(thread, mail(id, agent, "parent: "+testParentUUID1, true), mail(id, agent, "parent: none", true))
		case "encrypted":
			secret := mail(id, agent, "", true)
			secret.ContentMode, secret.Encrypted = awid.ContentModeEncryptedV2, &awid.E2EEMessageEnvelope{}
			thread = append(thread, mail(id, agent, "Hello.", true), secret)
		case "encrypted first":
			// A row of the walk that it cannot read: with the reader's keys it
			// could be a line, so the thread is read whole.
			secret := mail(id, agent, "", true)
			secret.ContentMode, secret.Encrypted = awid.ContentModeEncryptedV2, &awid.E2EEMessageEnvelope{}
			thread = append(thread, secret, mail(id, agent, "Hello.", true))
		case "many unread":
			for j := 0; j < 12; j++ {
				body := fmt.Sprintf("Step %d.", j)
				if j%4 == 0 {
					body = "parent: " + testParentUUID1
				}
				thread = append(thread, mail(id, agent, body, true))
			}
		case "thinking lines to the person":
			thread = append(thread, mail(id, agent, "thinking: Let me look.", true), mail(id, agent, "Here it is.", true), mail(id, agent, "state: waiting for the review", true))
		case "between two agents":
			// No mail of the person: every line is a message. A row cannot show
			// that, so the thread is read whole.
			thread = append(thread, mailTo(id, peer, agent, "thinking: on it", true), mailTo(id, peer, agent, "Hi.", true), mailTo(id, peer, agent, "parent: "+testParentUUID1, true))
		case "some lines read":
			thread = append(thread, mail(id, agent, "thinking: Let me look.", false), mail(id, agent, "Hello.", false),
				mail(id, agent, "Here it is.", true), mail(id, agent, "points: One to go", true))
		case "a row without the person":
			// The service could not name the recipient of the last line, so
			// its row is not the person's; its signature names the person,
			// so a whole read hides it. A row cannot show that.
			line := mail(id, agent, "parent: "+testParentUUID1, false)
			line.ToStableID, line.ToDID = "", personKey
			thread = append(thread, mail(id, person, "Please look.", true), line)
		case "an unread row without the person":
			// The same, for an unread line that is not the last mail: the walk
			// cannot count it.
			line := mail(id, agent, "thinking: Let me look.", true)
			line.ToStableID, line.ToDID = "", personKey
			thread = append(thread, mail(id, person, "Please look.", false), line, mail(id, agent, "Here it is.", true))
		case "the person's rename":
			thread = append(thread, mail(id, agent, "Hello.", true), mail(id, person, "title: A better title", true))
		}
		f.threads = append(f.threads, thread)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.checkedCopies(t)

	for _, reader := range []string{person, agent} {
		f.reader, f.readerDID = reader, ""
		if reader == person {
			f.readerDID = personKey
		}
		c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: person}}
		c.Client.SetStableID(reader)
		whole, walked := f.rows(), f.rows()
		adjustByWholeReads(ctx, c, rowsToAdjust(&whole), whole.QuietLinesExcluded)
		wholeRequests := f.take()
		adjustVisibleThreadSummaries(ctx, c, &walked)
		walkRequests := f.take()

		for i := range whole.Conversations {
			if !reflect.DeepEqual(whole.Conversations[i], walked.Conversations[i]) {
				t.Errorf("%s, thread %d (%s):\nwhole reads %+v\nthe walk    %+v", reader, i, names[i%len(names)], whole.Conversations[i], walked.Conversations[i])
			}
		}
		// What the whole reads change, so that the comparison is not empty.
		before := f.rows()
		changed := 0
		for i := range before.Conversations {
			if !reflect.DeepEqual(before.Conversations[i], whole.Conversations[i]) {
				changed++
			}
		}
		if changed < 30 {
			t.Fatalf("%s: the whole reads change %d rows; the data should make them change many", reader, changed)
		}
		if wholeRequests["whole read"] != len(rowsToAdjust(&before)) || len(wholeRequests) != 1 {
			t.Fatalf("%s: the whole reads made %v; want one whole read of each row that may hold a line", reader, wholeRequests)
		}
		if reader != person {
			t.Logf("%s: whole reads %v; the walk %v", reader, wholeRequests, walkRequests)
			if walkRequests["whole read"] >= wholeRequests["whole read"] {
				t.Fatalf("%s: the walk made %v; want fewer whole reads than %v", reader, walkRequests, wholeRequests)
			}
			continue
		}
		unread := 0
		for _, row := range before.Conversations {
			unread += row.UnreadCount
		}
		want := map[string]int{
			"inbox": (unread + 199) / 200, // pages of 200
			"newest mails": kinds["last is a parent line"] + kinds["the person's parent: words"] + kinds["every mail a line"] +
				kinds["thinking lines to the person"] + kinds["between two agents"] + kinds["some lines read"] +
				kinds["the person's rename"] + kinds["a row without the person"] +
				// Only an unread row of these may be a line.
				kinds["opened with a parent"] + kinds["many unread"],
			"whole read": kinds["encrypted"] + kinds["encrypted first"] + kinds["between two agents"] + kinds["a row without the person"] +
				kinds["an unread row without the person"],
			// The checked copies: the same page of each thread with a row
			// that may be a line, for its unread rows and its newest rows
			// together. No thread is read for them again.
			"check of a page": kinds["opened with a parent"] + kinds["last is a parent line"] + kinds["every mail a line"] +
				kinds["many unread"] + kinds["thinking lines to the person"] + kinds["some lines read"] +
				kinds["the person's rename"],
		}
		if !reflect.DeepEqual(walkRequests, want) {
			t.Fatalf("the person: the walk made %v; want %v", walkRequests, want)
		}
	}
}

// On the real service, from each side: plain `mail threads` (the walk) gives
// each thread that it adjusts (rowsToAdjust, from the service's rows) the
// unread count and the last line that `mail threads --state` gives, which
// reads each thread whole, and leaves every other row as the service gives
// it.
func TestThreadListWalkMatchesWholeReadsOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	agent, person := h.agent, h.person
	peer, _ := h.newAgent("peer")
	to := h.w.person.Person.StableID
	open := func(subject string, parent ...string) threadRun {
		args := []string{"send", "--to-did", to, "--subject", subject, "--body", subject + " starts."}
		if len(parent) > 0 {
			args = append(args, "--parent", parent[0])
		}
		return agent(args...).thread(t)
	}
	top := open("Top")
	// Read by the person before the rest: its mail is read.
	_ = person("inbox")
	child := open("Child", top.ConversationID)
	agent("send", "--conversation-id", child.ConversationID, "--body", "Step one.").thread(t)
	moved := open("Moved")
	agent("send", "--conversation-id", moved.ConversationID, "--parent", top.ConversationID).thread(t)
	replied := open("Replied")
	person("reply", replied.MessageID, "--body", "parent: is what I mean").thread(t)
	cleared := open("Cleared", top.ConversationID)
	person("reply", cleared.MessageID, "--body", "Thanks.").thread(t)
	agent("send", "--conversation-id", cleared.ConversationID, "--parent", "none").thread(t)
	plain := open("Plain")
	for i := 0; i < 5; i++ {
		agent("send", "--conversation-id", plain.ConversationID, "--body", fmt.Sprintf("Step %d.", i)).thread(t)
	}
	thinking := open("Thinking")
	for _, body := range []string{"thinking: Let me look.", "Here it is.", "state: waiting for the review\non: task:fix-the-count"} {
		agent("send", "--conversation-id", thinking.ConversationID, "--body", body).thread(t)
	}
	renamed := open("Renamed")
	person("reply", renamed.MessageID, "--body", "title: A better title").thread(t)
	between := agent("send", "--to", "peer", "--subject", "Between us", "--body", "The first message.").thread(t).ConversationID
	// The parent line goes as a body, as a client before the check of
	// hand-written lines sent it: between two agents it is a message.
	restore := asOlderClient()
	defer restore()
	for _, body := range []string{"thinking: Let me look.", "parent: " + top.ConversationID} {
		agent("send", "--conversation-id", between, "--body", body).thread(t)
	}
	restore()

	for _, side := range []struct {
		who     string
		run     func(...string) commandRun
		threads int
	}{{"agent", agent, 9}, {"person", person, 8}, {"peer", peer, 1}} {
		var rows, walked awid.ConversationsResponse
		if r := side.run("threads", "--limit", "100", "--rows-only"); r.exit != 0 || json.Unmarshal(r.stdout, &rows) != nil {
			t.Fatalf("the %s's threads --rows-only: exit %d: %s %s", side.who, r.exit, r.stdout, r.stderr)
		}
		adjusted := map[string]bool{}
		for _, row := range rowsToAdjust(&rows) {
			adjusted[row.ConversationID] = true
		}
		if r := side.run("threads", "--limit", "100"); r.exit != 0 || json.Unmarshal(r.stdout, &walked) != nil {
			t.Fatalf("the %s's threads: exit %d: %s %s", side.who, r.exit, r.stdout, r.stderr)
		}
		var whole mailThreadsAnswer
		if r := side.run("threads", "--limit", "100", "--state"); r.exit != 0 || json.Unmarshal(r.stdout, &whole) != nil {
			t.Fatalf("the %s's threads --state: exit %d: %s %s", side.who, r.exit, r.stdout, r.stderr)
		}
		if len(rows.Conversations) != side.threads || len(walked.Conversations) != side.threads || len(whole.Conversations) != side.threads {
			t.Fatalf("the %s lists %d threads, %d with --rows-only and %d with --state; want %d", side.who,
				len(walked.Conversations), len(rows.Conversations), len(whole.Conversations), side.threads)
		}
		for i, got := range walked.Conversations {
			want := rows.Conversations[i]
			if adjusted[want.ConversationID] {
				want = whole.Conversations[i].ConversationItem
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the %s's thread %s (adjusted: %v):\nthe walk  %+v\nwant      %+v", side.who, got.Title, adjusted[want.ConversationID], got, want)
			}
		}
		if len(adjusted) == 0 {
			t.Fatalf("the %s's threads: no row is adjusted; the data should make some", side.who)
		}
	}
}

// recordingResolver records each identity that a client asks it for.
type recordingResolver struct {
	mu    sync.Mutex
	asked []string
}

func (r *recordingResolver) Resolve(_ context.Context, identifier string) (*awid.ResolvedIdentity, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, identifier)
	return nil, fmt.Errorf("no identity in this test: %s", identifier)
}

// The newest-mail reads run threadNewestReads at a time, and only they do.
// They check no sender and write no state of the client (the checks of the
// rows that may be lines come after them, one at a time, on the same pages:
// lineChecks): each request is a
// read of a thread's newest mail, the client asks its resolver for no
// identity and writes no pin, and a mail comes back as the service sent it,
// its signature unchecked (a check would mark this one failed). So the reads
// side by side share nothing but the transport (Task task-hermione-86).
func TestThreadNewestReadsCheckNoSenderAndWriteNothing(t *testing.T) {
	const person, agent = "did:aw:person", "did:aw:agent"
	const threads = 3*threadNewestReads + 4
	newest := map[string][]awid.InboxMessage{} // newest first
	var rows []awid.ConversationItem
	var copies []awid.InboxMessage
	for i := 0; i < threads; i++ {
		id := fmt.Sprintf("%08x-2222-4333-8444-555555555555", i+1)
		words := awid.InboxMessage{MessageID: fmt.Sprintf("w%02d", i), ConversationID: id, FromDID: "did:key:z6MkAgent", FromStableID: agent,
			FromAlias: "agent", ToStableID: person, Body: fmt.Sprintf("Words %d.", i), CreatedAt: "2026-12-19T10:00:00Z",
			Signature: "bm90IGEgc2lnbmF0dXJl", SignedPayload: `{"body":"Other words."}`}
		line := words
		line.MessageID, line.Body, line.CreatedAt = fmt.Sprintf("p%02d", i), "parent: "+testParentUUID1, "2026-12-19T10:00:01Z"
		newest[id] = []awid.InboxMessage{line, words}
		// The reader's checked copy of the line: signed as sent, and
		// verified (checkNewest). The checks run after the reads side
		// by side, one at a time, and are not what this test pins.
		copied := line
		copied.Signature, copied.VerificationStatus = "", awid.Verified
		copies = append(copies, signedRow(copied))
		row := indexRow(id, threadIdentity{stableID: agent}, threadIdentity{stableID: person})
		row.LastMessagePreview = line.Body
		rows = append(rows, row)
	}
	useCheckedCopies(t, &lineReads{}, copies)

	var mu sync.Mutex
	inFlight, most := 0, 0
	var other []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.URL.Path, "/v1/messages/conversations/")
		if r.Method != http.MethodGet || !ok || newest[id] == nil || r.URL.Query().Get("order") != "desc" {
			mu.Lock()
			other = append(other, r.Method+" "+r.URL.String())
			mu.Unlock()
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		// Each read waits until threadNewestReads are under way, or for a
		// short time: reads one at a time are slow here, and never overlap.
		for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			mu.Lock()
			full := inFlight >= threadNewestReads
			mu.Unlock()
			if full {
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: newest[id]})
		mu.Lock()
		inFlight--
		mu.Unlock()
	}))
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &recordingResolver{}
	raw.SetResolver(resolver)
	pins, pinFile := awid.NewPinStore(), filepath.Join(t.TempDir(), "known_agents.yaml")
	raw.SetPinStore(pins, pinFile)
	c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: person}}
	c.Client.SetStableID(person)

	resp := &awid.ConversationsResponse{Conversations: rows}
	adjustVisibleThreadSummaries(context.Background(), c, resp)
	for i, row := range resp.Conversations {
		if want := fmt.Sprintf("Words %d.", i); row.LastMessagePreview != want {
			t.Fatalf("row %d: last line %q; want %q", i, row.LastMessagePreview, want)
		}
	}
	if most != threadNewestReads || len(other) != 0 {
		t.Fatalf("at most %d reads at a time, and the other requests %v; want %d, and none", most, other, threadNewestReads)
	}
	if len(resolver.asked) != 0 || len(pins.Pins) != 0 || len(pins.Addresses) != 0 {
		t.Fatalf("the reads checked senders: the resolver was asked %v, pins %v %v", resolver.asked, pins.Pins, pins.Addresses)
	}
	if _, err := os.Stat(pinFile); !os.IsNotExist(err) {
		t.Fatalf("the reads wrote the pin file: %v", err)
	}

	// The mail comes back as the service sent it.
	id := rows[0].ConversationID
	page, err := fetchNewest(context.Background(), c, id)
	if err != nil {
		t.Fatal(err)
	}
	newestRows, ok := lastMessageRowsOf(page, person)
	var sent []awid.InboxMessage
	if data, err := json.Marshal(newest[id]); err != nil || json.Unmarshal(data, &sent) != nil {
		t.Fatal(err)
	}
	if !ok || !reflect.DeepEqual(newestRows, sent) {
		t.Fatalf("the newest mails %+v (ok %v); want the service's rows unchanged, %+v", newestRows, ok, sent)
	}
}
