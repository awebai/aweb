package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// The threads that are read for a thread, under it or not. A thread that could
// not be read, and a walk that stopped, are said: they may hide an open one.
func TestThreadsUnder(t *testing.T) {
	state := map[string]threadState{
		"a": {ParentConversationID: "t"},
		"b": {ParentConversationID: "u"},
		"c": {unread: true},
		"d": {ParentConversationID: "t", Resolved: true},
		"e": {threadParentCheck: threadParentCheck{ParentCheck: unavailableParent("m9")}},
		"f": {ParentConversationID: "t", Resolved: true, Unknown: "message m8 cannot be checked"},
		"g": {Unknown: "its mail is encrypted"},
		"h": {threadParentCheck: threadParentCheck{ParentCheck: &parentCheckState{MessageID: "m7", Status: parentCheckCycle}}},
		"n": {ParentConversationID: "t"},
		"o": {ParentConversationID: "n"},
		"p": {ParentConversationID: "t"},
	}
	read := func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		answer := mailThreadsAnswer{}
		for _, item := range page.Conversations {
			answer.Conversations = append(answer.Conversations, mailThreadItem{ConversationItem: item, Thread: state[item.ConversationID]})
		}
		return answer, nil
	}
	page := func(next string, ids ...string) *awid.ConversationsResponse {
		answer := &awid.ConversationsResponse{NextCursor: next}
		for _, id := range ids {
			answer.Conversations = append(answer.Conversations, awid.ConversationItem{ConversationID: id, Title: "Title " + id})
		}
		return answer
	}
	since := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	quiet := func(next string, items ...awid.ConversationItem) *awid.ConversationsResponse {
		return &awid.ConversationsResponse{Conversations: items, NextCursor: next, QuietLinesExcluded: true}
	}
	at := func(id string, last, line time.Duration) awid.ConversationItem {
		item := awid.ConversationItem{ConversationID: id, Title: "Title " + id, LastMessageAt: since.Add(last).Format(time.RFC3339)}
		if line != 0 {
			item.NewestLineAt = since.Add(line).Format(time.RFC3339)
		}
		return item
	}
	began := map[string]time.Time{"n": since.Add(-48 * time.Hour), "o": since.Add(-50 * time.Hour)}
	count := func(item mailThreadItem) *countedThread {
		if item.ConversationID == "p" {
			return nil
		}
		return &countedThread{id: item.ConversationID, parent: item.Thread.ParentConversationID, began: began[item.ConversationID]}
	}
	for _, c := range []struct {
		name    string
		list    func(cursor string) (*awid.ConversationsResponse, error)
		threads string
		untold  []untoldThing
	}{
		{"open and resolved, on two pages", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return page("2", "t", "a", "b"), nil
			}
			return page("", "d"), nil
		}, "a b d", nil},
		{"a thread that cannot be read, and then the service", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return page("2", "a", "c"), nil
			}
			return nil, errors.New("the service\nis down")
		}, "a", []untoldThing{{owedThread, "the service is down"}, {owedThread, "1 thread could not be read or checked"}}},
		{"a list past the walk's bound", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return page("on", "a"), nil
			}
			return page("on", "b"), nil
		}, "a b", []untoldThing{{owedThread, "only the 2000 newest threads were looked at"}}},
		{"a parent line that could not be checked", func(string) (*awid.ConversationsResponse, error) {
			return page("", "e"), nil
		}, "e", []untoldThing{{owedThread, "1 thread could not be read or checked"}}},
		{"a thread under it whose last act could not be checked", func(string) (*awid.ConversationsResponse, error) {
			return page("", "f"), nil
		}, "f", nil},
		{"threads that are known not to be under it", func(string) (*awid.ConversationsResponse, error) {
			return page("", "g", "h"), nil
		}, "g h", nil},
		{"a thread that the count leaves out", func(string) (*awid.ConversationsResponse, error) {
			return page("", "a", "p"), nil
		}, "a", nil},
		{"older threads, two of them put under it later", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return quiet("2", at("b", time.Hour, 0), at("a", -time.Hour, time.Minute), at("c", -time.Hour, 0)), nil
			}
			return quiet("", at("c", -2*time.Hour, -time.Hour), at("d", -72*time.Hour, time.Second)), nil
		}, "b a d", nil},
		{"a thread under an older one that was put under it later", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return quiet("2", at("b", time.Hour, 0), at("o", -40*time.Hour, 0)), nil
			}
			return quiet("", at("n", -47*time.Hour, time.Minute), at("g", -49*time.Hour, 0)), nil
		}, "b n o g", nil},
		{"a service that counts each line as activity", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor != "" {
				t.Error("the walk went on past the first older thread")
			}
			answer := quiet("2", at("a", time.Hour, 0), at("d", -time.Hour, time.Minute))
			answer.QuietLinesExcluded = false
			return answer, nil
		}, "a", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := &countedThread{id: "t", began: since}
			found, untold := threadsUnder(root, c.list, read, count)
			var ids []string
			for _, thread := range found[1:] {
				ids = append(ids, thread.id)
			}
			if threads := strings.Join(ids, " "); found[0] != root || threads != c.threads || !reflect.DeepEqual(untold, c.untold) {
				t.Errorf("threads %q, cannot tell %+v; want %q, %+v", threads, untold, c.threads, c.untold)
			}
		})
	}
}

// threadService answers the whole mail of each thread, and the agent's list of
// threads. It counts how many reads of whole threads run at one time: each
// waits until atOnce are under way, or for a short time.
type threadService struct {
	mails    map[string][]awid.InboxMessage
	listed   []awid.ConversationItem
	atOnce   int
	mu       sync.Mutex
	inFlight int
	most     int
	lists    []string
	// whole is how many times each thread was read.
	whole map[string]int
	// newestFirst: the list is in the order of the threads' last mails, and a
	// quiet line moves none of them.
	newestFirst bool
}

func (s *threadService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/conversations" {
		s.mu.Lock()
		s.lists = append(s.lists, r.URL.Query().Get("participant_did"))
		listed := slices.Clone(s.listed)
		s.mu.Unlock()
		if s.newestFirst {
			slices.SortStableFunc(listed, func(a, b awid.ConversationItem) int {
				return syncTime(b.LastMessageAt).Compare(syncTime(a.LastMessageAt))
			})
		}
		_ = json.NewEncoder(w).Encode(awid.ConversationsResponse{Conversations: listed, QuietLinesExcluded: s.newestFirst})
		return
	}
	if id, one := strings.CutPrefix(r.URL.Path, "/v1/conversations/"); one {
		s.mu.Lock()
		at := slices.IndexFunc(s.listed, func(item awid.ConversationItem) bool { return item.ConversationID == id })
		s.mu.Unlock()
		if at < 0 {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(s.listed[at])
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/messages/conversations/")
	s.mu.Lock()
	mails, found := s.mails[id]
	if s.whole == nil {
		s.whole = map[string]int{}
	}
	s.whole[id]++
	s.inFlight++
	s.most = max(s.most, s.inFlight)
	s.mu.Unlock()
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		s.mu.Lock()
		full := s.inFlight >= s.atOnce
		s.mu.Unlock()
		if full {
			break
		}
	}
	if found {
		_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: mails})
	} else {
		http.NotFound(w, r)
	}
	s.mu.Lock()
	s.inFlight--
	s.mu.Unlock()
}

// client is the agent's messaging client of the service, its pins, the file
// that they would be written to, and the resolver that a check asks.
func (s *threadService) client(t *testing.T, agent, person string) (messaging, *awid.PinStore, string, *recordingResolver) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver, pins, file := &recordingResolver{}, awid.NewPinStore(), filepath.Join(t.TempDir(), "known_agents.yaml")
	raw.SetResolver(resolver)
	raw.SetPinStore(pins, file)
	raw.SetStableID(agent)
	return messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: person}}, pins, file, resolver
}

// The whole threads of a page are read wholeThreadReads at a time, and the
// senders of their mail are checked after that: a read alone checks no sender
// and writes no state of the client. The answer keeps the page's order, and a
// thread that cannot be read is said for itself.
func TestWholeThreadsAreReadAtTheSameTimeAndCheckedAfter(t *testing.T) {
	const person, agent = "did:aw:person", "did:aw:agent"
	service := &threadService{mails: map[string][]awid.InboxMessage{}, atOnce: wholeThreadReads}
	page := &awid.ConversationsResponse{}
	for i := range 2*wholeThreadReads + 1 {
		id := fmt.Sprintf("%08x-2222-4333-8444-555555555555", i+1)
		page.Conversations = append(page.Conversations, indexRow(id, threadIdentity{stableID: agent}, threadIdentity{stableID: person}))
		service.mails[id] = []awid.InboxMessage{{MessageID: "m" + id, ConversationID: id, FromDID: "did:key:z6MkPerson", FromStableID: person,
			ToStableID: agent, Body: "Words.", CreatedAt: "2026-12-19T10:00:00Z", Signature: "bm90IGEgc2lnbmF0dXJl", SignedPayload: `{"body":"Other words."}`}}
	}
	missing := page.Conversations[2].ConversationID
	delete(service.mails, missing)
	page.Conversations = append(page.Conversations, awid.ConversationItem{ConversationID: "no-uuid"})
	c, pins, file, resolver := service.client(t, agent, person)

	for i, fetched := range fetchConversations(t.Context(), c, page.Conversations) {
		id := page.Conversations[i].ConversationID
		want, unread := service.mails[id], id == missing || id == "no-uuid"
		if (fetched.err != nil) != unread || !unread && !reflect.DeepEqual(fetched.unchecked.Messages, want) {
			t.Errorf("thread %d: %+v; want the service's rows unchanged: %+v", i, fetched, want)
		}
	}
	if service.most != wholeThreadReads {
		t.Errorf("at most %d threads were read at one time; want %d", service.most, wholeThreadReads)
	}
	if _, err := os.Stat(file); len(resolver.asked) != 0 || len(pins.Pins) != 0 || len(pins.Addresses) != 0 || !os.IsNotExist(err) {
		t.Errorf("the reads checked senders: the resolver was asked %v, pins %v %v, their file %v", resolver.asked, pins.Pins, pins.Addresses, err)
	}

	answer, err := readThreads(t.Context(), c, page)
	if err != nil || len(answer.Conversations) != len(page.Conversations) {
		t.Fatalf("%d threads, %v; want %d", len(answer.Conversations), err, len(page.Conversations))
	}
	for i, item := range answer.Conversations {
		id := page.Conversations[i].ConversationID
		if unread := id == missing || id == "no-uuid"; item.ConversationID != id || item.Thread.unread != unread {
			t.Errorf("thread %d: %s, not read: %t (%s); want %s, %t", i, item.ConversationID, item.Thread.unread, item.Thread.Unknown, id, unread)
		} else if !unread && (len(item.mail) != 1 || item.mail[0].MessageID != "m"+id || item.mail[0].VerificationStatus != awid.Failed) {
			t.Errorf("thread %d: its mail %+v; want its own, with its sender checked", i, item.mail)
		}
	}
}

// A card asks for the agent's threads one time: the first page gives the
// thread's own row, and the threads under it.
func TestCardListsTheThreadsOnce(t *testing.T) {
	const person, agent, id, other = "did:aw:person", "did:aw:agent", "00000001-2222-4333-8444-555555555555", "00000002-2222-4333-8444-555555555555"
	service := &threadService{mails: map[string][]awid.InboxMessage{}}
	for _, thread := range []string{other, id} {
		service.listed = append(service.listed, indexRow(thread, threadIdentity{stableID: agent}, threadIdentity{stableID: person}))
		service.mails[thread] = []awid.InboxMessage{{MessageID: "m" + thread, ConversationID: thread, FromStableID: person, ToStableID: agent, Subject: "Title " + thread, Body: "Words.", CreatedAt: "2026-12-19T10:00:00Z"}}
	}
	c, _, _, _ := service.client(t, agent, person)
	card, reads, err := readThreadCard(t.Context(), c, id)
	if err != nil || card.Title != "Title "+id {
		t.Fatalf("the card %+v, %v", card, err)
	}
	if !reflect.DeepEqual(service.lists, []string{""}) {
		t.Errorf("the lists that were asked for, by participant: %q; want one, of all threads", service.lists)
	}
	if row := reads.indexed(id); row == nil || row.ConversationID != id {
		t.Errorf("the thread's own row: %+v", row)
	}
	if row := reads.indexed("00000003-2222-4333-8444-555555555555"); row != nil {
		t.Errorf("a thread that is not on the page: %+v; want none", row)
	}
}

// The agents are read with no look at a remote that this machine saw in the
// last day: without the age the answer is the same, and much later.
func TestAgentsAreReadWithNoLookAtARemote(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	o.answer(t, "rows", []any{row("builder", "idle")})
	rows, err := frameworkStatusRows(t.Context(), o.folder)
	if err != nil || len(rows) != 1 || rows[0].Instance != "builder" {
		t.Fatalf("the agents: %+v, %v", rows, err)
	}
	said, err := os.ReadFile(filepath.Join(o.answers, "calls"))
	var args []string
	if err != nil || json.Unmarshal(said, &args) != nil {
		t.Fatalf("the calls of the framework: %s, %v", said, err)
	}
	if want := []string{"status", "--json", "--max-age", "86400", "--dir", o.folder}; !reflect.DeepEqual(args, want) {
		t.Fatalf("the framework was called with %q; want %q", args, want)
	}
}
