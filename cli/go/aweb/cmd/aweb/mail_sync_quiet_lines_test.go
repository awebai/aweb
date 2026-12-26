package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// Conversations of the quiet line tests.
const (
	quietWaits  = "d1111111-2222-4333-8444-555555555555"
	quietWorks  = "d2222222-2222-4333-8444-555555555555"
	quietStill  = "d3333333-2222-4333-8444-555555555555"
	quietRecent = "d4444444-2222-4333-8444-555555555555"
)

// quietMailAt is a verified mail of the agent to the person whose body says
// line, with the signed field thread_line that a client writes for it.
func quietMailAt(messageID, conversation, body string, minute int) awid.InboxMessage {
	line, ok := awid.ThreadLineOfBody(body)
	if !ok {
		panic("no thread line: " + body)
	}
	mail := noticeMailOf(messageID, conversation, body, "", awid.Verified)
	mail.SignedPayload = awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", ToDID: noticeRecipient, ToStableID: "did:aw:person",
		Type: "mail", MessageID: messageID, ConversationID: conversation, Body: body, ThreadLine: &line,
	})
	mail.CreatedAt = syncTestTime(minute)
	return mail
}

// quietService is a service in pages of two threads. With threadLines it
// leaves the quiet lines out of a thread's activity and says so, as a service
// with thread lines does; without, each is the thread's last message, as on a
// service that knows no thread lines.
type quietService struct {
	syncReaderFake
	threadLines bool
	lists       int
}

func (f *quietService) syncThreads(_ context.Context, _ int, cursor string) (*syncThreadsPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	rows := map[string]*awid.ConversationItem{}
	for _, mail := range f.mails {
		row := rows[mail.ConversationID]
		if row == nil {
			row = &awid.ConversationItem{ConversationType: "mail", ConversationID: mail.ConversationID, FirstMessageID: mail.MessageID}
			if f.threadLines {
				row.ThreadLines = new([]awid.InboxMessage{})
			}
			rows[mail.ConversationID] = row
		}
		line := mail.ThreadLine()
		if !f.threadLines || line == nil {
			row.LastMessageAt = max(row.LastMessageAt, mail.CreatedAt)
			continue
		}
		if line.Key == awid.LineThinking {
			// The service points at no thinking line.
			continue
		}
		// The newest line of each key.
		lines := slices.DeleteFunc(*row.ThreadLines, func(other awid.InboxMessage) bool { return other.ThreadLine().Key == line.Key })
		*row.ThreadLines = append(lines, mail)
	}
	var all []awid.ConversationItem
	for _, row := range rows {
		all = append(all, *row)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastMessageAt > all[j].LastMessageAt })
	from, _ := strconv.Atoi(cursor)
	to := min(from+2, len(all))
	page := &awid.ConversationsResponse{Conversations: all[from:to], QuietLinesExcluded: f.threadLines}
	if to < len(all) {
		page.NextCursor = strconv.Itoa(to)
	}
	return syncThreadsOf(page), nil
}

// The list says when a thread's newest quiet line came and whether its agent
// works, as the service gives the lines, and a row carries no line itself:
// nobody checked them.
func TestMailSyncThreadsNoteTheNewestQuietLine(t *testing.T) {
	asked := ""
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.RequestURI()
		row := func(id string, lines ...awid.InboxMessage) awid.ConversationItem {
			return awid.ConversationItem{ConversationType: "mail", ConversationID: id, ThreadLines: &lines, StateEvidence: &lines}
		}
		_ = json.NewEncoder(w).Encode(awid.ConversationsResponse{QuietLinesExcluded: true, NextCursor: "c-2", Conversations: []awid.ConversationItem{
			row(quietWorks, quietMailAt("m1", quietWorks, "title: One", 1), quietMailAt("m2", quietWorks, "state: working", 2)),
			row(quietStill, quietMailAt("m3", quietStill, "state: idle", 3), quietMailAt("m4", quietStill, "title: Two", 4)),
			row(quietRecent),
			{ConversationType: "mail", ConversationID: quietWaits},
		}})
	})
	client, err := awid.New(origin)
	if err != nil {
		t.Fatal(err)
	}
	page, err := messaging{Client: &aweb.Client{Client: client}}.syncThreads(t.Context(), 100, "c-1")
	if err != nil {
		t.Fatal(err)
	}
	if asked != "/v1/conversations?conversation_type=mail&cursor=c-1&limit=100" || page.next != "c-2" || !page.quietLinesExcluded {
		t.Fatalf("asked %s, got %+v", asked, page)
	}
	type noted struct {
		at      string
		working bool
	}
	var got []noted
	for _, row := range page.threads {
		got = append(got, noted{row.newestLineAt, row.working})
		if row.ThreadLines != nil || row.StateEvidence != nil {
			t.Errorf("%s: the row carries mails that nobody checked", row.ConversationID)
		}
	}
	if want := []noted{{syncTestTime(2), true}, {syncTestTime(4), false}, {}, {}}; !slices.Equal(got, want) {
		t.Fatalf("the rows say %v; want %v", got, want)
	}
}

func quietMails() []awid.InboxMessage {
	return []awid.InboxMessage{
		syncMailAt("waits-1", quietWaits, 0, awid.Verified),
		syncMailAt("works-1", quietWorks, 1, awid.Verified),
		syncMailAt("still-1", quietStill, 2, awid.Verified),
		quietMailAt("works-2", quietWorks, "state: working", 3),
		quietMailAt("still-2", quietStill, "state: idle", 4),
		syncMailAt("recent-1", quietRecent, 35, awid.Verified),
		// The program is offline from here (minute 30, less the overlap).
		quietMailAt("waits-2", quietWaits, "state: waiting | the tests", 40),
		quietMailAt("waits-3", quietWaits, "points: update\n\n- [ ] The tests", 41),
		quietMailAt("works-3", quietWorks, "thinking: I read the plan", 42),
	}
}

// mailTexts are the mail lines of out, as printed, by message ID.
func mailTexts(out *syncBuffer) map[string]string {
	found := map[string]string{}
	for _, text := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(text, `{"type":"mail"`) {
			_, id, _ := strings.Cut(text, `"message_id":"`)
			id, _, _ = strings.Cut(id, `"`)
			found[id] = text
		}
	}
	return found
}

// After a time offline, a start with the cursor prints each quiet line that
// came since: a state, a points update, and the thinking line of an agent that
// still works. It does so on a service that has thread lines, where none of
// them moves its thread, and on one that has none; and the mail lines of the
// two are the same, byte for byte.
func TestMailSyncCatchUpFindsQuietLinesOnBothServices(t *testing.T) {
	want := []string{"recent-1", "waits-2", "waits-3", "works-3"}
	var before map[string]string
	for _, threadLines := range []bool{false, true} {
		s, out, _ := testSync()
		s.linesDue = true
		s.since = syncTime(syncTestTime(30))
		s.newest = s.since
		src := &quietService{syncReaderFake: syncReaderFake{mails: quietMails()}, threadLines: threadLines}
		if err := s.catchUp(context.Background(), src); err != nil {
			t.Fatal(err)
		}
		texts := mailTexts(out)
		var printed []string
		for id := range texts {
			printed = append(printed, id)
		}
		slices.Sort(printed)
		if !slices.Equal(printed, want) {
			t.Fatalf("thread lines %v: the catch-up printed the mails %v; want %v\n%s", threadLines, printed, want, out)
		}
		for id, text := range texts {
			if signed := id != "recent-1"; strings.Contains(text, `},"thread_line":{"key":`) != signed {
				t.Errorf("thread lines %v: the mail line of %s has the signed field %v: %s", threadLines, id, !signed, text)
			}
		}
		if before != nil && !reflect.DeepEqual(texts, before) {
			t.Errorf("the mail lines differ between the two services:\n%v\n%v", before, texts)
		}
		before = texts
		// The next cursor is at the newest activity of the first page, which
		// is what the service had when the catch-up began. So a quiet line of
		// a later page can print again, and no mail that came meanwhile is
		// passed.
		top := 42
		if threadLines {
			top = 35
		}
		if at, _ := parseSyncCursor(s.cursor, s.scope); !at.Equal(syncTime(syncTestTime(top))) {
			t.Errorf("thread lines %v: the cursor stands at %s", threadLines, at)
		}
	}
}

// A service with thread lines is asked for the whole list only when lines are
// due: at the start, and when the notice follower asks. A service with none
// is asked as before, to the first row that is older than the cursor. After
// more pages than one, the top is asked for again: two pages of it on the
// service whose lines move their threads there, and else one.
func TestMailSyncReadsTheWholeListOnlyForDueLines(t *testing.T) {
	for _, tc := range []struct {
		threadLines, due, always bool
		lists                    int
	}{
		{threadLines: false, due: true, lists: 2 + 2},
		{threadLines: true, due: false, lists: 1},
		{threadLines: true, due: true, lists: 2 + 1},
		{threadLines: true, always: true, lists: 2 + 1},
	} {
		s, _, _ := testSync()
		s.linesDue, s.linesAlways = tc.due, tc.always
		s.newest = syncTime(syncTestTime(34))
		src := &quietService{syncReaderFake: syncReaderFake{mails: quietMails()}, threadLines: tc.threadLines}
		if err := s.catchUp(context.Background(), src); err != nil {
			t.Fatal(err)
		}
		if src.lists != tc.lists {
			t.Errorf("%+v: the catch-up asked for %d pages of the list", tc, src.lists)
		}
		if s.linesDue {
			t.Errorf("%+v: lines are due after a catch-up that ended", tc)
		}
	}
}

// failingThreads is a service whose reads of a thread fail.
type failingThreads struct{ *quietService }

func (failingThreads) MailConversationWithParams(context.Context, awid.MailConversationParams) (*awid.InboxResponse, error) {
	return nil, fmt.Errorf("the read did not reach the service")
}

// A catch-up that fails leaves its lines due.
func TestMailSyncLinesStayDueAfterAFailure(t *testing.T) {
	s, _, _ := testSync()
	s.linesDue = true
	s.newest = syncTime(syncTestTime(30))
	src := failingThreads{&quietService{syncReaderFake: syncReaderFake{mails: quietMails()}, threadLines: true}}
	if err := s.catchUp(context.Background(), src); err == nil || !s.linesDue {
		t.Fatalf("the catch-up gave %v, and lines are due: %v", err, s.linesDue)
	}
}

// Live, on a service with thread lines, no event says a quiet line, and the
// follower prints its mail line: also when the body says something else than
// the field, which the service does not read. A mail that the event stream
// said is not read.
func TestMailSyncNoticeFollowerPrintsQuietLines(t *testing.T) {
	shortNoticeWaits(t, 20*time.Millisecond)
	const other, held = "a7777777-2222-4333-8444-555555555555", "a8888888-2222-4333-8444-555555555555"
	s, out, _ := noticeSync()
	s.threadLine(awid.ConversationItem{ConversationType: "mail", ConversationID: noticeThread})
	s.expect(noticeExpected)
	out.mu.Lock()
	out.buf.Reset()
	out.mu.Unlock()
	state := quietMailAt(noticeResolve, noticeThread, "state: working", 1)
	disagrees := quietMailAt(noticePrinted, noticeThread, "thinking: I read the plan", 2)
	disagrees.Body = "The plan is wrong."
	stale := quietMailAt(held, noticeThread, "state: idle", 3)
	stale.VerificationStatus = awid.VerificationStale
	src := &fakeNotices{
		streams: []fakeNoticeStream{
			{frames: []string{
				noticeFrame("ready", map[string]any{}),
				noticeFrame("reset", map[string]any{"cursor": "c-0"}),
				noticeHint(noticeResolve, noticeThread, "c-1", 1),
				noticeHint(noticePrinted, noticeThread, "c-2", 2),
				noticeHint(noticeExpected, noticeThread, "c-3", 3),
				noticeHint(noticeOrdinary, noticeThread, "c-4", 4),
				noticeHint(held, noticeThread, "c-5", 5),
				noticeHint(other, noticeParent, "c-6", 6),
			}},
			{frames: []string{noticeFrame("ready", map[string]any{})}, hold: true},
		},
		messages: map[string]awid.InboxMessage{
			noticeResolve:  state,
			noticePrinted:  disagrees,
			noticeOrdinary: noticeMailOf(noticeOrdinary, noticeThread, "state: working", "", awid.Verified),
			held:           stale,
			other:          quietMailAt(other, noticeParent, "points: update\n\n- [x] The tests", 4),
		},
	}
	stop, _ := follow(s, src)
	waitFor(t, "second stream", func() bool { opened, _, _ := src.asked(); return len(opened) >= 2 })
	stop()

	_, reads, threads := src.asked()
	if want := []string{noticeResolve, noticePrinted, noticeOrdinary, held, other}; !slices.Equal(reads, want) {
		t.Fatalf("the follower read %v; want %v", reads, want)
	}
	if len(threads) != 0 {
		t.Fatalf("the follower read the state of %v for quiet lines", threads)
	}
	if !slices.Equal(src.rows, []string{noticeParent}) {
		t.Fatalf("the follower asked for the lines of the threads %v; want only the one that was not printed", src.rows)
	}
	lines := linesOf(t, out)
	if got, want := shape(lines), []string{"mail " + noticeResolve, "mail " + noticePrinted, "mail " + noticeOrdinary, "mail " + other}; !slices.Equal(got, want) {
		t.Fatalf("the follower printed %v; want %v", got, want)
	}
	if !s.isHeld(held) {
		t.Fatal("a quiet line whose evidence cannot be read for now is not held")
	}
	mail := mailOf(t, lines, noticeResolve)
	if mail["body"] != "state: working" || mail["thread_line"] != nil || mail["signed_payload"] != nil {
		t.Fatalf("the mail line of a quiet line: %v", mail)
	}
	// Beside the mail, the line that it signed.
	if want := map[string]any{"key": "state", "value": "working"}; !reflect.DeepEqual(lines[0]["thread_line"], want) {
		t.Fatalf("the mail line has the thread_line %v; want %v", lines[0]["thread_line"], want)
	}
}

// A mail line has the signed field thread_line beside its mail, as the sender
// signed it, when it is a line and the body says the same. When the field is
// there and is no line, or the body says something else, the mail is ordinary
// mail and the field is null. Without a field, a line that only the body says
// is the program's to read.
func TestMailSyncMailLineCarriesTheSignedThreadLine(t *testing.T) {
	waits := quietMailAt("m-waits", quietWaits, "state: waiting for the review\non: task:fix-the-count", 1)
	parent := quietMailAt("m-parent", quietWaits, "parent: none", 2)
	points := quietMailAt("m-points", quietWaits, "points: update\n\n- [x] The tests", 3)
	disagrees := quietMailAt("m-disagrees", quietWaits, "title: One", 4)
	disagrees.SignedPayload = strings.Replace(disagrees.SignedPayload, `"thread_line":{"key":"title","value":"One"}`, `"thread_line":{"key":"title","value":"Two"}`, 1)
	if line := disagrees.ThreadLine(); line == nil || *line.Value != "Two" {
		t.Fatalf("the mail that disagrees signed %+v", line)
	}
	unknown := quietMailAt("m-unknown", quietWaits, "title: One", 8)
	unknown.SignedPayload = strings.Replace(unknown.SignedPayload, `"thread_line":{"key":"title","value":"One"}`, `"thread_line":{"key":"mood","value":"One"}`, 1)
	if !unknown.CarriesThreadLine() || unknown.ThreadLine() != nil {
		t.Fatalf("the mail with an unknown line signed %s", unknown.SignedPayload)
	}
	old := noticeMailOf("m-old", quietWaits, "state: idle", "", awid.Verified)
	old.CreatedAt = syncTestTime(5)
	plain := syncMailAt("m-plain", quietWaits, 6, awid.Verified)
	withheld := quietMailAt("m-withheld", quietWaits, "state: idle", 7)
	withheld.VerificationStatus = awid.Failed

	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), &syncReaderFake{mails: []awid.InboxMessage{waits, parent, points, disagrees, old, plain, withheld, unknown}}); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, text := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var line struct {
			Type       string            `json:"type"`
			Mail       awid.InboxMessage `json:"mail"`
			MessageID  string            `json:"message_id"`
			ThreadLine json.RawMessage   `json:"thread_line"`
		}
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if line.Type != "mail" && line.Type != "withheld" {
			continue
		}
		id := line.MessageID + line.Mail.MessageID
		if got[id] = "none"; line.ThreadLine != nil {
			got[id] = string(line.ThreadLine)
		}
	}
	want := map[string]string{
		"m-waits":     `{"key":"state","note":"for the review","on":"task:fix-the-count","value":"waiting"}`,
		"m-parent":    `{"key":"parent","value":null}`,
		"m-points":    `{"key":"points"}`,
		"m-disagrees": "null", "m-unknown": "null",
		"m-old": "none", "m-plain": "none", "m-withheld": "none",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("the thread_line of each mail line:\n%v\nwant\n%v", got, want)
	}
}

// Hints that come together wait for the event stream together, and not one
// after the other.
func TestMailSyncQuietLinesOfABurstWaitOnce(t *testing.T) {
	const hold, burst = 400 * time.Millisecond, 12
	shortNoticeWaits(t, hold)
	s, out, _ := noticeSync()
	s.threadLine(awid.ConversationItem{ConversationType: "mail", ConversationID: noticeThread})
	frames := []string{noticeFrame("ready", map[string]any{}), noticeFrame("reset", map[string]any{"cursor": "c-0"})}
	messages := map[string]awid.InboxMessage{}
	for i := 1; i <= burst; i++ {
		id := fmt.Sprintf("b%07d-2222-4333-8444-555555555555", i)
		messages[id] = quietMailAt(id, noticeThread, fmt.Sprintf("thinking: step %d", i), i)
		frames = append(frames, noticeHint(id, noticeThread, fmt.Sprintf("c-%d", i), i))
	}
	src := &fakeNotices{streams: []fakeNoticeStream{{frames: frames, hold: true}}, messages: messages}
	began := time.Now()
	stop, _ := follow(s, src)
	defer stop()
	waitFor(t, "line of each mail", func() bool { return len(mailTexts(out)) == burst })
	if took := time.Since(began); took < hold || took > burst*hold/2 {
		t.Fatalf("%d quiet lines came after %s; want one hold of %s", burst, took, hold)
	}
}

// While the notice stream is down, a catch-up looks for the quiet lines itself:
// its cursor goes past them, and the process may end before the stream opens
// again, however long it was down.
func TestMailSyncCatchUpWhileTheNoticeStreamIsDownFindsQuietLines(t *testing.T) {
	shortNoticeWaits(t, time.Millisecond)
	s, out, _ := testSync()
	s.newest = syncTime(syncTestTime(30))
	notices := &fakeNotices{streams: []fakeNoticeStream{{err: errors.New("no answer")}}}
	stop, _ := follow(s, notices)
	waitFor(t, "second open", func() bool { opened, _, _ := notices.asked(); return len(opened) >= 2 })
	stop()
	mails := append(quietMails(), syncMailAt("recent-2", quietRecent, 50, awid.Verified))
	if err := s.catchUp(context.Background(), &quietService{syncReaderFake: syncReaderFake{mails: mails}, threadLines: true}); err != nil {
		t.Fatal(err)
	}
	if at, _ := parseSyncCursor(s.cursor, s.scope); !at.Equal(syncTime(syncTestTime(50))) {
		t.Fatalf("the cursor stands at %s", at)
	}
	texts := mailTexts(out)
	for _, id := range []string{"waits-2", "waits-3", "works-3", "recent-2"} {
		if texts[id] == "" {
			t.Errorf("the catch-up moved the cursor past %s and did not print it", id)
		}
	}
}

// oldClientCursor is the cursor that the client of before the quiet lines
// (27fc7362) wrote for this scope, after a catch-up whose newest mail was at
// minute 41.
const oldClientCursor = "s1.b9e091518a4a462e.hpa8qcglxc"

// A sync of before the quiet lines ran beside agents that already sent them,
// went on with its catch-ups, and is replaced by this one. The first catch-up
// from its cursor prints each quiet line that the old one did not see, however
// long the two ran side by side; the next start reads nothing whole again.
func TestMailSyncStartsFromAnOldClientsCursorWithItsMissedLines(t *testing.T) {
	scope := syncCursorScope("did:aw:person", "example.com", "admin:example.com", "https://aweb.example")
	at, ok := parseSyncCursor(oldClientCursor, scope)
	if !ok || !at.Equal(syncTime(syncTestTime(41))) || !cursorBeforeLines(oldClientCursor) {
		t.Fatalf("the old client's cursor reads as %s, %v", at, ok)
	}
	src := &quietService{threadLines: true, syncReaderFake: syncReaderFake{mails: []awid.InboxMessage{
		syncMailAt("waits-1", quietWaits, 0, awid.Verified),
		syncMailAt("works-1", quietWorks, 1, awid.Verified),
		syncMailAt("still-1", quietStill, 2, awid.Verified),
		// Half an hour before the old sync's last catch-up, and seconds.
		quietMailAt("works-2", quietWorks, "state: waiting | the tests", 10),
		quietMailAt("waits-2", quietWaits, "state: waiting | an answer", 40),
		quietMailAt("waits-3", quietWaits, "points: update\n\n- [ ] The tests", 40),
		syncMailAt("recent-1", quietRecent, 41, awid.Verified),
	}}}
	start := func(cursor string) (*mailSync, []string) {
		t.Helper()
		s, out, _ := testSync()
		s.scope, s.linesDue = scope, true
		if !s.takeCursor(cursor) {
			t.Fatalf("the cursor %s is refused", cursor)
		}
		if err := s.catchUp(context.Background(), src); err != nil {
			t.Fatal(err)
		}
		var printed []string
		for id := range mailTexts(out) {
			printed = append(printed, id)
		}
		slices.Sort(printed)
		return s, printed
	}
	s, printed := start(oldClientCursor)
	if want := []string{"recent-1", "waits-1", "waits-2", "waits-3", "works-1", "works-2"}; !slices.Equal(printed, want) {
		t.Fatalf("the start after the old client printed the mails %v; want %v", printed, want)
	}
	if cursorBeforeLines(s.cursor) {
		t.Fatalf("the new cursor %s looks like the old client's", s.cursor)
	}
	if _, printed = start(s.cursor); !slices.Equal(printed, []string{"recent-1", "waits-2", "waits-3"}) {
		t.Fatalf("the next start printed the mails %v; want only those of the last minutes", printed)
	}
}

// The unread count of a thread is of its messages alone, on a service that
// left the quiet lines out of its count and on one that counts them: a typed
// line is not taken off two times, and a line of an older client, which has no
// field, is taken off here.
func TestUnreadCountLeavesOutEachLineOnce(t *testing.T) {
	mails := []awid.InboxMessage{
		syncMailAt("message", quietWaits, 0, awid.Verified),
		noticeMailOf("older-client", quietWaits, "state: working", "", awid.Verified),
		quietMailAt("typed", quietWaits, "state: idle", 2),
	}
	isLine := func(mail awid.InboxMessage) bool { return rowLineKey(mail) != "" }
	for _, tc := range []struct {
		service       string
		quietExcluded bool
		counted       int
	}{{"with thread lines", true, 2}, {"with none", false, 3}} {
		item := awid.ConversationItem{UnreadCount: tc.counted}
		applyVisibleThreadSummary(&item, mails, isLine, threadIdentity{}, tc.quietExcluded)
		if item.UnreadCount != 1 {
			t.Errorf("a service %s: %d unread; want the one message", tc.service, item.UnreadCount)
		}
	}
}
