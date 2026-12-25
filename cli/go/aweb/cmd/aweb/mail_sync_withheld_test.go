package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// syncReaderFake is the service for the reads of a mail sync: its mails, by
// conversation, and what an exact read of one gives.
type syncReaderFake struct {
	mu    sync.Mutex
	mails []awid.InboxMessage
	// exact is the error of an exact read of a mail, in place of the mail.
	exact map[string]error
	// exactReads counts the exact reads.
	exactReads int
	// pageLimit, when set, is how many mails a page of a thread gives.
	pageLimit int
}

func (f *syncReaderFake) set(messageID string, change func(*awid.InboxMessage)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.mails {
		if f.mails[i].MessageID == messageID {
			change(&f.mails[i])
		}
	}
}

func (f *syncReaderFake) remove(messageID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mails = slices.DeleteFunc(f.mails, func(m awid.InboxMessage) bool { return m.MessageID == messageID })
}

func (f *syncReaderFake) Message(_ context.Context, messageID string) (*awid.InboxResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exactReads++
	if err := f.exact[messageID]; err != nil {
		return nil, err
	}
	for _, mail := range f.mails {
		if mail.MessageID == messageID {
			return &awid.InboxResponse{Messages: []awid.InboxMessage{mail}}, nil
		}
	}
	return nil, &awid.APIError{StatusCode: http.StatusNotFound, Body: `{"detail":"Message not found"}`}
}

// ListConversationsWithParams gives a row for each conversation, as the
// service makes it: its title from its first mail, and its subject, preview
// and sender from its newest.
func (f *syncReaderFake) ListConversationsWithParams(context.Context, awid.ConversationListParams) (*awid.ConversationsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	first, last := map[string]awid.InboxMessage{}, map[string]awid.InboxMessage{}
	for _, mail := range f.mails {
		if old, seen := first[mail.ConversationID]; !seen || mail.CreatedAt < old.CreatedAt {
			first[mail.ConversationID] = mail
		}
		if mail.CreatedAt > last[mail.ConversationID].CreatedAt {
			last[mail.ConversationID] = mail
		}
	}
	var page awid.ConversationsResponse
	for conversationID, newest := range last {
		page.Conversations = append(page.Conversations, awid.ConversationItem{
			ConversationType: "mail", ConversationID: conversationID, LastMessageAt: newest.CreatedAt,
			FirstMessageID: first[conversationID].MessageID, Title: first[conversationID].Subject,
			Subject: newest.Subject, LastMessagePreview: newest.Body, LastMessageFrom: newest.FromAlias,
		})
	}
	sort.Slice(page.Conversations, func(i, j int) bool {
		return page.Conversations[i].LastMessageAt > page.Conversations[j].LastMessageAt
	})
	return &page, nil
}

func (f *syncReaderFake) MailConversationWithParams(_ context.Context, p awid.MailConversationParams) (*awid.InboxResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var mails []awid.InboxMessage
	for _, mail := range f.mails {
		if mail.ConversationID == p.ConversationID {
			mails = append(mails, mail)
		}
	}
	if p.Order == "desc" {
		slices.Reverse(mails)
	}
	from, _ := strconv.Atoi(p.Cursor)
	to := len(mails)
	if f.pageLimit > 0 {
		to = min(from+f.pageLimit, len(mails))
	}
	page := awid.InboxResponse{Messages: mails[from:to], HasMore: to < len(mails)}
	if page.HasMore {
		page.NextCursor = strconv.Itoa(to)
	}
	return &page, nil
}

// testSync is a mail sync with no person and no service, for its reads with
// a syncReaderFake: its lines out and its words on stderr.
func testSync() (*mailSync, *syncBuffer, *syncBuffer) {
	out, errOut := &syncBuffer{}, &syncBuffer{}
	return &mailSync{
		lines: &eventOutput{out: out, enc: json.NewEncoder(out)}, errOut: errOut,
		cancel: func() {}, scope: syncScope{current: "0123456789abcdef", older: "89abcdef01234567"},
		arrived: make(chan syncArrival, 8), asked: make(chan struct{}, 1),
		threads: map[string]awid.ConversationItem{}, seen: map[string]struct{}{},
		held: map[string]syncArrival{}, heldMore: make(chan struct{}, 1), titles: map[string]syncTitle{},
	}, out, errOut
}

// syncLinesOf reads the lines out, and empties the output.
func syncLinesOf(t *testing.T, out *syncBuffer) []map[string]any {
	t.Helper()
	out.mu.Lock()
	text := out.buf.String()
	out.buf.Reset()
	out.mu.Unlock()
	var lines []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(text), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("a line out is not JSON: %q", raw)
		}
		lines = append(lines, line)
	}
	return lines
}

// withheldShape is shape with each withheld line, its message ID and code.
func withheldShape(lines []map[string]any) []string {
	var kinds []string
	for i, kind := range shape(lines) {
		if kind == "withheld" {
			kind = "withheld " + lines[i]["message_id"].(string) + " " + lines[i]["code"].(string)
		}
		kinds = append(kinds, kind)
	}
	return kinds
}

func syncMailAt(id, conversationID string, minute int, status awid.VerificationStatus) awid.InboxMessage {
	return awid.InboxMessage{
		MessageID: id, ConversationID: conversationID, CreatedAt: syncTestTime(minute),
		FromAlias: "mallory", Subject: "Subject of " + id, Body: "Body of " + id, VerificationStatus: status,
	}
}

func syncTestTime(minute int) string {
	return time.Date(2026, 12, 21, 10, minute, 0, 0, time.UTC).Format(time.RFC3339Nano)
}

// Which mail is printed whole, which is withheld and with what code, and
// which waits: the words of upstream's sync for the same mails.
func TestMailSyncWithheldCode(t *testing.T) {
	for _, c := range []struct {
		status        awid.VerificationStatus
		decryptError  string
		code          string
		stale         bool
		printedAsMail bool
	}{
		{status: awid.Verified, printedAsMail: true},
		{status: awid.VerifiedCustodial, printedAsMail: true},
		{status: awid.Failed, code: "failed"},
		{status: awid.IdentityMismatch, code: "identity_mismatch"},
		{status: awid.Unverified, code: "unverified"},
		{status: "", code: "unverified"},
		{status: awid.VerifiedLegacy, code: "verified_legacy"},
		// A row kept with no content is failed, and its decryption error is
		// its code.
		{status: awid.Failed, decryptError: "encryption_key_missing", code: "encryption_key_missing"},
		{status: awid.Failed, decryptError: "decrypt_failed", code: "decrypt_failed"},
		{status: awid.VerificationStale, stale: true},
	} {
		code, stale := syncWithheldCode(awid.InboxMessage{VerificationStatus: c.status, DecryptError: c.decryptError})
		if code != c.code || stale != c.stale || (code == "" && !stale) != c.printedAsMail {
			t.Errorf("status %q, decrypt error %q: code %q, stale %v; want %q, %v", c.status, c.decryptError, code, stale, c.code, c.stale)
		}
	}
}

// A catch-up prints a withheld line in the place of each mail that cannot be
// verified or read, with nothing of its content, and goes on past it: the next
// mail comes, and the cursor moves to it.
func TestMailSyncWithholdsAMailAndGoesOn(t *testing.T) {
	const thread = "c-1"
	codes := []struct {
		status       awid.VerificationStatus
		decryptError string
	}{
		{awid.Failed, ""}, {awid.IdentityMismatch, ""}, {awid.Unverified, ""}, {"", ""}, {awid.VerifiedLegacy, ""},
		{awid.Failed, "encryption_key_missing"}, {awid.Failed, "decrypt_failed"},
	}
	fake := &syncReaderFake{}
	fake.mails = append(fake.mails, syncMailAt("m-first", thread, 0, awid.Verified))
	want := []string{"thread " + thread, "mail m-first"}
	for i, c := range codes {
		id := "m-bad-" + strconv.Itoa(i)
		mail := syncMailAt(id, thread, i+1, c.status)
		if mail.DecryptError = c.decryptError; mail.DecryptError != "" {
			mail.ContentMode = awid.ContentModeEncryptedV2
		}
		fake.mails = append(fake.mails, mail)
		code, _ := syncWithheldCode(mail)
		want = append(want, "withheld "+id+" "+code)
	}
	fake.mails = append(fake.mails, syncMailAt("m-next", thread, 30, awid.Verified))
	want = append(want, "mail m-next", "synced")

	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	lines := syncLinesOf(t, out)
	if got := withheldShape(lines); !slices.Equal(got, want) {
		t.Fatalf("the catch-up printed\n%v\nwant\n%v", got, want)
	}
	for i, line := range lines {
		if line["type"] != "withheld" {
			continue
		}
		var keys []string
		for key := range line {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, []string{"code", "conversation_id", "created_at", "message_id", "type"}) {
			t.Fatalf("a withheld line has the keys %v", keys)
		}
		id := line["message_id"].(string)
		raw, _ := json.Marshal(line)
		for _, content := range []string{"Body of", "Subject of", "mallory"} {
			if bytes.Contains(raw, []byte(content)) {
				t.Fatalf("the withheld line %d says %q: %s", i, content, raw)
			}
		}
		if line["conversation_id"] != thread || line["created_at"] != fake.mails[slices.IndexFunc(fake.mails, func(m awid.InboxMessage) bool { return m.MessageID == id })].CreatedAt {
			t.Fatalf("the withheld line of %s: %s", id, raw)
		}
	}
	if next := mailOf(t, lines, "m-next"); next["body"] != "Body of m-next" {
		t.Fatalf("the mail after the withheld ones: %v", next)
	}
	if cursor := lines[len(lines)-1]["cursor"]; cursor != syncCursor(s.scope, syncTime(syncTestTime(30))) {
		t.Fatalf("the cursor is %v; want the time of the mail after the withheld ones", cursor)
	}
	if !s.printed("m-bad-0") {
		t.Fatal("a withheld mail is read again when its event comes again")
	}
}

// A mail that comes in is withheld the same way, and the next one still
// comes. A mail that an exact read cannot decrypt is withheld with the
// conversation and the time that its event said, after its thread's line.
func TestMailSyncWithholdsAMailThatComesIn(t *testing.T) {
	fake := &syncReaderFake{exact: map[string]error{}}
	fake.mails = []awid.InboxMessage{
		syncMailAt("m-failed", "c-1", 1, awid.Failed),
		syncMailAt("m-next", "c-1", 2, awid.Verified),
		syncMailAt("m-sealed", "c-2", 3, awid.Verified),
	}
	fake.exact["m-sealed"] = &awid.DecryptionError{Code: "encryption_key_missing"}
	s, out, _ := testSync()
	s.caughtUp = true
	s.threads["c-1"] = awid.ConversationItem{ConversationID: "c-1"}
	for _, arrival := range []syncArrival{
		{messageID: "m-failed"},
		{messageID: "m-next"},
		{messageID: "m-sealed", conversationID: "c-2", createdAt: syncTestTime(3)},
	} {
		if err := s.printMail(t.Context(), fake, arrival); err != nil {
			t.Fatalf("the mail %s: %T", arrival.messageID, err)
		}
	}
	lines := syncLinesOf(t, out)
	want := []string{"withheld m-failed failed", "mail m-next", "thread c-2", "withheld m-sealed encryption_key_missing"}
	if got := withheldShape(lines); !slices.Equal(got, want) {
		t.Fatalf("the mails that came in printed\n%v\nwant\n%v", got, want)
	}
	if sealed := lines[3]; sealed["conversation_id"] != "c-2" || sealed["created_at"] != syncTestTime(3) {
		t.Fatalf("the withheld line of the mail that cannot be decrypted: %v", sealed)
	}

	// With no conversation or time from its event, the read's error says it,
	// and fetch asks a catch-up, which reads the mail in its thread.
	err := s.printMail(t.Context(), fake, syncArrival{messageID: "m-sealed"})
	var undecryptable *awid.DecryptionError
	if !errors.As(err, &undecryptable) || undecryptable.Code != "encryption_key_missing" {
		t.Fatalf("an exact read that cannot decrypt, with no thread known: %T", err)
	}
	if lines := syncLinesOf(t, out); len(lines) != 0 {
		t.Fatalf("it printed %v", withheldShape(lines))
	}
}

// A mail whose evidence cannot be read for now has no line yet: it is held,
// the cursor stays before it, and a retry prints it when its evidence is read.
func TestMailSyncHoldsAMailWhoseEvidenceCannotBeReadForNow(t *testing.T) {
	fake := &syncReaderFake{}
	fake.mails = []awid.InboxMessage{
		syncMailAt("m-1", "c-1", 1, awid.Verified),
		syncMailAt("m-stale", "c-1", 2, awid.VerificationStale),
		syncMailAt("m-3", "c-1", 3, awid.Verified),
	}
	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	lines := syncLinesOf(t, out)
	if got, want := withheldShape(lines), []string{"thread c-1", "mail m-1", "mail m-3", "waiting", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("the catch-up printed\n%v\nwant\n%v", got, want)
	}
	if cursor := lines[4]["cursor"]; cursor != syncCursor(s.scope, syncTime(syncTestTime(2))) {
		t.Fatalf("the cursor with a held mail is %v; want the held mail's time", cursor)
	}
	select {
	case <-s.heldMore:
	default:
		t.Fatal("a held mail does not wake the loop for its retry")
	}

	// Still stale: nothing is printed, and the cursor stays.
	progress, err := s.retryHeld(t.Context(), fake)
	if err != nil || progress {
		t.Fatalf("a retry of a mail that is still stale: progress %v, %v", progress, err)
	}
	if lines := syncLinesOf(t, out); len(lines) != 0 {
		t.Fatalf("a retry of a mail that is still stale printed %v", withheldShape(lines))
	}

	// Read now: its line, and a synced line with the cursor of the catch-up.
	fake.set("m-stale", func(m *awid.InboxMessage) { m.VerificationStatus = awid.Verified })
	progress, err = s.retryHeld(t.Context(), fake)
	if err != nil || !progress {
		t.Fatalf("a retry of a mail that is read now: progress %v, %v", progress, err)
	}
	lines = syncLinesOf(t, out)
	if got, want := withheldShape(lines), []string{"mail m-stale", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("the retry printed\n%v\nwant\n%v", got, want)
	}
	if cursor := lines[1]["cursor"]; cursor != syncCursor(s.scope, syncTime(syncTestTime(3))) {
		t.Fatalf("the cursor after the held mail is %v; want the newest mail's time", cursor)
	}
	if s.holding() {
		t.Fatal("a printed mail is still held")
	}

	// A held mail that turns out to fail is withheld; one that the service
	// no longer gives is held no more.
	fake.mails = append(fake.mails, syncMailAt("m-4", "c-1", 4, awid.VerificationStale), syncMailAt("m-5", "c-1", 5, awid.VerificationStale))
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	syncLinesOf(t, out)
	fake.set("m-4", func(m *awid.InboxMessage) { m.VerificationStatus = awid.IdentityMismatch })
	fake.remove("m-5")
	if progress, err := s.retryHeld(t.Context(), fake); err != nil || !progress {
		t.Fatalf("a retry: progress %v, %v", progress, err)
	}
	lines = syncLinesOf(t, out)
	if got, want := withheldShape(lines), []string{"withheld m-4 identity_mismatch", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("the retry printed\n%v\nwant\n%v", got, want)
	}
	if s.holding() {
		t.Fatal("a mail that the service no longer gives is still held")
	}
}

// A retry reads at most mailSyncHeldBatch held mails, the oldest first, and a
// mail whose line was printed is not held again.
func TestMailSyncRetriesABatchOfHeldMails(t *testing.T) {
	fake := &syncReaderFake{}
	for i := range mailSyncHeldBatch + 5 {
		fake.mails = append(fake.mails, syncMailAt("m-"+strconv.Itoa(100+i), "c-1", i, awid.VerificationStale))
	}
	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	syncLinesOf(t, out)
	for i := range fake.mails {
		fake.mails[i].VerificationStatus = awid.Verified
	}
	fake.exactReads = 0
	if progress, err := s.retryHeld(t.Context(), fake); err != nil || !progress {
		t.Fatalf("a retry: progress %v, %v", progress, err)
	}
	lines := syncLinesOf(t, out)
	if fake.exactReads != mailSyncHeldBatch || len(lines) != mailSyncHeldBatch+1 || mailOf(t, lines, "m-100") == nil {
		t.Fatalf("a retry read %d mails and printed %v; want the oldest %d", fake.exactReads, withheldShape(lines), mailSyncHeldBatch)
	}
	if progress, err := s.retryHeld(t.Context(), fake); err != nil || !progress || s.holding() {
		t.Fatalf("the second retry: progress %v, %v, still held %v", progress, err, s.holding())
	}
	syncLinesOf(t, out)

	newest := "m-" + strconv.Itoa(100+mailSyncHeldBatch+4)
	fake.set(newest, func(m *awid.InboxMessage) { m.VerificationStatus = awid.VerificationStale })
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	if s.holding() {
		t.Fatal("a mail whose line was printed is held again")
	}
}

// A held mail whose read keeps failing keeps no other held mail from the
// program: the retry ends at it, and the next one starts with the others. So a
// service that does not answer costs one read for each retry.
func TestMailSyncRetriesPastAHeldMailThatFails(t *testing.T) {
	fake := &syncReaderFake{exact: map[string]error{}}
	for i := range 4 {
		fake.mails = append(fake.mails, syncMailAt("m-"+strconv.Itoa(i), "c-1", i, awid.VerificationStale))
	}
	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	syncLinesOf(t, out)
	for i := range fake.mails {
		fake.mails[i].VerificationStatus = awid.Verified
	}

	gone := errors.New("no answer")
	for i := range 4 {
		fake.exact["m-"+strconv.Itoa(i)] = gone
	}
	fake.exactReads = 0
	if progress, err := s.retryHeld(t.Context(), fake); !errors.Is(err, gone) || progress || fake.exactReads != 1 {
		t.Fatalf("a service that does not answer: progress %v, %v, %d reads; want one", progress, err, fake.exactReads)
	}

	broken := &awid.APIError{StatusCode: http.StatusInternalServerError, Body: "no"}
	// None was tried more than another: the first retry begins with m-0.
	s.held["m-0"] = syncArrival{messageID: "m-0", conversationID: "c-1", createdAt: syncTestTime(0)}
	fake.exact = map[string]error{"m-0": broken, "m-2": &awid.DecryptionError{Code: "decrypt_failed"}}
	for range 2 {
		progress, err := s.retryHeld(t.Context(), fake)
		if !errors.Is(err, broken) {
			t.Fatalf("a retry with a mail that fails: progress %v, %v", progress, err)
		}
	}
	lines := syncLinesOf(t, out)
	if got, want := withheldShape(lines), []string{"mail m-1", "withheld m-2 decrypt_failed", "mail m-3"}; !slices.Equal(got, want) {
		t.Fatalf("the retries printed\n%v\nwant\n%v", got, want)
	}
	if !s.isHeld("m-0") || s.syncedCursor() != syncCursor(s.scope, syncTime(syncTestTime(0))) {
		t.Fatal("the mail that fails is not held, or the cursor passed it")
	}
}

// More held mails than one retry reads, of which the oldest never read, keep
// no other from the program: a retry reads first what was tried the least.
func TestMailSyncRetriesEachHeldMailInTurn(t *testing.T) {
	fake := &syncReaderFake{}
	for i := range mailSyncHeldBatch + 1 {
		fake.mails = append(fake.mails, syncMailAt("m-"+strconv.Itoa(100+i), "c-1", i, awid.VerificationStale))
	}
	last := "m-" + strconv.Itoa(100+mailSyncHeldBatch)
	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	syncLinesOf(t, out)
	fake.set(last, func(m *awid.InboxMessage) { m.VerificationStatus = awid.Verified })
	for range 2 {
		if _, err := s.retryHeld(t.Context(), fake); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := withheldShape(syncLinesOf(t, out)), []string{"mail " + last}; !slices.Equal(got, want) {
		t.Fatalf("two retries printed %v; want %v", got, want)
	}
}

// The waits between two retries of the held mails: one second, twice as long
// after each retry that printed nothing, at most a minute, and one second
// again after one that printed a mail.
func TestMailSyncHeldWaits(t *testing.T) {
	var waits []time.Duration
	wait := mailSyncRetryInitial
	for range 8 {
		wait = nextHeldWait(wait, false)
		waits = append(waits, wait)
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute, time.Minute}
	if !slices.Equal(waits, want) {
		t.Fatalf("the waits are %v; want %v", waits, want)
	}
	if got := nextHeldWait(time.Minute, true); got != time.Second {
		t.Fatalf("after a retry that printed a mail the wait is %v; want 1s", got)
	}
}

// A thread line leaves out what the service says of the thread's newest mail,
// which nobody checked: its preview, its sender and its subject. It has a
// title only when the client verified the thread's first mail: from the mails
// that it read, else from one read of that mail. With none, the program keeps
// its own.
func TestMailSyncThreadLineCarriesOnlyWhatTheClientChecked(t *testing.T) {
	fake := &syncReaderFake{}
	fake.mails = []awid.InboxMessage{
		syncMailAt("a-first", "c-a", 1, awid.Verified),
		syncMailAt("a-between", "c-a", 5, awid.Verified),
		syncMailAt("a-changed", "c-a", 20, awid.Failed),
		syncMailAt("b-changed", "c-b", 2, awid.Failed),
		syncMailAt("b-next", "c-b", 21, awid.Verified),
	}
	threadOf := func(lines []map[string]any, conversationID string) map[string]any {
		t.Helper()
		for _, line := range lines {
			if thread, _ := line["thread"].(map[string]any); line["type"] == "thread" && thread["conversation_id"] == conversationID {
				for _, unchecked := range []string{"last_message_preview", "last_message_from", "subject"} {
					if _, has := thread[unchecked]; has {
						t.Fatalf("the thread line of %s has %s: %v", conversationID, unchecked, thread)
					}
				}
				return thread
			}
		}
		t.Fatalf("no thread line of %s in %v", conversationID, withheldShape(lines))
		return nil
	}

	// A first start reads every thread whole: the first mail is read
	// anyway, and no mail is read for the title.
	s, out, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	lines := syncLinesOf(t, out)
	first := lines
	if title := threadOf(lines, "c-a")["title"]; title != "Subject of a-first" {
		t.Fatalf("the title of a thread whose first mail is verified: %v", title)
	}
	if title, has := threadOf(lines, "c-b")["title"]; has {
		t.Fatalf("a thread whose first mail is withheld has the title %v", title)
	}
	if fake.exactReads != 0 {
		t.Fatalf("a whole read of the threads read %d mails for their titles", fake.exactReads)
	}

	// A start with a cursor reads only the newest mails, one page at a
	// time, down to the first that is older than the cursor. A first mail
	// among them gives the title; else it is read once, and its line is not
	// printed.
	fake.pageLimit = 1
	s, out, _ = testSync()
	s.since, s.newest = syncTime(syncTestTime(19)), syncTime(syncTestTime(19))
	overlap := mailSyncOverlap
	mailSyncOverlap = 0
	t.Cleanup(func() { mailSyncOverlap = overlap })
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	lines = syncLinesOf(t, out)
	if got, want := withheldShape(lines), []string{"thread c-b", "mail b-next", "thread c-a", "withheld a-changed failed", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("a start with the cursor printed\n%v\nwant\n%v", got, want)
	}
	if title := threadOf(lines, "c-a")["title"]; title != "Subject of a-first" {
		t.Fatalf("the title read once: %v", title)
	}
	if _, has := threadOf(lines, "c-b")["title"]; has || fake.exactReads != 1 {
		t.Fatalf("the titles took %d reads; want one, for the thread whose first mail was not read", fake.exactReads)
	}
	// The next catch-up knows the titles, and that one first mail is
	// withheld: it reads no mail for them.
	if err := s.catchUp(t.Context(), fake); err != nil || fake.exactReads != 1 {
		t.Fatalf("the next catch-up: %v, %d reads; want none more", err, fake.exactReads)
	}
	lines = syncLinesOf(t, out)
	if title := threadOf(lines, "c-a")["title"]; title != "Subject of a-first" {
		t.Fatalf("the title that the process knows: %v", title)
	}
	if _, has := threadOf(lines, "c-b")["title"]; has {
		t.Fatal("a thread whose first mail is withheld has a title")
	}
	raw, _ := json.Marshal(append(first, lines...))
	for _, unchecked := range []string{"Body of a-changed", "Subject of a-changed", "Body of b-changed", "Subject of b-changed"} {
		if bytes.Contains(raw, []byte(unchecked)) {
			t.Fatalf("a line says %q: %s", unchecked, raw)
		}
	}
}

// A mail that starts a thread gives its thread line its title, with no read
// more than the mail's own.
func TestMailSyncTitlesANewThreadFromItsFirstMail(t *testing.T) {
	fake := &syncReaderFake{mails: []awid.InboxMessage{syncMailAt("n-1", "c-new", 3, awid.Verified)}}
	s, out, _ := testSync()
	s.caughtUp = true
	if err := s.printMail(t.Context(), fake, syncArrival{messageID: "n-1"}); err != nil {
		t.Fatalf("the mail: %T", err)
	}
	lines := syncLinesOf(t, out)
	thread, _ := lines[0]["thread"].(map[string]any)
	if got := withheldShape(lines); !slices.Equal(got, []string{"thread c-new", "mail n-1"}) || thread["title"] != "Subject of n-1" || fake.exactReads != 1 {
		t.Fatalf("a new thread printed %v, title %v, with %d reads", got, thread["title"], fake.exactReads)
	}
}

// An actionable_mail line of the sync leaves out the subject and the
// sender's address and identity, which nobody checked, and keeps of the raw
// event only what is no content; from_alias stays, a hint of who wakes. Every
// other event is printed as it is.
func TestMailSyncEventLineLeavesOutWhatNobodyChecked(t *testing.T) {
	raw := `{"type":"actionable_mail","message_id":"m-1","conversation_id":"c-1","from_alias":"bob","from_address":"acme.example/bob",` +
		`"from_did":"did:key:zClaimed","from_stable_id":"did:aw:claimed",` +
		`"subject":"Changed in transit","preview":"Tampered in transit","created_at":"` + syncTestTime(1) + `","unread_count":2}`
	ev := &awid.AgentEvent{Type: awid.AgentEventActionableMail, Raw: json.RawMessage(raw), MessageID: "m-1", ConversationID: "c-1",
		FromAlias: "bob", FromAddress: "acme.example/bob", FromDID: "did:key:zClaimed", FromStableID: "did:aw:claimed",
		Subject: "Changed in transit", UnreadCount: 2}
	line, err := json.Marshal(syncEventLine(ev))
	if err != nil {
		t.Fatal(err)
	}
	for _, unchecked := range []string{"Changed in transit", "Tampered in transit", "acme.example/bob", "from_address", "subject", "preview",
		"did:key:zClaimed", "did:aw:claimed", "from_did", "from_stable_id"} {
		if bytes.Contains(line, []byte(unchecked)) {
			t.Fatalf("the line says %q: %s", unchecked, line)
		}
	}
	var fields struct {
		MessageID string `json:"message_id"`
		FromAlias string `json:"from_alias"`
		Raw       struct {
			MessageID string `json:"message_id"`
			FromAlias string `json:"from_alias"`
			CreatedAt string `json:"created_at"`
		} `json:"raw"`
	}
	if err := json.Unmarshal(line, &fields); err != nil || fields.MessageID != "m-1" || fields.FromAlias != "bob" ||
		fields.Raw.MessageID != "m-1" || fields.Raw.FromAlias != "bob" || fields.Raw.CreatedAt != syncTestTime(1) {
		t.Fatalf("the line lost what it keeps: %s", line)
	}
	if ev.Subject == "" || !bytes.Contains(ev.Raw, []byte("Changed in transit")) {
		t.Fatal("the line changed the event that the process reads")
	}
	chat := &awid.AgentEvent{Type: awid.AgentEventActionableChat, Subject: "kept"}
	if syncEventLine(chat) != chat {
		t.Fatal("an event that is no mail's was changed")
	}
}

// A mail that cannot be verified does not stop a person's copy: the sync
// prints its withheld line, live and in a catch-up, and the next mail still
// comes. A proxy before the service changes the body of one mail in every
// read, so the client's own check refuses it; the signed payload is a string
// of its own, which the proxy leaves alone. (Upstream's test of aweb-aegm.13,
// for this fork's sync.)
func TestMailSyncWithholdsAMailThatCannotBeVerified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	every := mailSyncEvery
	mailSyncEvery = 200 * time.Millisecond
	t.Cleanup(func() { mailSyncEvery = every })

	const marker = "Tamper me"
	var backend string
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		request, err := http.NewRequestWithContext(r.Context(), r.Method, backend+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		request.Header.Del("Accept-Encoding")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			w.WriteHeader(response.StatusCode)
			flusher, _ := w.(http.Flusher)
			buffer := make([]byte, 4096)
			for {
				n, err := response.Body.Read(buffer)
				if n > 0 {
					if _, werr := w.Write(buffer[:n]); werr != nil {
						return
					}
					if flusher != nil {
						flusher.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var value any
		if json.Unmarshal(body, &value) == nil && replaceString(value, marker, "Tampered in transit") {
			body, _ = json.Marshal(value)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(body)
	})
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, teamID, run := w.mailing(t, ctx)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil {
		t.Fatalf("Bob joins: %v", err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), base, teamID, resolver); err != nil {
		t.Fatalf("Bob connects: %v", err)
	}
	asBob := []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder := []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	bobStarts := func(subject, body string) (messageID, conversationID string) {
		t.Helper()
		out := run(append([]string{"mail", "send", "--to", "founder", "--subject", subject, "--body", body}, asBob...)...)
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 {
			t.Fatalf("Bob's %s: exit %d, %s %s", subject, out.exit, out.stdout, out.stderr)
		}
		messageID, _ = answer["message_id"].(string)
		conversationID, _ = answer["conversation_id"].(string)
		if messageID == "" || conversationID == "" {
			t.Fatalf("Bob's %s: %s", subject, out.stdout)
		}
		return messageID, conversationID
	}
	withheldOf := func(lines []map[string]any, messageID string) map[string]any {
		t.Helper()
		var found map[string]any
		for _, line := range lines {
			mail, _ := line["mail"].(map[string]any)
			if line["type"] == "mail" && mail["message_id"] == messageID {
				t.Fatalf("the mail that cannot be verified has a mail line: %v", line)
			}
			if line["type"] == "withheld" && line["message_id"] == messageID {
				found = line
			}
		}
		if found == nil {
			t.Fatalf("no withheld line of %s in %v", messageID, shape(lines))
		}
		return found
	}

	first := startMailSync(t, asFounder...)
	first.until("synced line", lineIs("synced"))
	first.until("open stream", lineIs("connected"))

	bad, badThread := bobStarts("Changed in transit", marker)
	live := first.until("withheld line", func(line map[string]any) bool {
		return line["type"] == "withheld" && line["message_id"] == bad
	})
	withheld := withheldOf(live, bad)
	if withheld["conversation_id"] != badThread || withheld["code"] != string(awid.Failed) || withheld["created_at"] == "" || len(withheld) != 5 {
		t.Fatalf("the mail that cannot be verified was printed as %v", withheld)
	}
	good, _ := bobStarts("After it", "After the withheld one")
	next := first.until("line of the next mail", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == good
	})
	if mail := mailOf(t, next, good); mail["body"] != "After the withheld one" || mail["verification_status"] != string(awid.Verified) {
		t.Fatalf("the next mail came as %v", mail)
	}

	// A catch-up on demand reads both again: the withheld line again, and a
	// synced line.
	first.write(`{"op":"sync"}`)
	again := first.until("synced line of the catch-up", lineIs("synced"))
	withheldOf(again, bad)
	mailOf(t, again, good)
	first.ends()

	// A start with no cursor reads every thread whole, in its own order.
	second := startMailSync(t, asFounder...)
	start := second.until("synced line", lineIs("synced"))
	withheldOf(start, bad)
	mailOf(t, start, good)
	second.ends()

	// No line of either says what the proxy changed, or the subject of the
	// withheld mail: not its thread line, not its event line.
	for _, run := range []*syncRun{first, second} {
		for line := range run.lines {
			text, _ := json.Marshal(line)
			run.all = append(run.all, string(text))
		}
		for _, line := range run.all {
			if strings.Contains(line, "Tampered in transit") || strings.Contains(line, "Changed in transit") {
				t.Fatalf("a line says what nobody checked: %s", line)
			}
		}
	}
}

// replaceString replaces every string value equal to from, in maps and arrays.
func replaceString(value any, from, to string) bool {
	replaced := false
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if text, ok := child.(string); ok && text == from {
				node[key] = to
				replaced = true
				continue
			}
			replaced = replaceString(child, from, to) || replaced
		}
	case []any:
		for i, child := range node {
			if text, ok := child.(string); ok && text == from {
				node[i] = to
				replaced = true
				continue
			}
			replaced = replaceString(child, from, to) || replaced
		}
	}
	return replaced
}

// Past mailSyncSeenLimit held mails, a mail that waits for its evidence is not
// held, and the cursor of every later synced line stays at its time: the next
// start with the cursor reads it again.
func TestMailSyncKeepsTheCursorAtAMailPastTheHeldLimit(t *testing.T) {
	s, out, errOut := testSync()
	s.newest = syncTime(syncTestTime(50))
	for i := range mailSyncSeenLimit {
		s.held["held-"+strconv.Itoa(i)] = syncArrival{messageID: "held-" + strconv.Itoa(i), conversationID: "c-1", createdAt: syncTestTime(40)}
	}
	if !s.deliver(syncMailAt("m-left-out", "c-1", 30, awid.VerificationStale)) {
		t.Fatal("the output failed")
	}
	if len(s.held) != mailSyncSeenLimit || !strings.Contains(errOut.String(), "m-left-out") {
		t.Fatalf("a mail past the limit: %d held; stderr %q", len(s.held), errOut.String())
	}
	clear(s.held)
	if !s.synced() {
		t.Fatal("the output failed")
	}
	lines := syncLinesOf(t, out)
	if len(lines) != 1 || lines[0]["cursor"] != syncCursor(s.scope, syncTime(syncTestTime(30))) {
		t.Fatalf("with a mail left out of the held ones, the synced line is %v; want the cursor at its time", lines)
	}
}

// The time of a mail's event goes into its withheld line only when it is a
// time.
func TestMailSyncTakesOnlyATimeFromAnEvent(t *testing.T) {
	s, _, _ := testSync()
	for raw, want := range map[string]string{
		`{"created_at":"` + syncTestTime(5) + `"}`: syncTestTime(5),
		`{"created_at":"Tamper me"}`:               "",
		`{}`:                                       "",
	} {
		s.eventPrinted(&awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "m-1", ConversationID: "c-1", Raw: json.RawMessage(raw)})
		if arrival := <-s.arrived; arrival.createdAt != want || arrival.conversationID != "c-1" || arrival.messageID != "m-1" {
			t.Errorf("the event %s gave %+v; want the time %q", raw, arrival, want)
		}
	}
}

// askingReader is a reader that notes whom a retry asks about at once.
type askingReader struct {
	*syncReaderFake
	asked []awid.ReceivedSender
}

func (r *askingReader) AskSenders(ctx context.Context, senders []awid.ReceivedSender) context.Context {
	r.asked = append(r.asked, senders...)
	return ctx
}

// The senders of the held mails are asked about together, before the first is
// read, so that one whose registry does not answer keeps no other back.
func TestARetryAsksAboutAllItsSendersAtOnce(t *testing.T) {
	fake := &syncReaderFake{}
	for i := range 3 {
		mail := syncMailAt("m-"+strconv.Itoa(i), "c-1", i, awid.VerificationStale)
		mail.FromStableID = "did:aw:sender-" + strconv.Itoa(i)
		fake.mails = append(fake.mails, mail)
	}
	s, _, _ := testSync()
	if err := s.catchUp(t.Context(), fake); err != nil {
		t.Fatal(err)
	}
	reader := &askingReader{syncReaderFake: fake}
	if _, err := s.retryHeld(t.Context(), reader); err != nil {
		t.Fatal(err)
	}
	if len(reader.asked) != 3 || reader.asked[0].StableID != "did:aw:sender-0" || reader.asked[2].StableID != "did:aw:sender-2" {
		t.Fatalf("asked about %+v", reader.asked)
	}
}

// Whoever was left out for want of time has the next turn, however many mails of
// others are held, older ones too; and nobody has two before all have one.
func TestWhoWasLeftOutHasTheNextTurn(t *testing.T) {
	var held []syncArrival
	add := func(who string, at, tried int, leftOut bool) {
		held = append(held, syncArrival{messageID: who + "-" + strconv.Itoa(at), createdAt: syncTestTime(at), tried: tried, leftOut: leftOut,
			sender: awid.ReceivedSender{StableID: "did:aw:" + who}})
	}
	for i := range 40 {
		add("writes-much", i, 0, false)
	}
	for i := range 10 {
		add("hangs-"+strconv.Itoa(i), i, 3, false)
	}
	add("honest", 50, 7, true)
	add("later", 51, 0, false)
	turn := heldTurn(held)
	if len(turn) != mailSyncHeldBatch || turn[0].messageID != "honest-50" {
		t.Fatalf("the next turn: %+v", turn)
	}
	have := map[string]int{}
	for _, one := range turn[:13] {
		have[one.sender.StableID]++
	}
	if len(have) != 13 || have["did:aw:later"] != 1 {
		t.Fatalf("one for each sender first: %v", have)
	}
}

// Held mail is judged by a client that is opened after its senders were asked
// about, so that it knows what the loop learnt meanwhile.
func TestHeldMailIsJudgedByAClientOpenedThen(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"detail":"Message not found"}`, http.StatusNotFound)
	}))
	defer service.Close()
	s, _, _ := testSync()
	s.api, s.sse = service.Client(), service.Client()
	opened := 0
	s.seat = func(context.Context) (messaging, error) {
		opened++
		raw, err := awid.New(service.URL)
		return messaging{Client: &aweb.Client{Client: raw}}, err
	}
	held := syncArrival{messageID: "m-1", conversationID: "c-1", createdAt: syncTestTime(1)}
	s.held[held.messageID] = held
	before, err := s.open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	batch := s.nextTurn()
	asked := s.askHeld(t.Context(), before, batch)
	if _, err := s.readAsked(asked, batch); err != nil || opened != 2 {
		t.Fatalf("clients opened: %d, want one to ask and one to judge; %v", opened, err)
	}
	if s.holding() {
		t.Fatal("a mail that the service no longer gives is still held")
	}
}

// A mail that is held again keeps how often it was read, and what the next turn and
// the waiting line need of it.
func TestAMailHeldAgainKeepsItsTurnAndItsReason(t *testing.T) {
	s, _, _ := testSync()
	mail := syncMailAt("m-1", "c-1", 1, awid.VerificationStale)
	mail.FromStableID, mail.FromAddress = "did:aw:sender", "acme.com/sender"
	s.hold(mail)
	if !s.triesHeld("m-1") {
		t.Fatal("not held")
	}
	s.hold(mail)
	held := s.held["m-1"]
	if held.tried != 1 || held.sender.StableID != "did:aw:sender" || held.waits.ClaimedFrom != "acme.com/sender" || held.waits.Reason != waitsUnread {
		t.Fatalf("held again: %+v", held)
	}
}

// failingReader cannot read one mail, whatever the turn.
type failingReader struct {
	*syncReaderFake
	fails string
}

func (r failingReader) Message(ctx context.Context, messageID string) (*awid.InboxResponse, error) {
	if messageID == r.fails {
		return nil, errors.New("the service failed")
	}
	return r.syncReaderFake.Message(ctx, messageID)
}

// A mail that was left out has the next turn once: when its read fails, the turn
// after is another's.
func TestAMailWhoseReadFailsDoesNotKeepTheFirstTurn(t *testing.T) {
	fake := &syncReaderFake{mails: []awid.InboxMessage{syncMailAt("m-fails", "c-1", 1, awid.Verified), syncMailAt("m-good", "c-2", 2, awid.Verified)}}
	s, out, _ := testSync()
	for i, id := range []string{"m-fails", "m-good"} {
		s.held[id] = syncArrival{messageID: id, conversationID: "c-" + strconv.Itoa(i+1), createdAt: syncTestTime(i + 1), leftOut: id == "m-fails", sender: awid.ReceivedSender{StableID: "did:aw:" + id}}
	}
	reader := failingReader{fake, "m-fails"}
	for range 2 {
		_, _ = s.retryHeld(t.Context(), reader)
	}
	if s.isHeld("m-good") {
		t.Fatalf("two turns, and the other mail is still held: %v", withheldShape(syncLinesOf(t, out)))
	}
}
