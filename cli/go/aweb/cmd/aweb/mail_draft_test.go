package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The message IDs of the drafts that the tests read: a draft names its mail
// by a UUID.
const (
	mail1 = "1b2c3d4e-0000-4000-8000-000000000001"
	mail2 = "1b2c3d4e-0000-4000-8000-000000000002"
	mail3 = "1b2c3d4e-0000-4000-8000-000000000003"
)

// reported is a stderr that closes seen once it holds mark. The reader of
// the input reports its lines in their order, so by then it has read every
// line before the reported one.
type reported struct {
	mu   sync.Mutex
	text bytes.Buffer
	mark string
	seen chan struct{}
	once sync.Once
}

func reportOf(mark string) *reported {
	return &reported{mark: mark, seen: make(chan struct{})}
}

func (r *reported) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.text.Write(p)
	if strings.Contains(r.text.String(), r.mark) {
		r.once.Do(func() { close(r.seen) })
	}
	return len(p), nil
}

func (r *reported) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.text.String()
}

// notADraft is a last line that the reader reports and never sends, with
// the words of its report: a test waits for them to know its lines are read.
const notADraft, notADraftReport = "not json\n", "a line is not a draft"

// draftPipe is the input of one sendDraftLines under test, and the limit of
// the test's waits: a test that ends, or an event that never comes, ends the
// context and closes the input, so the command, a held send and a writer
// that waits all return.
func draftPipe(t *testing.T) (context.Context, *io.PipeReader, *io.PipeWriter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	reader, writer := io.Pipe()
	stop := context.AfterFunc(ctx, func() {
		_ = writer.Close()
		_ = reader.Close()
	})
	t.Cleanup(func() {
		cancel()
		stop()
		_ = writer.Close()
		_ = reader.Close()
	})
	return ctx, reader, writer
}

// await waits for an event of the code under test, until ctx ends.
func await(t *testing.T, ctx context.Context, event <-chan struct{}, what string) {
	t.Helper()
	if !came(ctx, event) {
		t.Fatalf("%s: %v", what, ctx.Err())
	}
}

// came says whether event came before ctx ended.
func came(ctx context.Context, event <-chan struct{}) bool {
	select {
	case <-event:
		return true
	case <-ctx.Done():
		return false
	}
}

// ended is the command's result, or the failure of one that did not end.
func ended(t *testing.T, ctx context.Context, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatalf("the command did not end: %v", ctx.Err())
	}
}

func draftJSON(t *testing.T, messageID string, seq int, text string, final bool) string {
	t.Helper()
	return draftKindJSON(t, messageID, seq, "text", text, final)
}

func draftKindJSON(t *testing.T, messageID string, seq int, kind, text string, final bool) string {
	t.Helper()
	line, err := json.Marshal(draftLine{
		ConversationID: "0b7a6f0e-3c0b-4c8e-9a53-0d2f4c1e8a10",
		MessageID:      messageID,
		InReplyTo:      "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c",
		Seq:            seq,
		Kind:           kind,
		Text:           text,
		Final:          final,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(line) + "\n"
}

func TestSendDraftLinesSendsEachLineUntilTheInputEnds(t *testing.T) {
	t.Parallel()
	// One line at a time: each line is sent before the next one arrives.
	ctx, reader, writer := draftPipe(t)
	firstSent := make(chan struct{})
	go func() {
		defer writer.Close()
		_, _ = writer.Write([]byte(draftJSON(t, mail1, 1, "He", false)))
		if !came(ctx, firstSent) {
			return
		}
		_, _ = writer.Write([]byte("\n" + draftJSON(t, mail1, 2, "Hello", true)))
	}()
	var sent []awid.MessageDraft
	var errOut bytes.Buffer
	err := sendDraftLines(ctx, reader, &errOut, 0, func(_ context.Context, draft awid.MessageDraft) error {
		if sent = append(sent, draft); len(sent) == 1 {
			close(firstSent)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[0].Seq != 1 || sent[1].Seq != 2 || !sent[1].Final || sent[1].Text != "Hello" {
		t.Fatalf("sent: %+v", sent)
	}
	if errOut.Len() != 0 {
		t.Fatalf("stderr: %s", errOut.String())
	}
}

// While the server is slow, a newer draft of a mail replaces the one that
// waits: the reader gets the newest text, and the final draft is never lost.
func TestSendDraftLinesKeepsOnlyTheNewestWaitingDraftOfEachMail(t *testing.T) {
	t.Parallel()
	ctx, reader, writer := draftPipe(t)
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var sent []awid.MessageDraft
	var once sync.Once
	read := reportOf(notADraftReport)
	done := make(chan error, 1)
	go func() {
		done <- sendDraftLines(ctx, reader, read, 0, func(_ context.Context, draft awid.MessageDraft) error {
			once.Do(func() {
				close(firstStarted)
				came(ctx, release)
			})
			mu.Lock()
			sent = append(sent, draft)
			mu.Unlock()
			return nil
		})
	}()
	_, _ = writer.Write([]byte(draftJSON(t, mail1, 1, "a", false)))
	await(t, ctx, firstStarted, "the first send starts")
	for seq := 2; seq <= 5; seq++ {
		_, _ = writer.Write([]byte(draftJSON(t, mail1, seq, strings.Repeat("a", seq), seq == 5)))
	}
	_, _ = writer.Write([]byte(draftJSON(t, mail2, 1, "other", false) + notADraft))
	writer.Close()
	await(t, ctx, read.seen, "the lines are read while the first send is still held")
	close(release)
	ended(t, ctx, done)
	got := make([][2]any, 0, len(sent))
	for _, draft := range sent {
		got = append(got, [2]any{draft.MessageID, draft.Seq})
	}
	want := [][2]any{{mail1, 1}, {mail1, 5}, {mail2, 1}}
	if len(got) != len(want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sent %v, want %v", got, want)
		}
	}
	if !sent[1].Final {
		t.Fatal("the final draft was not the one that was sent")
	}
}

// A status says what happens now and carries no answer. While the server is
// slow it replaces an older status that waits, and never the answer's newest
// text: the reader keeps the text, and gets what waits in the order of its
// lines.
func TestSendDraftLinesAStatusThatWaitsNeverReplacesTheAnswersText(t *testing.T) {
	t.Parallel()
	ctx, reader, writer := draftPipe(t)
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var sent []awid.MessageDraft
	var once sync.Once
	read := reportOf(notADraftReport)
	done := make(chan error, 1)
	go func() {
		done <- sendDraftLines(ctx, reader, read, 0, func(_ context.Context, draft awid.MessageDraft) error {
			once.Do(func() {
				close(firstStarted)
				came(ctx, release)
			})
			mu.Lock()
			sent = append(sent, draft)
			mu.Unlock()
			return nil
		})
	}()
	_, _ = writer.Write([]byte(draftKindJSON(t, mail1, 1, "received", "", false)))
	await(t, ctx, firstStarted, "the first send starts")
	for _, line := range []string{
		draftKindJSON(t, mail1, 2, "text", "I look at", false),
		draftKindJSON(t, mail1, 3, "text", "I look at the file.", false),
		draftKindJSON(t, mail1, 4, "step", "Read the file", false),
		draftKindJSON(t, mail1, 5, "thinking_started", "", false),
		draftKindJSON(t, mail2, 1, "step", "Another mail's step", false),
		draftKindJSON(t, mail1, 6, "step", "Run the tests", false),
		notADraft,
	} {
		_, _ = writer.Write([]byte(line))
	}
	writer.Close()
	await(t, ctx, read.seen, "the lines are read while the first send is still held")
	close(release)
	ended(t, ctx, done)
	got := make([][3]any, 0, len(sent))
	for _, draft := range sent {
		got = append(got, [3]any{draft.MessageID, draft.Seq, draft.Kind})
	}
	want := [][3]any{{mail1, 1, "received"}, {mail1, 3, "text"}, {mail2, 1, "step"}, {mail1, 6, "step"}}
	if len(got) != len(want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sent %v, want %v", got, want)
		}
	}
	if sent[1].Text != "I look at the file." {
		t.Fatalf("the answer's newest text was not sent: %q", sent[1].Text)
	}
}

// A line that the server would refuse is reported before it waits: it never
// replaces a valid draft of the same mail that waits.
func TestSendDraftLinesReportsAnInvalidLineAndKeepsTheDraftThatWaits(t *testing.T) {
	t.Parallel()
	ctx, reader, writer := draftPipe(t)
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var sent []awid.MessageDraft
	var once sync.Once
	errOut := reportOf("draft 8 of message m-1")
	done := make(chan error, 1)
	go func() {
		done <- sendDraftLines(ctx, reader, errOut, 0, func(_ context.Context, draft awid.MessageDraft) error {
			once.Do(func() {
				close(firstStarted)
				came(ctx, release)
			})
			mu.Lock()
			sent = append(sent, draft)
			mu.Unlock()
			return nil
		})
	}()
	_, _ = writer.Write([]byte(draftKindJSON(t, mail1, 1, "received", "", false)))
	await(t, ctx, firstStarted, "the first send starts")
	for _, line := range []string{
		draftKindJSON(t, mail1, 2, "text", "So far", false),
		draftKindJSON(t, mail1, 3, "step", "Read the file", false),
		draftKindJSON(t, mail1, 4, "received", "a mark with text", false),
		draftKindJSON(t, mail1, 5, "tool", "Read the file", false),
		draftKindJSON(t, mail1, 6, "text", "So far, and final", true),
		draftKindJSON(t, mail1, 7, "step", "Run the tests", true),
		draftKindJSON(t, "m-1", 8, "text", "not a UUID", false),
	} {
		_, _ = writer.Write([]byte(line))
	}
	writer.Close()
	await(t, ctx, errOut.seen, "the lines are read while the first send is still held")
	close(release)
	ended(t, ctx, done)
	got := make([][2]any, 0, len(sent))
	for _, draft := range sent {
		got = append(got, [2]any{draft.Seq, draft.Kind})
	}
	want := [][2]any{{1, "received"}, {3, "step"}, {6, "text"}}
	if len(got) != len(want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sent %v, want %v", got, want)
		}
	}
	report := errOut.String()
	for _, refused := range []string{"draft 4 of message " + mail1 + ": aweb: a received draft is a mark", "draft 5 of message " + mail1 + ": aweb: a draft's kind is", "draft 7 of message " + mail1 + ": aweb: a step draft is never final", "draft 8 of message m-1: aweb: a draft needs the UUIDs"} {
		if !strings.Contains(report, refused) {
			t.Errorf("stderr does not report %q:\n%s", refused, report)
		}
	}
}

func TestSendDraftLinesReportsABadLineAndAFailedSendAndGoesOn(t *testing.T) {
	t.Parallel()
	ctx, reader, writer := draftPipe(t)
	refused := make(chan struct{})
	go func() {
		defer writer.Close()
		_, _ = writer.Write([]byte("not json\n" + `{"message_id":"m-0","sequence":1}` + "\n" + draftJSON(t, mail1, 1, "refused", false)))
		// The next line arrives after the send before it failed.
		if !came(ctx, refused) {
			return
		}
		_, _ = writer.Write([]byte(draftJSON(t, mail2, 1, "taken", false)))
	}()
	var errOut bytes.Buffer
	var sent []string
	err := sendDraftLines(ctx, reader, &errOut, 0, func(_ context.Context, draft awid.MessageDraft) error {
		if draft.MessageID == mail1 {
			close(refused)
			return errors.New("503 Live drafts are not available now")
		}
		sent = append(sent, draft.MessageID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != mail2 {
		t.Fatalf("sent: %v", sent)
	}
	report := errOut.String()
	if strings.Count(report, "a line is not a draft") != 2 || !strings.Contains(report, "draft 1 of message "+mail1+": 503") {
		t.Fatalf("stderr:\n%s", report)
	}
}

// A mark has no text, so the one-draft form asks no body for it; every
// other draft still needs one.
func TestAMarkNeedsNoBody(t *testing.T) {
	for _, kind := range []string{"received", "thinking_started"} {
		text, err := draftBody(kind, "", "")
		if err != nil || text != "" {
			t.Errorf("%s: text %q, err %v", kind, text, err)
		}
		// A body given to a mark is passed on, and the draft's check refuses it.
		if text, err := draftBody(kind, "x", ""); err != nil || text != "x" {
			t.Errorf("%s with a body: text %q, err %v", kind, text, err)
		}
	}
	// A step may have no text: a tool with no description.
	if text, err := draftBody("step", "", ""); err != nil || text != "" {
		t.Errorf("step with no body: text %q, err %v", text, err)
	}
	if text, err := draftBody("step", "List agents", ""); err != nil || text != "List agents" {
		t.Errorf("step with a body: text %q, err %v", text, err)
	}
	for _, kind := range []string{"", "text", "thinking", "model_thinking"} {
		if _, err := draftBody(kind, "", ""); err == nil {
			t.Errorf("a %q draft with no body was accepted", kind)
		}
		if text, err := draftBody(kind, "so far", ""); err != nil || text != "so far" {
			t.Errorf("%q: text %q, err %v", kind, text, err)
		}
	}
}

func TestEventOutputPrintsADraftAsTheServersEvent(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	lines := &eventOutput{out: &out, enc: json.NewEncoder(&out)}
	raw := `{"type": "message_draft", "conversation_id": "c", "message_id": "m", "in_reply_to": "r",
	         "seq": 1, "kind": "text", "text": "", "final": false, "from_did": "did:key:z6MkA", "from_stable_id": null}`
	if err := lines.event(&awid.AgentEvent{Type: awid.AgentEventMessageDraft, Raw: json.RawMessage(raw), MessageID: "m", Seq: 1}); err != nil {
		t.Fatal(err)
	}
	want := `{"type":"message_draft","conversation_id":"c","message_id":"m","in_reply_to":"r","seq":1,"kind":"text","text":"","final":false,"from_did":"did:key:z6MkA","from_stable_id":null}` + "\n"
	if out.String() != want {
		t.Fatalf("line:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestEventOutputKeepaliveOnlyAfterAQuietTime(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	lines := &eventOutput{out: &out, enc: json.NewEncoder(&out)}
	if err := lines.event(&awid.AgentEvent{Type: awid.AgentEventConnected}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	lines.keepalive()
	if out.Len() != 0 {
		t.Fatalf("a keepalive right after a line: %s", out.String())
	}
	lines.last = time.Now().Add(-eventsKeepaliveEvery)
	lines.keepalive()
	lines.keepalive()
	if out.String() != `{"type":"keepalive"}`+"\n" {
		t.Fatalf("keepalive lines: %q", out.String())
	}
	if lines.failed() != nil {
		t.Fatal(lines.failed())
	}
}

func TestADraftIsPrintedEveryTimeAndAMailOnce(t *testing.T) {
	t.Parallel()
	printed := newPrintedEvents(10)
	draft := &awid.AgentEvent{Type: awid.AgentEventMessageDraft, MessageID: "m"}
	mail := &awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "m"}
	if !printed.firstTime(draft) || !printed.firstTime(draft) {
		t.Fatal("a later draft of the same mail was not printed")
	}
	if !printed.firstTime(mail) || printed.firstTime(mail) {
		t.Fatal("the mail that replaces the draft is printed once")
	}
}

// The server takes one draft of a mail per sender per interval. The next
// send starts at least that long after the last one ended, so a sender that
// keeps to it is never refused.
func TestSendDraftLinesWaitsTheIntervalAfterEachSend(t *testing.T) {
	t.Parallel()
	const interval = 40 * time.Millisecond
	var lines strings.Builder
	for _, id := range []string{mail1, mail2, mail3} {
		lines.WriteString(draftJSON(t, id, 1, id, false))
	}
	var starts, ends []time.Time
	err := sendDraftLines(context.Background(), strings.NewReader(lines.String()), io.Discard, interval, func(_ context.Context, draft awid.MessageDraft) error {
		starts = append(starts, time.Now())
		ends = append(ends, time.Now())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(starts) != 3 {
		t.Fatalf("sent %d drafts, want 3", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(ends[i-1]); gap < interval {
			t.Fatalf("send %d started %v after the last one ended, want at least %v", i, gap, interval)
		}
	}
}

<<<<<<< HEAD
// A server answers 429 to a draft that comes too fast. The final draft and a
// step are sent one time more after the wait, and only one time; a text
// draft that is not final is dropped, like every other draft that fails.
func TestSendDraftLinesSendsAFinalOrAStepOneTimeMoreAfterA429(t *testing.T) {
	t.Parallel()
	const (
		text  = "1b2c3d4e-0000-4000-8000-000000000001"
		final = "1b2c3d4e-0000-4000-8000-000000000002"
		step  = "1b2c3d4e-0000-4000-8000-000000000003"
	)
	var mu sync.Mutex
	posts := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/draft") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var draft awid.MessageDraft
		if err := json.NewDecoder(r.Body).Decode(&draft); err != nil {
			t.Error(err)
		}
		mu.Lock()
		posts[draft.MessageID]++
		first := posts[draft.MessageID] == 1
		mu.Unlock()
		// Each mail's first draft is refused; the step's mail every time,
		// with a Retry-After.
		if draft.MessageID == step {
			w.Header().Set("Retry-After", "0")
		}
		if first || draft.MessageID == step {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"At most one draft of a mail every 100 ms"}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	t.Cleanup(server.Close)
	client, err := awid.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	input := draftJSON(t, text, 1, "so far", false) +
		draftJSON(t, final, 1, "The whole mail.", true) +
		draftKindJSON(t, step, 1, "step", "Run the tests", false)
	var errOut bytes.Buffer
	if err := sendDraftLines(context.Background(), strings.NewReader(input), &errOut, 5*time.Millisecond, client.SendMessageDraft); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for id, want := range map[string]int{text: 1, final: 2, step: 2} {
		if posts[id] != want {
			t.Fatalf("message %s was posted %d times, want %d (%v)", id, posts[id], want, posts)
		}
	}
	report := errOut.String()
	if !strings.Contains(report, "message "+text+":") || !strings.Contains(report, "message "+step+":") || strings.Contains(report, "message "+final+":") {
		t.Fatalf("stderr:\n%s", report)
	}
}

// The gate (plaintextDrafts) and the resend after a 429 meet in
// sendDraftLines. In a plaintext conversation a step and a final draft that
// the server refused as too fast still go one time more, on the one reading
// of their mail. In any other conversation neither is posted, not the first
// time and not again, and one line says why.
func TestSendDraftLinesReadsTheConversationOnceAndResendsOnlyWhatTheGateLetThrough(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, rows string
		status     int
		posts      map[int]int
		why        string
	}{
		{name: "plaintext", rows: `{"messages":[{"message_version":1}]}`, status: http.StatusOK, posts: map[int]int{1: 2, 2: 2}},
		{name: "encrypted", rows: `{"messages":[{"message_version":1},{"content_mode":"encrypted_v2"}]}`, status: http.StatusOK, posts: map[int]int{}, why: "the conversation is end-to-end encrypted"},
		{name: "unreadable", rows: `{"detail":"Forbidden"}`, status: http.StatusForbidden, posts: map[int]int{}, why: "could not be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			reads, posts := 0, map[int]int{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.Path == "/health" { // The client asks it after a refusal.
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if r.Method == http.MethodGet {
					reads++
					w.WriteHeader(c.status)
					_, _ = w.Write([]byte(c.rows))
					return
				}
				var draft awid.MessageDraft
				if err := json.NewDecoder(r.Body).Decode(&draft); err != nil {
					t.Error(err)
				}
				posts[draft.Seq]++
				if posts[draft.Seq] == 1 {
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"status":"accepted"}`))
			}))
			t.Cleanup(server.Close)
			client, err := awid.New(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			input := draftKindJSON(t, mail1, 1, "step", "Run the tests", false) + draftJSON(t, mail1, 2, "The whole mail.", true)
			var errOut bytes.Buffer
			if err := sendDraftLines(context.Background(), strings.NewReader(input), &errOut, 5*time.Millisecond, plaintextDrafts(client.MailConversationEncryption, client.SendMessageDraft)); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if reads != 1 || !maps.Equal(posts, c.posts) {
				t.Fatalf("%d reads and posts by seq %v, want 1 and %v; stderr:\n%s", reads, posts, c.posts, errOut.String())
			}
			report := errOut.String()
			if c.why == "" && report != "" || c.why != "" && (strings.Count(report, "\n") != 1 || !strings.Contains(report, c.why)) {
				t.Fatalf("stderr, want %q one time:\n%s", c.why, report)
			}
		})
	}
}

// A 429's Retry-After is read by run.RetryAfterWait, the one parser: seconds
// or an HTTP-date. A value that it reads as its cap (one it cannot read, or
// one of 5 minutes or more) is no hint, so a live draft waits only interval.
func TestDraftResendAfterReadsRetryAfterBelowItsCap(t *testing.T) {
	final := awid.MessageDraft{Final: true}
	interval := 250 * time.Millisecond
	for _, c := range []struct {
		header string
		want   time.Duration
	}{
		{"0", 0},
		{"3", 3 * time.Second},
		{time.Now().Add(time.Minute).UTC().Format(http.TimeFormat), time.Minute},
		{"soon", interval},
		{"300", interval},
		{"", interval},
	} {
		wait, again := draftResendAfter(&awid.APIError{StatusCode: http.StatusTooManyRequests, RetryAfter: c.header}, final, interval)
		if !again || wait > c.want || wait < c.want-2*time.Second {
			t.Errorf("Retry-After %q: wait %v, again %v; want about %v", c.header, wait, again, c.want)
		}
	}
	if _, again := draftResendAfter(&awid.APIError{StatusCode: http.StatusTooManyRequests, RetryAfter: "1"}, awid.MessageDraft{}, interval); again {
		t.Error("a draft that is neither final nor a step is resent")
=======
// A conversation whose encryption cannot be read (a server that predates the
// `encrypted` field and answers a full plaintext page, or a failed read)
// takes no draft: the gate says why once, sends nothing, and withholds that
// mail's later drafts.
func TestPlaintextDraftsWithholdsWhenTheEncryptionCannotBeRead(t *testing.T) {
	reads, sends := 0, 0
	gate := plaintextDrafts(
		func(context.Context, string) (awid.ConversationEncryptionReading, error) {
			reads++
			return awid.ConversationEncryptionReading{State: awid.ConversationEncryptionUnknown, Reason: "the 500 messages the server returns are plaintext and the rest cannot be read"}, nil
		},
		func(context.Context, awid.MessageDraft) error { sends++; return nil },
	)
	draft := awid.MessageDraft{ConversationID: "c1", MessageID: mail1}
	err := gate(context.Background(), draft)
	if err == nil || !strings.Contains(err.Error(), "could not be read") || !strings.Contains(err.Error(), "the rest cannot be read") {
		t.Fatalf("first draft: err=%v, want the gate's refusal with the reason", err)
	}
	if err := gate(context.Background(), draft); !errors.Is(err, errDraftWithheld) {
		t.Fatalf("later draft: err=%v, want errDraftWithheld", err)
	}
	if sends != 0 || reads != 1 {
		t.Fatalf("sends=%d reads=%d, want 0 and 1", sends, reads)
>>>>>>> origin/one-organisation
	}
}
