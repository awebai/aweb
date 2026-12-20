package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

func draftJSON(t *testing.T, messageID string, seq int, text string, final bool) string {
	t.Helper()
	line, err := json.Marshal(draftLine{
		ConversationID: "0b7a6f0e-3c0b-4c8e-9a53-0d2f4c1e8a10",
		MessageID:      messageID,
		InReplyTo:      "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c",
		Seq:            seq,
		Kind:           "text",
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
	reader, writer := io.Pipe()
	go func() {
		defer writer.Close()
		for _, line := range []string{draftJSON(t, "m-1", 1, "He", false), "\n", draftJSON(t, "m-1", 2, "Hello", true)} {
			_, _ = writer.Write([]byte(line))
			time.Sleep(50 * time.Millisecond)
		}
	}()
	var sent []awid.MessageDraft
	var errOut bytes.Buffer
	err := sendDraftLines(context.Background(), reader, &errOut, 0, func(_ context.Context, draft awid.MessageDraft) error {
		sent = append(sent, draft)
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
	reader, writer := io.Pipe()
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var sent []awid.MessageDraft
	var once sync.Once
	done := make(chan error, 1)
	go func() {
		done <- sendDraftLines(context.Background(), reader, io.Discard, 0, func(_ context.Context, draft awid.MessageDraft) error {
			once.Do(func() {
				close(firstStarted)
				<-release
			})
			mu.Lock()
			sent = append(sent, draft)
			mu.Unlock()
			return nil
		})
	}()
	_, _ = writer.Write([]byte(draftJSON(t, "m-1", 1, "a", false)))
	<-firstStarted
	for seq := 2; seq <= 5; seq++ {
		_, _ = writer.Write([]byte(draftJSON(t, "m-1", seq, strings.Repeat("a", seq), seq == 5)))
	}
	_, _ = writer.Write([]byte(draftJSON(t, "m-2", 1, "other", false)))
	writer.Close()
	// The lines above are read while the first send is still held.
	time.Sleep(100 * time.Millisecond)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := make([][2]any, 0, len(sent))
	for _, draft := range sent {
		got = append(got, [2]any{draft.MessageID, draft.Seq})
	}
	want := [][2]any{{"m-1", 1}, {"m-1", 5}, {"m-2", 1}}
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

func TestSendDraftLinesReportsABadLineAndAFailedSendAndGoesOn(t *testing.T) {
	t.Parallel()
	reader, writer := io.Pipe()
	go func() {
		defer writer.Close()
		for _, line := range []string{
			"not json\n",
			`{"message_id":"m-0","sequence":1}` + "\n",
			draftJSON(t, "m-1", 1, "refused", false),
			draftJSON(t, "m-2", 1, "taken", false),
		} {
			_, _ = writer.Write([]byte(line))
			time.Sleep(50 * time.Millisecond)
		}
	}()
	var errOut bytes.Buffer
	var sent []string
	err := sendDraftLines(context.Background(), reader, &errOut, 0, func(_ context.Context, draft awid.MessageDraft) error {
		if draft.MessageID == "m-1" {
			return errors.New("503 Live drafts are not available now")
		}
		sent = append(sent, draft.MessageID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != "m-2" {
		t.Fatalf("sent: %v", sent)
	}
	report := errOut.String()
	if strings.Count(report, "a line is not a draft") != 2 || !strings.Contains(report, "draft 1 of message m-1: 503") {
		t.Fatalf("stderr:\n%s", report)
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
	for _, id := range []string{"m-1", "m-2", "m-3"} {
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
