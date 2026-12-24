package main

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// On the real service: no mail is lost while notices are stopped. The service
// refuses the passive watch of mail changes, so the sync prints one
// notices_stopped line and goes on. Each mail of an agent still comes at once,
// by the event stream. What no event says comes with the next catch-up: a
// resolve, the person's own mail from another program, and a quiet line, also
// in a thread that is older than the cursor. The cursor moves; and a start
// from it, refused again, prints what came while no sync ran.
func TestMailSyncLosesNoMailWhileNoticesAreStopped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	// With no overlap, a thread whose last activity is before the cursor is
	// read for its quiet lines only.
	every, overlap := mailSyncEvery, mailSyncOverlap
	mailSyncEvery, mailSyncOverlap = 200*time.Millisecond, 0
	t.Cleanup(func() { mailSyncEvery, mailSyncOverlap = every, overlap })
	w := newSyncAgentWorld(t, ctx)
	w.proxy.refused = map[string]int{"GET /api/v1/messages/changes": http.StatusForbidden}

	sent := map[string]string{}
	agent := func(what string, args ...string) (conversationID string) {
		t.Helper()
		answer := w.agent(args...).thread(t)
		sent[answer.MessageID] = what
		return answer.ConversationID
	}
	known := agent("a mail before the start", "send", "--to-did", w.founderID, "--subject", "Fix the count", "--body", "I start on the count.")

	printed := map[string]int{}
	stopped := 0
	read := func(sync *syncRun, what string, is func(map[string]any) bool) map[string]any {
		t.Helper()
		lines := sync.until(what, is)
		for _, line := range lines {
			if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" {
				id, _ := mail["message_id"].(string)
				printed[id]++
			}
			if line["type"] == "error" {
				if line["code"] != syncNoticesStopped || line["status"] != float64(http.StatusForbidden) || line["id"] != nil {
					t.Fatalf("an error line that is not of the stopped notices: %v", line)
				}
				stopped++
			}
		}
		return lines[len(lines)-1]
	}
	mailIs := func(what string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			id, _ := mail["message_id"].(string)
			return line["type"] == "mail" && sent[id] == what
		}
	}

	sync := startMailSync(t, w.asFounder...)
	first, _ := read(sync, "synced line", lineIs("synced"))["cursor"].(string)
	if stopped == 0 {
		read(sync, "line of the stopped notices", lineIs("error"))
	}
	if printed := len(printed); printed != 1 {
		t.Fatalf("the start printed %d mails; want the one that was there", printed)
	}

	// ---- live: each mail by the event stream, with no catch-up asked for ----
	other := ""
	for _, live := range []struct {
		what string
		args []string
	}{
		{"a mail in a known thread", []string{"send", "--conversation-id", known, "--body", "Step 1 is done."}},
		{"a mail that starts a thread", []string{"send", "--to-did", w.founderID, "--subject", "Review of the fix", "--body", "The review starts."}},
		{"a second mail in a known thread", []string{"send", "--conversation-id", known, "--body", "Step 2 is done."}},
	} {
		if conversation := agent(live.what, live.args...); conversation != known {
			other = conversation
		}
		read(sync, live.what, mailIs(live.what))
	}

	// ---- what no event says: with the next catch-up ----
	missing := func() (lost []string) {
		for id, what := range sent {
			if printed[id] == 0 {
				lost = append(lost, what)
			}
		}
		return lost
	}
	catchUp := func(what string) (cursor string) {
		t.Helper()
		sync.write(`{"op":"sync"}`)
		cursor, _ = read(sync, "synced line after "+what, lineIs("synced"))["cursor"].(string)
		if lost := missing(); len(lost) != 0 {
			t.Fatalf("after %s and a catch-up, these mails have no line: %v", what, lost)
		}
		return cursor
	}
	agent("a resolve", "resolve", other)
	own := w.run(append([]string{"mail", "send", "--conversation-id", other, "--body", "From my other program"}, w.asFounder...)...).thread(t)
	sent[own.MessageID] = "the person's own mail"
	cursor := catchUp("a resolve and the person's own mail")
	if cursor == "" || cursor == first {
		t.Fatalf("the cursor did not move while notices are stopped: %q, then %q", first, cursor)
	}
	// The cursor is at the last mail of the other thread: the known one is
	// older, and a quiet line does not move it.
	agent("a quiet line in an older thread", "state", "working", "--conversation-id", known)
	cursor = catchUp("a quiet line in an older thread")
	sync.ends()
	if stopped != 1 {
		t.Errorf("the sync said %d times that notices are stopped; want once", stopped)
	}

	// ---- mail that comes while no sync runs ----
	agent("a mail while no sync ran", "send", "--conversation-id", known, "--body", "Step 3 is done.")
	agent("a quiet line while no sync ran", "state", "idle", "--conversation-id", known)
	again := startMailSync(t, append([]string{"--since", cursor}, w.asFounder...)...)
	read(again, "synced line of the second start", lineIs("synced"))
	again.ends()
	if lost := missing(); len(lost) != 0 {
		t.Fatalf("these mails have no line after the second start: %v", lost)
	}
}
