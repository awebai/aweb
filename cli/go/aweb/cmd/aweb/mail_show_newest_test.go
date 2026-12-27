package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A 501-message thread crosses the real service's 500-message page boundary.
// Either window reuses the reads that compute thread state, and who the thread
// is with is read by its ID, not looked for in the list of threads.
func TestMailShowNewestReadsTheWholeThreadOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")

	const total = 501
	ids := make([]string, 0, total)
	var conversation string
	for i := 1; i <= total; i++ {
		sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{
			ConversationID: conversation, ToAlias: "alice", Subject: "long thread", Body: fmt.Sprintf("note %d", i),
		})
		if err != nil {
			t.Fatalf("send mail %d: %v", i, err)
		}
		if i == 1 {
			conversation = sent.ConversationID
		}
		ids = append(ids, sent.MessageID)
	}

	// A second, short thread: a window it exactly fills leaves nothing out.
	var short string
	for i := 1; i <= 2; i++ {
		sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: short, ToAlias: "alice", Subject: "short thread", Body: fmt.Sprintf("short %d", i)})
		if err != nil {
			t.Fatalf("send short mail %d: %v", i, err)
		}
		short = sent.ConversationID
	}

	for _, tc := range []struct {
		name         string
		args         []string
		first, last  int
		more, cursor bool
		notice       string
		requests     int
	}{
		{"newest 3", []string{"--newest", "3"}, 498, 501, true, false, "NEWEST 3 of 501 messages", 2},
		{"newest 502", []string{"--newest", "502"}, 0, 501, false, false, "", 2},
		{"limit 500", []string{"--limit", "500"}, 0, 500, true, true, "OLDEST 500; newer messages exist", 2},
		{"limit 1", []string{"--limit", "1"}, 0, 1, true, true, "OLDEST 1; newer messages exist", 2},
		// Reading on: the three before the oldest one shown, and then the start.
		{"before", []string{"--newest", "3", "--before", ids[498]}, 495, 498, true, false, "495 older messages of 501", 2},
		{"before to the start", []string{"--newest", "5", "--before", ids[2]}, 0, 2, false, false, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", []string{"AW_TRACE=1"},
				append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "show",
					"--conversation-id", conversation, "--json"}, tc.args...)...)
			var res awid.InboxResponse
			if r.exit != 0 || json.Unmarshal(r.stdout, &res) != nil {
				t.Fatalf("mail show exited %d: %s", r.exit, r.stdout)
			}
			want := ids[tc.first:tc.last]
			if len(res.Messages) != len(want) || res.HasMore != tc.more || (res.NextCursor != "") != tc.cursor {
				t.Fatalf("got %d messages, has_more=%t, next cursor present=%t; want %d, %t, %t",
					len(res.Messages), res.HasMore, res.NextCursor != "", len(want), tc.more, tc.cursor)
			}
			for i, msg := range res.Messages {
				if msg.MessageID != want[i] {
					t.Fatalf("message %d is %s; want %s", i, msg.MessageID, want[i])
				}
			}
			path := "/v1/messages/conversations/" + conversation + "?"
			var reads, lists int
			var notice string
			for _, line := range strings.Split(string(r.stderr), "\n") {
				if strings.HasPrefix(line, "AW TRACE request: GET ") && strings.Contains(line, path) {
					reads++
				}
				if strings.HasPrefix(line, "AW TRACE request: GET ") && strings.Contains(line, "/v1/conversations?") {
					lists++
				}
				if strings.HasPrefix(line, "NOTE:") {
					notice = line
				}
			}
			if reads != tc.requests || lists != 0 {
				t.Fatalf("got %d conversation reads and %d reads of the list; want %d and none", reads, lists, tc.requests)
			}
			if (notice == "") != (tc.notice == "") || !strings.Contains(notice, tc.notice) {
				t.Fatalf("notice %q; want %q", notice, tc.notice)
			}
		})
	}

	show := func(args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--json"}, args...)...)
	}
	// The service says nothing was left out, so no note claims that there may be more.
	full := show("--conversation-id", short, "--limit", "2")
	var res awid.InboxResponse
	if full.exit != 0 || json.Unmarshal(full.stdout, &res) != nil || len(res.Messages) != 2 || res.HasMore {
		t.Fatalf("a window the thread exactly fills: exit %d, %s", full.exit, full.stdout)
	}
	if strings.Contains(string(full.stderr), "NOTE:") {
		t.Fatalf("a whole thread was shown with a note: %s", full.stderr)
	}
	// A message of another thread, or of none, is no place to read on from.
	for _, id := range []string{ids[0], "00000000-0000-4000-8000-000000000000"} {
		if r := show("--conversation-id", short, "--newest", "1", "--before", id); r.exit == 0 || !strings.Contains(string(r.stderr), "is not a message of conversation") {
			t.Fatalf("--before %s of another thread: exit %d, %s", id, r.exit, r.stderr)
		}
	}
	if r := show("--conversation-id", short, "--before", ids[0]); r.exit == 0 || !strings.Contains(string(r.stderr), "--newest") {
		t.Fatalf("--before without --newest: exit %d, %s", r.exit, r.stderr)
	}
}

func TestMailShowNewestPreservesWholeThreadState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	_, agent, person, _ := personAndHelper(t, ctx)
	ask := agent("ask", "--subject", "Shape", "--body", "Which shape?", "--choice", "Round").thread(t)
	answer := person("reply", ask.MessageID, "--body", "Neither.").thread(t)
	closed := agent("answered", ask.MessageID, "--by", answer.MessageID).thread(t)
	show := agent("show", "--conversation-id", ask.ConversationID, "--newest", "1").thread(t)
	if len(show.Messages) != 1 || show.Messages[0].MessageID != closed.MessageID {
		t.Fatalf("the newest window should show only %s, got %+v", closed.MessageID, show.Messages)
	}
	question := show.Thread.question(ask.MessageID)
	if question == nil || question.State != questionAnswered || question.ClosedBy != answer.MessageID || question.Choice != 0 || question.AnsweredByAct != closed.MessageID {
		t.Fatalf("the answer in words should close the question outside the window: %+v", show.Thread)
	}
}
