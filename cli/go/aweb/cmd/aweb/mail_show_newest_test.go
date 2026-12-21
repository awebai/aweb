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
// The new window reuses the reads that compute thread state.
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

	for _, tc := range []struct {
		flag, count  string
		first, last  int
		more, cursor bool
		notice       string
		requests     int
	}{
		{"--newest", "3", 498, 501, true, false, "NEWEST 3 of 501 messages", 2},
		{"--newest", "502", 0, 501, false, false, "", 2},
		{"--limit", "500", 0, 500, true, true, "OLDEST 500", 3},
	} {
		t.Run(tc.flag+" "+tc.count, func(t *testing.T) {
			r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", []string{"AW_TRACE=1"},
				"--identity-home", alice.Root, "--team", w.teamID, "mail", "show",
				"--conversation-id", conversation, tc.flag, tc.count, "--json")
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
			var reads int
			var notice string
			for _, line := range strings.Split(string(r.stderr), "\n") {
				if strings.HasPrefix(line, "AW TRACE request: GET ") && strings.Contains(line, path) {
					reads++
				}
				if strings.HasPrefix(line, "NOTE:") {
					notice = line
				}
			}
			if reads != tc.requests {
				t.Fatalf("got %d conversation reads; want %d", reads, tc.requests)
			}
			if (notice == "") != (tc.notice == "") || !strings.Contains(notice, tc.notice) {
				t.Fatalf("notice %q; want %q", notice, tc.notice)
			}
		})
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
