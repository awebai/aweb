package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

const (
	testParentUUID1 = "11111111-2222-4333-8444-555555555555"
	testParentUUID2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

func TestParseParentLine(t *testing.T) {
	cases := []struct {
		name         string
		body         string
		wantVal      string
		wantValid    bool
		wantIsParent bool
	}{
		{
			name:         "exact uuid",
			body:         "parent: " + testParentUUID1,
			wantVal:      testParentUUID1,
			wantValid:    true,
			wantIsParent: true,
		},
		{
			name:         "leading whitespace and trailing spaces",
			body:         "  \t\n  parent:   " + testParentUUID1 + "   \t ",
			wantVal:      testParentUUID1,
			wantValid:    true,
			wantIsParent: true,
		},
		{
			name:         "extra lines dropped with LF",
			body:         "parent: " + testParentUUID1 + "\nsecond line\nthird line",
			wantVal:      testParentUUID1,
			wantValid:    true,
			wantIsParent: true,
		},
		{
			name:         "extra lines dropped with CRLF",
			body:         "\r\nparent: " + testParentUUID1 + "  \r\nsecond line\r\n",
			wantVal:      testParentUUID1,
			wantValid:    true,
			wantIsParent: true,
		},
		{
			name:         "none clears parent",
			body:         "parent: none",
			wantVal:      "none",
			wantValid:    true,
			wantIsParent: true,
		},
		{
			name:         "none with surrounding whitespace and trailing lines",
			body:         "  parent:  none  \r\nextra",
			wantVal:      "none",
			wantValid:    true,
			wantIsParent: true,
		},
		{
			name:         "bad value not a uuid is still hidden but invalid",
			body:         "parent: not-a-uuid",
			wantVal:      "",
			wantValid:    false,
			wantIsParent: true,
		},
		{
			name:         "uppercase uuid is invalid but still hidden",
			body:         "parent: " + strings.ToUpper(testParentUUID2),
			wantVal:      "",
			wantValid:    false,
			wantIsParent: true,
		},
		{
			name:         "empty value after prefix is invalid but still hidden",
			body:         "parent: \n",
			wantVal:      "",
			wantValid:    false,
			wantIsParent: true,
		},
		{
			name:         "uppercase Parent prefix is ordinary message",
			body:         "Parent: " + testParentUUID1,
			wantVal:      "",
			wantValid:    false,
			wantIsParent: false,
		},
		{
			name:         "missing space after colon is ordinary message",
			body:         "parent:" + testParentUUID1,
			wantVal:      "",
			wantValid:    false,
			wantIsParent: false,
		},
		{
			name:         "tab instead of space after colon is ordinary message",
			body:         "parent:\t" + testParentUUID1,
			wantVal:      "",
			wantValid:    false,
			wantIsParent: false,
		},
		{
			name:         "ordinary text",
			body:         "Hello, parent: " + testParentUUID1,
			wantVal:      "",
			wantValid:    false,
			wantIsParent: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotVal, gotValid, gotIsParent := parseParentLine(tc.body)
			if gotVal != tc.wantVal || gotValid != tc.wantValid || gotIsParent != tc.wantIsParent {
				t.Fatalf("parseParentLine(%q) = (%q, %v, %v); want (%q, %v, %v)",
					tc.body, gotVal, gotValid, gotIsParent, tc.wantVal, tc.wantValid, tc.wantIsParent)
			}
		})
	}
}

func TestValidateParentFlag(t *testing.T) {
	if got, err := validateParentFlag(testParentUUID1); err != nil || got != testParentUUID1 {
		t.Fatalf("valid uuid: got (%q, %v)", got, err)
	}
	if got, err := validateParentFlag("none"); err != nil || got != "none" {
		t.Fatalf("none: got (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "   ", "not-a-uuid", strings.ToUpper(testParentUUID2), "NONE", testParentUUID1 + " extra"} {
		if got, err := validateParentFlag(bad); err == nil {
			t.Fatalf("validateParentFlag(%q) succeeded with %q; want error", bad, got)
		}
	}
}

func TestMailSendAndAskParentArgumentChecks(t *testing.T) {
	runCmd := func(cmdArgs ...string) error {
		cmd := newMailCommand()
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetArgs(cmdArgs)
		return cmd.Execute()
	}

	t.Run("send rejects invalid parent before sending", func(t *testing.T) {
		err := runCmd("send", "--to", "bob", "--subject", "Hi", "--body", "Hello", "--parent", "not-a-uuid")
		if err == nil || !strings.Contains(err.Error(), "--parent") {
			t.Fatalf("got %v, want --parent error", err)
		}
	})

	t.Run("send rejects uppercase parent UUID", func(t *testing.T) {
		err := runCmd("send", "--to", "bob", "--subject", "Hi", "--body", "Hello", "--parent", strings.ToUpper(testParentUUID2))
		if err == nil || !strings.Contains(err.Error(), "--parent") {
			t.Fatalf("got %v, want --parent error", err)
		}
	})

	t.Run("send rejects empty parent", func(t *testing.T) {
		err := runCmd("send", "--to", "bob", "--subject", "Hi", "--body", "Hello", "--parent", "")
		if err == nil || !strings.Contains(err.Error(), "--parent") {
			t.Fatalf("got %v, want --parent error", err)
		}
	})

	t.Run("send rejects parent with --human", func(t *testing.T) {
		err := runCmd("send", "--to", "bob", "--subject", "Hi", "--body", "Hello", "--parent", testParentUUID1, "--human", "did:aw:person", "--human-domain", "example.test")
		if err == nil || !strings.Contains(err.Error(), "--human") {
			t.Fatalf("got %v, want --human refusal", err)
		}
	})

	t.Run("send new thread with parent still requires body", func(t *testing.T) {
		err := runCmd("send", "--to", "bob", "--subject", "Hi", "--parent", testParentUUID1)
		if err == nil || !strings.Contains(err.Error(), "--body") {
			t.Fatalf("got %v, want missing body error", err)
		}
	})

	t.Run("send conversation-id with parent and no body passes body validation", func(t *testing.T) {
		// Fails later on missing home/identity rather than on missing --body.
		err := runCmd("send", "--conversation-id", testParentUUID1, "--parent", testParentUUID2)
		if err != nil && strings.Contains(err.Error(), "--body") {
			t.Fatalf("conversation-id with --parent should not require --body; got %v", err)
		}
	})

	t.Run("ask rejects invalid parent before sending", func(t *testing.T) {
		err := runCmd("ask", "--subject", "Hi", "--body", "Pick one", "--choice", "A", "--parent", "bad")
		if err == nil || !strings.Contains(err.Error(), "--parent") {
			t.Fatalf("got %v, want --parent error", err)
		}
	})
}

func TestThreadStateParentAndQuestions(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	binding := [2]string{person.id(), agent.id()}

	plain := func(id string, from, to threadIdentity, body string) awid.InboxMessage {
		payload := awid.CanonicalJSON(&awid.MessageEnvelope{
			FromDID: from.did, FromStableID: from.stableID,
			ToDID: to.did, ToStableID: to.stableID,
			Type: "mail", MessageID: id, ConversationID: "thread", Body: body,
		})
		return awid.InboxMessage{
			MessageID: id, ConversationID: "thread",
			FromDID: from.did, FromStableID: from.stableID,
			Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		}
	}

	t.Run("no parent omits parent_conversation_id in JSON", func(t *testing.T) {
		m := plain("m1", agent, person, "Hello")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m}, binding, person.id())
		if state.ParentConversationID != "" {
			t.Fatalf("got parent %q, want empty", state.ParentConversationID)
		}
		raw, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "parent_conversation_id") {
			t.Fatalf("JSON should omit empty parent_conversation_id: %s", raw)
		}
	})

	t.Run("agent parent line sets parent_conversation_id and newest wins", func(t *testing.T) {
		m1 := plain("m1", agent, person, "Hello")
		p1 := plain("p1", agent, person, "parent: "+testParentUUID1)
		p2 := plain("p2", agent, person, "  parent: "+testParentUUID2+"\r\nextra ignored")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m1, p1, p2}, binding, person.id())
		if state.ParentConversationID != testParentUUID2 {
			t.Fatalf("got parent %q, want %q", state.ParentConversationID, testParentUUID2)
		}
		raw, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"parent_conversation_id":"`+testParentUUID2+`"`) {
			t.Fatalf("JSON missing parent_conversation_id: %s", raw)
		}
	})

	t.Run("parent none clears parent_conversation_id", func(t *testing.T) {
		m1 := plain("m1", agent, person, "Hello")
		p1 := plain("p1", agent, person, "parent: "+testParentUUID1)
		p2 := plain("p2", agent, person, "parent: none")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m1, p1, p2}, binding, person.id())
		if state.ParentConversationID != "" {
			t.Fatalf("got parent %q, want empty after none", state.ParentConversationID)
		}
	})

	t.Run("bad value sets nothing and leaves prior parent intact", func(t *testing.T) {
		m1 := plain("m1", agent, person, "Hello")
		p1 := plain("p1", agent, person, "parent: "+testParentUUID1)
		bad := plain("p2", agent, person, "parent: garbage-not-a-uuid")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m1, p1, bad}, binding, person.id())
		if state.ParentConversationID != testParentUUID1 {
			t.Fatalf("got parent %q, want %q", state.ParentConversationID, testParentUUID1)
		}
	})

	t.Run("person mail starting with parent sets nothing", func(t *testing.T) {
		m1 := plain("m1", agent, person, "Hello")
		fromPerson := plain("m2", person, agent, "parent: "+testParentUUID1)
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m1, fromPerson}, binding, person.id())
		if state.ParentConversationID != "" {
			t.Fatalf("person's parent: line set parent %q; want empty", state.ParentConversationID)
		}
	})

	t.Run("unverified agent parent line sets nothing", func(t *testing.T) {
		m1 := plain("m1", agent, person, "Hello")
		p1 := plain("p1", agent, person, "parent: "+testParentUUID1)
		p1.VerificationStatus = awid.Failed
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m1, p1}, binding, person.id())
		if state.ParentConversationID != "" {
			t.Fatalf("failed parent line set parent %q; want empty", state.ParentConversationID)
		}
	})

	t.Run("agent open question stays open after agent parent line and points update", func(t *testing.T) {
		ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Sign off", "Change it"}})
		p1 := plain("p1", agent, person, "parent: "+testParentUUID1)
		pts := plain("pts", agent, person, "points: Updated list\n<items boxes><item>One</item></items>")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{ask, p1, pts}, binding, person.id())
		if q := state.open(); q == nil || q.MessageID != "q" || q.State != questionOpen {
			t.Fatalf("expected open question q, got %+v", state.Questions)
		}
		if state.ParentConversationID != testParentUUID1 {
			t.Fatalf("got parent %q, want %q", state.ParentConversationID, testParentUUID1)
		}
	})

	t.Run("agent parent line does not close a person's open question or count as its answer", func(t *testing.T) {
		// Suppose a question is addressed to an agent (so open.person is the agent):
		// an agent's parent line is not a message and must not answer it in words.
		ask := threadMailOf("q", person, agent, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes", "No"}})
		p1 := plain("p1", agent, person, "parent: "+testParentUUID1)
		state := threadStateOfForPerson("thread", []awid.InboxMessage{ask, p1}, binding, person.id())
		if q := state.open(); q == nil || q.MessageID != "q" || q.State != questionOpen {
			t.Fatalf("agent parent line closed open question: %+v", state.Questions)
		}
		if state.ParentConversationID != testParentUUID1 {
			t.Fatalf("got parent %q, want %q", state.ParentConversationID, testParentUUID1)
		}
	})

	t.Run("unknown person fails visible and sets nothing", func(t *testing.T) {
		m1 := plain("m1", agent, person, "Hello")
		p1 := plain("p1", person, agent, "parent: "+testParentUUID1)
		state := threadStateOfForPerson("thread", []awid.InboxMessage{m1, p1}, binding, "")
		if state.ParentConversationID != "" {
			t.Fatalf("unknown person should fail visible and set nothing, got %q", state.ParentConversationID)
		}
		if visible := filterVisibleMessages([]awid.InboxMessage{m1, p1}, "", true); len(visible) != 2 {
			t.Fatalf("unknown person should fail visible and keep both messages, got %d", len(visible))
		}
	})

	t.Run("person mail starting with parent answers open question in words and sets nothing", func(t *testing.T) {
		ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes", "No"}})
		reply := plain("m2", person, agent, "parent: "+testParentUUID1)
		state := threadStateOfForPerson("thread", []awid.InboxMessage{ask, reply}, binding, person.id())
		if len(state.Questions) != 1 || state.Questions[0].State != questionAnswered || state.Questions[0].ClosedBy != "m2" {
			t.Fatalf("person's parent: mail should answer in words, got %+v", state.Questions)
		}
		if state.ParentConversationID != "" {
			t.Fatalf("person's parent: mail should not set parent, got %q", state.ParentConversationID)
		}
	})
}

func TestParentLineHiddenFromReaders(t *testing.T) {
	personID := "did:aw:person"
	agentMsg := awid.InboxMessage{
		MessageID: "m1", ConversationID: "conv-1",
		FromAlias: "agent", FromStableID: "did:aw:agent", ToStableID: personID,
		Subject: "Work", Body: "Hello there", CreatedAt: "2026-12-18T10:00:00Z",
		VerificationStatus: awid.Verified,
	}
	agentParent := awid.InboxMessage{
		MessageID: "m2", ConversationID: "conv-1",
		FromAlias: "agent", FromStableID: "did:aw:agent", ToStableID: personID,
		Subject: "Re: Work", Body: "parent: " + testParentUUID1, CreatedAt: "2026-12-18T10:00:01Z",
		VerificationStatus: awid.Verified,
	}
	agentBadParent := awid.InboxMessage{
		MessageID: "m3", ConversationID: "conv-1",
		FromAlias: "agent", FromStableID: "did:aw:agent", ToStableID: personID,
		Subject: "Re: Work", Body: "parent: invalid-still-hidden", CreatedAt: "2026-12-18T10:00:02Z",
		VerificationStatus: awid.Verified,
	}
	personParentText := awid.InboxMessage{
		MessageID: "m4", ConversationID: "conv-1",
		FromAlias: "joan", FromStableID: personID,
		Subject: "Re: Work", Body: "parent: " + testParentUUID2, CreatedAt: "2026-12-18T10:00:03Z",
		VerificationStatus: awid.Verified,
	}

	all := []awid.InboxMessage{agentMsg, agentParent, agentBadParent, personParentText}
	visible := filterVisibleMessages(all, personID, true)
	if len(visible) != 2 || visible[0].MessageID != "m1" || visible[1].MessageID != "m4" {
		t.Fatalf("filterVisibleMessages kept %+v, want [m1, m4]", visible)
	}

	// formatMailShowResponse hides agent parent lines and keeps person's line.
	showText := formatMailShowResponse(&awid.InboxResponse{Messages: visible}, "")
	if !strings.Contains(showText, "(2 messages)") || strings.Contains(showText, testParentUUID1) || strings.Contains(showText, "invalid-still-hidden") || !strings.Contains(showText, testParentUUID2) {
		t.Fatalf("unexpected mail show text:\n%s", showText)
	}

	// formatMailInbox hides agent parent lines and counts only visible messages.
	inboxText := formatMailInbox(&awid.InboxResponse{Messages: visible}, inboxContinuation{limit: 50})
	if !strings.Contains(inboxText, "MAILS: 2") || strings.Contains(inboxText, testParentUUID1) || !strings.Contains(inboxText, testParentUUID2) {
		t.Fatalf("unexpected mail inbox text:\n%s", inboxText)
	}

	// applyVisibleThreadSummary excludes incoming unread agent parent lines and skips trailing parent lines for last message.
	personReader := threadIdentity{stableID: personID}
	agentReader := threadIdentity{stableID: "did:aw:agent"}
	item := awid.ConversationItem{
		ConversationID:     "conv-1",
		LastMessageAt:      agentBadParent.CreatedAt,
		LastMessageFrom:    "agent",
		LastMessagePreview: agentBadParent.Body,
		UnreadCount:        3,
	}
	applyVisibleThreadSummary(&item, []awid.InboxMessage{agentMsg, agentParent, agentBadParent}, personID, personReader)
	if item.UnreadCount != 1 {
		t.Fatalf("UnreadCount for person = %d, want 1", item.UnreadCount)
	}
	if item.LastMessagePreview != "Hello there" || item.LastMessageAt != agentMsg.CreatedAt {
		t.Fatalf("LastMessage summary = (%q, %q), want (%q, %q)", item.LastMessagePreview, item.LastMessageAt, "Hello there", agentMsg.CreatedAt)
	}

	// Reader's own outgoing parent line (ReadAt nil because the person hasn't
	// read it) must NOT subtract from the reader's incoming unread count.
	personUnread := awid.InboxMessage{
		MessageID: "m5", ConversationID: "conv-1",
		FromAlias: "joan", FromStableID: personID,
		Subject: "Re: Work", Body: "Please check this.", CreatedAt: "2026-12-18T10:00:05Z",
		VerificationStatus: awid.Verified,
	}
	agentItem := awid.ConversationItem{
		ConversationID:     "conv-1",
		LastMessageAt:      personUnread.CreatedAt,
		LastMessageFrom:    "joan",
		LastMessagePreview: personUnread.Body,
		UnreadCount:        1,
	}
	applyVisibleThreadSummary(&agentItem, []awid.InboxMessage{agentParent, personUnread}, personID, agentReader)
	if agentItem.UnreadCount != 1 {
		t.Fatalf("agent's own outgoing parent line lowered UnreadCount to %d, want 1", agentItem.UnreadCount)
	}

	// countUnreadMail skips unread agent parent lines, counts person's parent:
	// message, and resolves personID lazily only when a parent line is present.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: all})
	}))
	defer srv.Close()
	rawClient, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &aweb.Client{Client: rawClient}
	gotCount, err := countUnreadMail(context.Background(), client, func() string { return personID })
	if err != nil {
		t.Fatal(err)
	}
	if gotCount != 2 {
		t.Fatalf("countUnreadMail = %d, want 2", gotCount)
	}

	// When no unread message looks like a parent line, personID is not resolved.
	srvPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: []awid.InboxMessage{agentMsg}})
	}))
	defer srvPlain.Close()
	rawPlain, err := awid.New(srvPlain.URL)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	gotPlain, err := countUnreadMail(context.Background(), &aweb.Client{Client: rawPlain}, func() string {
		called = true
		return personID
	})
	if err != nil || gotPlain != 1 || called {
		t.Fatalf("plain countUnreadMail = (%d, %v, called=%v); want (1, nil, called=false)", gotPlain, err, called)
	}
}

func TestOpeningMailSendParentFirstAndFailureRecovery(t *testing.T) {
	const childConvID = "22222222-3333-4444-8555-666666666666"

	t.Run("sends parent line first then message and returns message ID", func(t *testing.T) {
		var sent []*awid.SendMessageRequest
		sendReq := func(r *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
			cp := *r
			sent = append(sent, &cp)
			if len(sent) == 1 {
				return &awid.SendMessageResponse{ConversationID: childConvID, MessageID: "msg-parent"}, nil
			}
			return &awid.SendMessageResponse{ConversationID: childConvID, MessageID: "msg-body"}, nil
		}
		req := &awid.SendMessageRequest{
			Subject:         "Child thread",
			Body:            "Hello world",
			ToAlias:         "joan",
			NewConversation: true,
			ConversationID:  childConvID,
		}
		resp, err := sendMailWithParent(sendReq, req, "alias", "joan", "Child thread", testParentUUID1, false, false, false)
		if err != nil {
			t.Fatalf("sendMailWithParent failed: %v", err)
		}
		if len(sent) != 2 {
			t.Fatalf("sent %d requests, want 2", len(sent))
		}
		if sent[0].Body != "parent: "+testParentUUID1 || sent[0].Subject != "Child thread" || !sent[0].NewConversation {
			t.Fatalf("first send = %+v, want opening parent line with subject", sent[0])
		}
		if sent[1].Body != "Hello world" || sent[1].ConversationID != childConvID || sent[1].NewConversation {
			t.Fatalf("second send = %+v, want message in conversation %s", sent[1], childConvID)
		}
		if resp.ConversationID != childConvID || resp.MessageID != "msg-body" {
			t.Fatalf("resp = %+v, want conversation=%s message_id=msg-body", resp, childConvID)
		}
	})

	t.Run("second send failure names conversation ID and recovery instructions", func(t *testing.T) {
		calls := 0
		sendReq := func(r *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
			calls++
			if calls == 1 {
				return &awid.SendMessageResponse{ConversationID: childConvID, MessageID: "msg-parent"}, nil
			}
			return nil, context.DeadlineExceeded
		}
		req := &awid.SendMessageRequest{
			Subject:         "Child thread",
			Body:            "Hello world",
			ToAlias:         "joan",
			NewConversation: true,
			ConversationID:  childConvID,
		}
		_, err := sendMailWithParent(sendReq, req, "alias", "joan", "Child thread", testParentUUID1, false, false, false)
		if err == nil {
			t.Fatalf("expected error when second send fails")
		}
		msg := err.Error()
		for _, want := range []string{
			childConvID,
			"exists with its parent and no message",
			"--conversation-id " + childConvID,
			"do not run the opening command again",
		} {
			if !strings.Contains(msg, want) {
				t.Fatalf("error = %q, missing %q", msg, want)
			}
		}
	})

	t.Run("existing conversation and --parent none keep unchanged order", func(t *testing.T) {
		var sent []*awid.SendMessageRequest
		sendReq := func(r *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
			cp := *r
			sent = append(sent, &cp)
			return &awid.SendMessageResponse{ConversationID: childConvID, MessageID: "m"}, nil
		}
		req := &awid.SendMessageRequest{
			ConversationID: childConvID,
			Body:           "Follow up",
		}
		if _, err := sendMailWithParent(sendReq, req, "conversation", childConvID, "", testParentUUID2, false, false, false); err != nil {
			t.Fatalf("existing conversation failed: %v", err)
		}
		if len(sent) != 2 || sent[0].Body != "Follow up" || sent[1].Body != "parent: "+testParentUUID2 {
			t.Fatalf("existing conversation sent = %+v", sent)
		}

		sent = nil
		reqNone := &awid.SendMessageRequest{
			Subject:         "Top",
			Body:            "Opening",
			ToAlias:         "joan",
			NewConversation: true,
			ConversationID:  childConvID,
		}
		if _, err := sendMailWithParent(sendReq, reqNone, "alias", "joan", "Top", "none", false, false, false); err != nil {
			t.Fatalf("--parent none failed: %v", err)
		}
		if len(sent) != 2 || sent[0].Body != "Opening" || sent[1].Body != "parent: none" {
			t.Fatalf("--parent none sent = %+v", sent)
		}
	})
}

func TestAdjustVisibleThreadSummariesParentFirstUnreadCount(t *testing.T) {
	const convID = "44444444-5555-4666-8777-888888888888"
	personID := "did:aw:person"
	agentID := "did:aw:agent"
	parentMsg := awid.InboxMessage{
		MessageID:          "m-parent",
		ConversationID:     convID,
		FromStableID:       agentID,
		ToStableID:         personID,
		Body:               "parent: " + testParentUUID1,
		CreatedAt:          "2026-12-19T08:00:00Z",
		VerificationStatus: awid.Verified,
	}
	visibleMsg := awid.InboxMessage{
		MessageID:          "m-body",
		ConversationID:     convID,
		FromStableID:       agentID,
		ToStableID:         personID,
		Body:               "Work starts.",
		CreatedAt:          "2026-12-19T08:00:01Z",
		VerificationStatus: awid.Verified,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: []awid.InboxMessage{parentMsg, visibleMsg}})
	}))
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: personID}}
	c.Client.SetStableID(personID)
	resp := &awid.ConversationsResponse{
		Conversations: []awid.ConversationItem{{
			ConversationID:     convID,
			LastMessagePreview: "Work starts.",
			UnreadCount:        2,
		}},
	}
	adjustVisibleThreadSummaries(context.Background(), c, resp)
	got := resp.Conversations[0]
	if got.UnreadCount != 1 || got.LastMessagePreview != "Work starts." {
		t.Fatalf("adjusted summary = (unread=%d, preview=%q), want (1, %q)", got.UnreadCount, got.LastMessagePreview, "Work starts.")
	}
}

func TestOpeningMailAskParentFirstAndFailureRecovery(t *testing.T) {
	const childConvID = "33333333-4444-4555-8666-777777777777"

	t.Run("ask sends parent line first then question and returns question message ID", func(t *testing.T) {
		var bodies []string
		var subjects []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/messages" && r.Method == http.MethodPost {
				var req map[string]any
				_ = json.NewDecoder(r.Body).Decode(&req)
				bodies = append(bodies, req["body"].(string))
				subjects = append(subjects, req["subject"].(string))
				msgID := "ask-parent-id"
				if len(bodies) == 2 {
					msgID = "ask-question-id"
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(awid.SendMessageResponse{ConversationID: childConvID, MessageID: msgID})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: []awid.InboxMessage{}})
		}))
		defer srv.Close()
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := awid.NewWithIdentity(srv.URL, priv, awid.ComputeDIDKey(pub))
		if err != nil {
			t.Fatal(err)
		}
		raw.SetStableID("did:aw:agent")
		raw.SetRequireRecipientBindingForDirectAddresses(false)
		toPub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		c := messaging{Client: &aweb.Client{Client: raw}}
		req := &awid.SendMessageRequest{
			ConversationID:  childConvID,
			NewConversation: true,
			Subject:         "Approve?",
			Body:            "Proceed?\n\n1. Yes\n2. No\n",
			ToStableID:      "did:aw:person",
			ToDID:           awid.ComputeDIDKey(toPub),
			ThreadAct:       &awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes", "No"}},
		}
		ans, err := sendThreadActWithParent(context.Background(), c, req, testParentUUID1)
		if err != nil {
			t.Fatalf("sendThreadActWithParent failed: %v", err)
		}
		if len(bodies) != 2 || bodies[0] != "parent: "+testParentUUID1 || !strings.HasPrefix(bodies[1], "Proceed?") {
			t.Fatalf("bodies = %q, want parent line first then question", bodies)
		}
		if subjects[0] != "Approve?" {
			t.Fatalf("opening subject = %q, want Approve?", subjects[0])
		}
		if ans.ConversationID != childConvID || ans.MessageID != "ask-question-id" {
			t.Fatalf("answer = %+v, want conv=%s msg=ask-question-id", ans, childConvID)
		}
	})

	t.Run("ask second send failure names conversation ID and recovery instructions", func(t *testing.T) {
		posts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/messages" && r.Method == http.MethodPost {
				posts++
				if posts == 1 {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(awid.SendMessageResponse{ConversationID: childConvID, MessageID: "ask-parent-id"})
					return
				}
				http.Error(w, "service down", http.StatusServiceUnavailable)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		raw, err := awid.New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		c := messaging{Client: &aweb.Client{Client: raw}}
		req := &awid.SendMessageRequest{
			ConversationID:  childConvID,
			NewConversation: true,
			Subject:         "Approve?",
			Body:            "Proceed?",
			ToStableID:      "did:aw:person",
			ThreadAct:       &awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes", "No"}},
		}
		_, err = sendThreadActWithParent(context.Background(), c, req, testParentUUID1)
		if err == nil {
			t.Fatalf("expected error when question send fails")
		}
		msg := err.Error()
		for _, want := range []string{
			childConvID,
			"exists with its parent and no message",
			"--conversation-id " + childConvID,
			"do not run the opening command again",
		} {
			if !strings.Contains(msg, want) {
				t.Fatalf("error = %q, missing %q", msg, want)
			}
		}
	})
}
