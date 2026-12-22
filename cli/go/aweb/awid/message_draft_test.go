package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	draftConversation = "0b7a6f0e-3c0b-4c8e-9a53-0d2f4c1e8a10"
	draftMessage      = "5e1c2d3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
	draftAnswered     = "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c"
)

func TestIsUUID(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		draftMessage:                           true,
		strings.ToUpper(draftMessage):          true,
		"":                                     false,
		"m-1":                                  false,
		draftMessage + "0":                     false,
		"5e1c2d3f4a5b4c6d8e7f9a0b1c2d3e4f0000": false,
		"5e1c2d3f-4a5b-4c6d-8e7f-9a0b1c2d3e4g": false,
		"5e1c2d3f_4a5b_4c6d_8e7f_9a0b1c2d3e4f": false,
	} {
		if got := IsUUID(value); got != want {
			t.Errorf("IsUUID(%q) = %t, want %t", value, got, want)
		}
	}
}

func TestParseMessageDraftEvent(t *testing.T) {
	t.Parallel()
	data := `{"type":"message_draft","conversation_id":"` + draftConversation + `","message_id":"` + draftMessage +
		`","in_reply_to":"` + draftAnswered + `","seq":3,"kind":"text","text":"So far","final":true,"from_did":"did:key:z6MkA","from_stable_id":null}`
	ev, ok, err := parseAgentEvent("message_draft", data)
	if err != nil || !ok {
		t.Fatalf("parse: ok=%t err=%v", ok, err)
	}
	if ev.Type != AgentEventMessageDraft || ev.ConversationID != draftConversation || ev.MessageID != draftMessage ||
		ev.InReplyTo != draftAnswered || ev.Seq != 3 || ev.Kind != "text" || ev.Text != "So far" || !ev.Final ||
		ev.FromDID != "did:key:z6MkA" || ev.FromStableID != "" {
		t.Fatalf("event: %+v", ev)
	}
	if string(ev.Raw) != data {
		t.Fatalf("raw is not the server's event: %s", ev.Raw)
	}
	if _, _, err := parseAgentEvent("message_draft", `{"seq":"three"}`); err == nil {
		t.Fatal("a draft whose seq is not a number was accepted")
	}
}

func TestSendMessageDraftPostsTheDraftToItsConversation(t *testing.T) {
	t.Parallel()
	var path string
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		path = r.Method + " " + r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	t.Cleanup(server.Close)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	err = c.SendMessageDraft(context.Background(), MessageDraft{
		ConversationID: draftConversation, MessageID: draftMessage, InReplyTo: draftAnswered, Seq: 2, Text: "So far",
	})
	if err != nil {
		t.Fatal(err)
	}
	if path != "POST /v1/messages/conversations/"+draftConversation+"/draft" {
		t.Fatalf("request: %s", path)
	}
	want := map[string]any{
		"message_id": draftMessage, "in_reply_to": draftAnswered, "seq": float64(2),
		"kind": "text", "text": "So far", "final": false,
	}
	if len(body) != len(want) {
		t.Fatalf("body: %v", body)
	}
	for key, value := range want {
		if body[key] != value {
			t.Fatalf("body[%s] = %v, want %v (%v)", key, body[key], value, body)
		}
	}
}

func TestSendMessageDraftRefusesAMalformedDraftBeforeAnyRequest(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		t.Errorf("a malformed draft reached the server: %s", r.URL.Path)
	}))
	t.Cleanup(server.Close)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	valid := MessageDraft{ConversationID: draftConversation, MessageID: draftMessage, InReplyTo: draftAnswered, Seq: 1, Text: "x"}
	for name, change := range map[string]func(*MessageDraft){
		"conversation": func(d *MessageDraft) { d.ConversationID = "c-1" },
		"message":      func(d *MessageDraft) { d.MessageID = "" },
		"answered":     func(d *MessageDraft) { d.InReplyTo = "" },
		"seq":          func(d *MessageDraft) { d.Seq = 0 },
		"kind":         func(d *MessageDraft) { d.Kind = "tool" },
		"text":         func(d *MessageDraft) { d.Text = strings.Repeat("x", MaxMessageDraftTextBytes+1) },
	} {
		draft := valid
		change(&draft)
		if err := c.SendMessageDraft(context.Background(), draft); err == nil {
			t.Errorf("%s: a malformed draft was sent", name)
		}
	}
}

// Each kind that the server takes is sent as it is: the kind and the text on
// the wire are the draft's.
func TestSendMessageDraftSendsEveryKindTheServerTakes(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	t.Cleanup(server.Close)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	sent := []MessageDraft{
		{Kind: "received"},
		{Kind: "thinking_started"},
		{Kind: "model_thinking", Text: "The question is about the plan."},
		{Kind: "step", Text: "Read the plan"},
		{Kind: "step"},
		{Kind: "thinking", Text: "I read the plan."},
		{Kind: "text", Text: "So far", Final: true},
	}
	for i, d := range sent {
		d.ConversationID, d.MessageID, d.InReplyTo, d.Seq = draftConversation, draftMessage, draftAnswered, i+1
		if err := c.SendMessageDraft(context.Background(), d); err != nil {
			t.Fatalf("%s %q: %v", d.Kind, d.Text, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != len(sent) {
		t.Fatalf("%d drafts reached the server, want %d", len(bodies), len(sent))
	}
	for i, d := range sent {
		if b := bodies[i]; b["kind"] != d.Kind || b["text"] != d.Text || b["final"] != d.Final || b["seq"] != float64(i+1) {
			t.Errorf("draft %d: sent %v, want kind %s, text %q, final %v", i+1, b, d.Kind, d.Text, d.Final)
		}
	}
}

// A reader knows what a draft is from its kind alone, so the kinds are a
// closed list, and a mark carries nothing but its kind.
func TestADraftsKindSaysWhatItIsAndAMarkHasNoText(t *testing.T) {
	t.Parallel()
	draft := func(kind, text string, final bool) MessageDraft {
		return MessageDraft{ConversationID: draftConversation, MessageID: draftMessage, InReplyTo: draftAnswered, Seq: 1, Kind: kind, Text: text, Final: final}
	}
	for _, kind := range []string{"text", "thinking", "model_thinking"} {
		for _, d := range []MessageDraft{draft(kind, "so far", false), draft(kind, "", true)} {
			if err := d.Validate(); err != nil {
				t.Errorf("%s (final %v): %v", kind, d.Final, err)
			}
		}
		if IsMessageDraftMark(kind) {
			t.Errorf("%s is not a mark", kind)
		}
	}
	for _, kind := range []string{"received", "thinking_started"} {
		if !IsMessageDraftMark(kind) {
			t.Errorf("%s is a mark", kind)
		}
		mark := draft(kind, "", false)
		if err := mark.Validate(); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		for name, d := range map[string]MessageDraft{"with text": draft(kind, "x", false), "final": draft(kind, "", true)} {
			if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "is a mark") {
				t.Errorf("a %s draft %s was accepted: %v", kind, name, err)
			}
		}
	}
	unset := draft("", "x", false)
	if err := unset.Validate(); err != nil || unset.Kind != "text" {
		t.Errorf("a draft with no kind is a text draft: %q, %v", unset.Kind, err)
	}
}

// A step is a status that a reader shows as it is, beside the mail so far:
// one short line of plain text, or nothing, and never the last draft.
func TestAStepDraftIsOneShortLineOrEmptyAndNeverFinal(t *testing.T) {
	t.Parallel()
	draft := func(text string, final bool) MessageDraft {
		return MessageDraft{ConversationID: draftConversation, MessageID: draftMessage, InReplyTo: draftAnswered, Seq: 2, Kind: "step", Text: text, Final: final}
	}
	if IsMessageDraftMark("step") {
		t.Error("a step is not a mark: it may have text")
	}
	longest := strings.Repeat("é", MaxMessageDraftStepChars)
	for name, text := range map[string]string{"a description": "List agents and their status", "no text": "", "the longest": longest} {
		d := draft(text, false)
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, d := range map[string]MessageDraft{
		"final":                 draft("List agents", true),
		"final with no text":    draft("", true),
		"too long":              draft(longest+"é", false),
		"a line break":          draft("List agents\nand more", false),
		"a carriage return":     draft("List agents\r", false),
		"a tab":                 draft("List\tagents", false),
		"an escape":             draft("List \x1b[31magents", false),
		"a line separator":      draft("List\u2028agents", false),
		"a paragraph separator": draft("List\u2029agents", false),
		"a C1 control":          draft("List\u0085agents", false),
	} {
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "step draft") {
			t.Errorf("a step draft with %s was accepted: %v", name, err)
		}
	}
}

// The mail that replaces its live drafts is sent, and signed, under the
// message ID that the drafts carried.
func TestSendMessageSignsAndSendsTheChosenMessageID(t *testing.T) {
	t.Parallel()
	var sent SendMessageRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(SendMessageResponse{MessageID: sent.MessageID, ConversationID: sent.ConversationID, Status: "delivered"})
	}))
	t.Cleanup(server.Close)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	c, err := NewWithIdentity(server.URL, priv, did)
	if err != nil {
		t.Fatal(err)
	}
	c.SetAddress("myco/agent")

	if _, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAlias: "bob", Body: "The answer.", MessageID: "not-a-uuid"}); err == nil {
		t.Fatal("a chosen message ID that is not a UUID was sent")
	}
	if sent.Body != "" {
		t.Fatalf("the refused mail reached the server: %+v", sent)
	}

	resp, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAlias: "bob", Body: "The answer.", MessageID: draftMessage})
	if err != nil {
		t.Fatal(err)
	}
	if resp.MessageID != draftMessage || sent.MessageID != draftMessage {
		t.Fatalf("message ID: sent %q, answered %q, want %q", sent.MessageID, resp.MessageID, draftMessage)
	}
	var signed map[string]any
	if err := json.Unmarshal([]byte(sent.SignedPayload), &signed); err != nil {
		t.Fatalf("signed payload: %v", err)
	}
	if signed["message_id"] != draftMessage {
		t.Fatalf("the signature is over message ID %v, not the chosen one", signed["message_id"])
	}

	// With no chosen ID the signer makes one, as before.
	if _, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAlias: "bob", Body: "Another."}); err != nil {
		t.Fatal(err)
	}
	if !IsUUID(sent.MessageID) || sent.MessageID == draftMessage {
		t.Fatalf("the signer's own message ID: %q", sent.MessageID)
	}
}
