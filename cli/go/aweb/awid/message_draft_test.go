package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
