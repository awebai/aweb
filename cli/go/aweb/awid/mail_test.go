package awid

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestInboxSendsCursorAndPreservesPaginationMetadata(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages/inbox" {
			t.Fatalf("path=%q", r.URL.Path)
		}
		if got := r.URL.Query().Get("cursor"); got != "page-two" {
			t.Fatalf("cursor=%q", got)
		}
		_ = json.NewEncoder(w).Encode(InboxResponse{
			Messages:   []InboxMessage{{MessageID: "message-2"}},
			HasMore:    true,
			NextCursor: "page-three",
		})
	}))
	defer server.Close()

	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	page, err := client.Inbox(context.Background(), InboxParams{Limit: 1, Cursor: "page-two"})
	if err != nil {
		t.Fatal(err)
	}
	if !page.HasMore || page.NextCursor != "page-three" || len(page.Messages) != 1 {
		t.Fatalf("page=%+v", page)
	}
}

func TestMessageUsesParticipantVisibleExactRoute(t *testing.T) {
	t.Parallel()
	messageID := "11111111-1111-4111-8111-111111111111"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages/"+messageID {
			t.Fatalf("path=%q", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(InboxMessage{MessageID: messageID, Body: "sent mail"})
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Message(context.Background(), messageID)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Messages) != 1 || response.Messages[0].Body != "sent mail" {
		t.Fatalf("response=%+v", response)
	}
}

func TestMessageFallsBackToRecipientInboxOnOlderServer(t *testing.T) {
	t.Parallel()
	messageID := "22222222-2222-4222-8222-222222222222"
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Path {
		case "/v1/messages/" + messageID:
			http.Error(w, `{"detail":"Not Found"}`, http.StatusNotFound)
		case "/v1/messages/inbox":
			if got := r.URL.Query().Get("message_id"); got != messageID {
				t.Fatalf("message_id=%q", got)
			}
			_ = json.NewEncoder(w).Encode(InboxResponse{Messages: []InboxMessage{{MessageID: messageID}}})
		default:
			t.Fatalf("path=%q", r.URL.Path)
		}
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Message(context.Background(), messageID)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || len(response.Messages) != 1 {
		t.Fatalf("requests=%d response=%+v", requests, response)
	}
}

func TestMessagePreservesParticipantFilteredNotFound(t *testing.T) {
	t.Parallel()
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, `{"detail":"Message not found"}`, http.StatusNotFound)
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Message(context.Background(), "33333333-3333-4333-8333-333333333333")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("error=%v, want API 404", err)
	}
	if requests != 1 {
		t.Fatalf("requests=%d, want no recipient-inbox fallback", requests)
	}
}

func TestMailConversationTargetPrefersAddressForE2EE(t *testing.T) {
	t.Parallel()

	client := &Client{
		stableID: "did:aw:self",
		did:      "did:key:self",
		address:  "alpha.test.local/alice",
	}
	item := ConversationItem{
		ConversationID:       "conv-1",
		ParticipantDIDs:      []string{"did:aw:self", "did:aw:other"},
		ParticipantAddresses: []string{"alpha.test.local/alice", "beta.test.local/bob"},
	}

	item.showAddresses()

	legacy := client.mailConversationItemTarget(item, false)
	if legacy.kind != "did" || legacy.value != "did:aw:other" {
		t.Fatalf("legacy target=(%q,%q), want did/did:aw:other", legacy.kind, legacy.value)
	}

	encrypted := client.mailConversationItemTarget(item, true)
	if encrypted.kind != "address" || encrypted.value != "beta.test.local/bob" {
		t.Fatalf("encrypted target=(%q,%q), want address/beta.test.local/bob", encrypted.kind, encrypted.value)
	}
}

func TestMailConversationTargetUsesLocalDIDForE2EEHistoryLookup(t *testing.T) {
	t.Parallel()

	client := &Client{
		stableID: "did:aw:self",
		did:      "did:key:self",
		address:  "alpha.test.local/alice",
	}
	item := ConversationItem{
		ConversationID:  "conv-1",
		Participants:    []string{"alice", "bob"},
		ParticipantDIDs: []string{"did:aw:self", "did:key:bob"},
	}
	item.showAddresses()

	legacy := client.mailConversationItemTarget(item, false)
	if legacy.kind != "did" || legacy.value != "did:key:bob" {
		t.Fatalf("legacy target=(%q,%q), want did/did:key:bob", legacy.kind, legacy.value)
	}

	encrypted := client.mailConversationItemTarget(item, true)
	if encrypted.kind != "did" || encrypted.value != "did:key:bob" {
		t.Fatalf("encrypted target=(%q,%q), want did/did:key:bob", encrypted.kind, encrypted.value)
	}
}

// A participant without a permanent ID has no address to show, and its label
// still routes a plain answer: from the conversation and from a row of it.
func TestAPlainAnswerIsRoutedByALabelThatIsNotShown(t *testing.T) {
	client := &Client{stableID: "did:aw:self", did: "did:key:self", address: "alpha.test.local/now"}
	then, label := "alpha.test.local/then", "alpha.test.local/bob"
	item := ConversationItem{
		ParticipantDIDs: []string{"did:aw:self", "did:key:bob"}, ParticipantAddresses: []string{then, label},
		ParticipantDetails: []ConversationParticipant{
			{ParticipantRef: &ParticipantRef{DID: "did:aw:self"}, Address: &then},
			{ParticipantRef: &ParticipantRef{DID: "did:key:bob"}, Address: &label},
		},
	}
	item.showAddresses()
	if len(item.ParticipantAddresses) != 1 || item.ParticipantDetails[1].Address != nil {
		t.Errorf("shown: %v, %+v", item.ParticipantAddresses, item.ParticipantDetails[1])
	}
	dids, addresses := OtherConversationParticipants(item.routeDIDs, item.routeAddresses, client.stableID, client.did, client.address)
	if len(dids) != 1 || dids[0] != "did:key:bob" || len(addresses) != 1 || addresses[0] != label {
		t.Errorf("the others: %v at %v, want bob at %s", dids, addresses, label)
	}
	row := InboxMessage{routeFromAddress: label, ToDID: "did:key:self", ToStableID: "did:aw:self", ToAddress: then}
	if target := client.mailInboxTarget([]InboxMessage{row}, false, nil); target.kind != "address" || target.value != label {
		t.Errorf("by a row: %+v, want %s", target, label)
	}
}

func TestMailInboxTargetPrefersAddressForE2EE(t *testing.T) {
	t.Parallel()

	client := &Client{
		stableID: "did:aw:self",
		did:      "did:key:self",
		address:  "alpha.test.local/alice",
	}
	messages := []InboxMessage{{
		ConversationID: "conv-1",
		FromStableID:   "did:aw:self",
		FromDID:        "did:key:self",
		FromAddress:    "alpha.test.local/alice",
		ToStableID:     "did:aw:other",
		ToDID:          "did:key:other",
		ToAddress:      "beta.test.local/bob",
	}}

	legacy := client.mailInboxTarget(messages, false, nil)
	if legacy.kind != "did" || legacy.value != "did:aw:other" {
		t.Fatalf("legacy target=(%q,%q), want did/did:aw:other", legacy.kind, legacy.value)
	}

	encrypted := client.mailInboxTarget(messages, true, nil)
	if encrypted.kind != "address" || encrypted.value != "beta.test.local/bob" {
		t.Fatalf("encrypted target=(%q,%q), want address/beta.test.local/bob", encrypted.kind, encrypted.value)
	}
}

func TestMailInboxTargetPrefersAliasBeforeDIDForE2EE(t *testing.T) {
	t.Parallel()

	client := &Client{
		stableID: "did:aw:self",
		did:      "did:key:self",
		address:  "alpha.test.local/alice",
	}
	messages := []InboxMessage{{
		ConversationID: "conv-1",
		FromAlias:      "alice",
		FromStableID:   "did:aw:self",
		FromDID:        "did:key:self",
		ToAlias:        "bob",
		ToDID:          "did:key:bob",
	}}

	legacy := client.mailInboxTarget(messages, false, nil)
	if legacy.kind != "did" || legacy.value != "did:key:bob" {
		t.Fatalf("legacy target=(%q,%q), want did/did:key:bob", legacy.kind, legacy.value)
	}

	encrypted := client.mailInboxTarget(messages, true, nil)
	if encrypted.kind != "alias" || encrypted.value != "bob" {
		t.Fatalf("encrypted target=(%q,%q), want alias/bob", encrypted.kind, encrypted.value)
	}
}

// A mail into a conversation that names no recipient reads the conversation
// for its recipient once: at AddressMailConversation, when a caller made that
// read ahead of the send, beside another read, and otherwise at the send.
// The service gets the same recipient either way.
func TestAddressMailConversationIsTheSendsOwnFirstRead(t *testing.T) {
	t.Parallel()

	const conversationID = "22222222-2222-4222-8222-222222222241"
	self := newE2EETestLocalIdentity(t)
	remote := newE2EETestLocalIdentity(t)
	var lists atomic.Int32
	var posted SendMessageRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/conversations/" + conversationID:
			lists.Add(1)
			_ = json.NewEncoder(w).Encode(ConversationItem{
				ConversationType: "mail",
				ConversationID:   conversationID,
				Participants:     []string{"self", "remote"},
				ParticipantDIDs:  []string{self.did, remote.did},
			})
		case "/v1/messages":
			posted = SendMessageRequest{}
			if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(SendMessageResponse{MessageID: posted.MessageID, ConversationID: posted.ConversationID, Status: "delivered"})
		default:
			t.Errorf("unexpected path=%s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	c, err := NewWithIdentity(server.URL, self.priv, self.did)
	if err != nil {
		t.Fatal(err)
	}
	c.SetAddress("beta.test.local/self")

	atSend := &SendMessageRequest{ConversationID: conversationID, Body: "reply body"}
	if _, err := c.SendMessageByIdentity(context.Background(), atSend); err != nil {
		t.Fatal(err)
	}
	if atSend.ToDID != "" || lists.Load() != 1 || posted.ToDID != remote.did {
		t.Fatalf("a send that addresses itself: request to_did %q, %d conversation reads, posted to_did %q; want the caller's request untouched, one read, %q", atSend.ToDID, lists.Load(), posted.ToDID, remote.did)
	}
	want := posted

	ahead := &SendMessageRequest{ConversationID: conversationID, Body: "reply body"}
	if err := c.AddressMailConversation(context.Background(), ahead); err != nil {
		t.Fatal(err)
	}
	if ahead.ToDID != remote.did || lists.Load() != 2 {
		t.Fatalf("addressed ahead: to_did %q after %d conversation reads; want %q after one more", ahead.ToDID, lists.Load(), remote.did)
	}
	if _, err := c.SendMessageByIdentity(context.Background(), ahead); err != nil {
		t.Fatal(err)
	}
	if lists.Load() != 2 {
		t.Fatalf("the send read the conversation again: %d reads, want 2", lists.Load())
	}
	if posted.ToDID != want.ToDID || posted.ToAlias != want.ToAlias || posted.ToAddress != want.ToAddress || posted.ToStableID != want.ToStableID || posted.ToAgentID != want.ToAgentID || posted.ConversationID != want.ConversationID {
		t.Fatalf("addressed ahead, the service got %+v; want the recipient of %+v", posted, want)
	}
}

// A conversation that shows no recipient is read once too: the send does not
// ask again what AddressMailConversation already asked.
func TestAddressMailConversationWithNoRecipientIsNotAskedAgain(t *testing.T) {
	t.Parallel()

	const conversationID = "22222222-2222-4222-8222-222222222242"
	self := newE2EETestLocalIdentity(t)
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/conversations/" + conversationID:
			reads.Add(1)
			http.Error(w, `{"detail":{"code":"conversation_not_found"}}`, http.StatusNotFound)
		case "/v1/messages/conversations/" + conversationID:
			reads.Add(1)
			_ = json.NewEncoder(w).Encode(InboxResponse{})
		case "/v1/messages":
			var posted SendMessageRequest
			_ = json.NewDecoder(r.Body).Decode(&posted)
			_ = json.NewEncoder(w).Encode(SendMessageResponse{MessageID: posted.MessageID, ConversationID: posted.ConversationID, Status: "delivered"})
		default:
			t.Errorf("unexpected path=%s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	c, err := NewWithIdentity(server.URL, self.priv, self.did)
	if err != nil {
		t.Fatal(err)
	}
	req := &SendMessageRequest{ConversationID: conversationID, Body: "reply body"}
	if err := c.AddressMailConversation(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	before := reads.Load()
	// Whatever the send then does with a mail that has no recipient, it
	// reads the conversation no second time.
	_, _ = c.SendMessageByIdentity(context.Background(), req)
	if before != 2 || reads.Load() != before {
		t.Fatalf("%d conversation reads at the address, %d after the send; want 2 and no more", before, reads.Load())
	}
}
