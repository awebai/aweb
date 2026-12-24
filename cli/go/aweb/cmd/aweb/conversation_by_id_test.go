package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The read of one conversation by ID gives the list's item to a participant,
// and the same 404 conversation_not_found for an unknown ID and for one the
// caller is no participant of (aweb-aegq.4.11.2).
func TestGetConversationIsTheListItem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newTeamWorld(t, ctx)
	_, _, alice := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	_, _, carol := member(t, ctx, w, "carol")
	answer, err := alice.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "bob", Subject: "By ID", Body: "One read"})
	if err != nil {
		t.Fatal(err)
	}
	sent := answer.ConversationID

	listed, err := bob.ListConversationsWithParams(ctx, awid.ConversationListParams{ConversationType: "mail", Limit: 100, StateEvidence: true})
	if err != nil {
		t.Fatal(err)
	}
	var want *awid.ConversationItem
	for i := range listed.Conversations {
		if listed.Conversations[i].ConversationID == sent {
			want = &listed.Conversations[i]
		}
	}
	if want == nil {
		t.Fatalf("conversation %s is not listed for its recipient", sent)
	}
	got, err := bob.GetConversation(ctx, sent, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("by ID:\n%+v\nlisted:\n%+v", *got, *want)
	}

	var answers []string
	for _, read := range []struct{ who, id string }{{"carol", sent}, {"bob", newMessageID(t)}} {
		client := carol
		if read.who == "bob" {
			client = bob
		}
		_, err := client.GetConversation(ctx, read.id, false)
		if err == nil {
			t.Fatalf("%s read %s", read.who, read.id)
		}
		var api *awid.APIError
		if !errors.As(err, &api) || api.StatusCode != 404 {
			t.Fatalf("%s reading %s: %v; want 404", read.who, read.id, err)
		}
		answers = append(answers, api.Body)
	}
	if answers[0] != answers[1] || !strings.Contains(answers[0], "conversation_not_found") {
		t.Fatalf("not yours %q, unknown %q: want the same conversation_not_found", answers[0], answers[1])
	}
}
