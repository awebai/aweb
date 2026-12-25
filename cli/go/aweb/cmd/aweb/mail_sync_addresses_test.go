package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// listedByClient reads the threads from a service with the command's own
// client, whatever its read of the list is, and their mails from mails.
type listedByClient struct {
	messaging
	mails *syncReaderFake
}

func (r listedByClient) Message(ctx context.Context, messageID string) (*awid.InboxResponse, error) {
	return r.mails.Message(ctx, messageID)
}

func (r listedByClient) MailConversationWithParams(ctx context.Context, p awid.MailConversationParams) (*awid.InboxResponse, error) {
	return r.mails.MailConversationWithParams(ctx, p)
}

// The thread line has an address only for a participant with a permanent ID
// (docs/mail-and-chat.md), though the service's row gives one for each: in a
// thread whose mails the sync reads, and in one that it only names.
func TestMailSyncThreadLineGivesNoAddressForAMemberWithoutOne(t *testing.T) {
	row := func(conversationID, firstMessageID string, minute int) map[string]any {
		member := func(alias, did string) map[string]any {
			return map[string]any{"participant_ref": map[string]any{"kind": "native", "did": did}, "alias": alias, "address": "acme.com/" + alias}
		}
		return map[string]any{
			"conversation_type": "mail", "conversation_id": conversationID, "first_message_id": firstMessageID, "last_message_at": syncTestTime(minute),
			"participants": []string{"sam", "yara"}, "participant_dids": []string{"did:aw:sam", "did:key:yara"},
			"participant_addresses": []string{"acme.com/sam", "acme.com/yara"},
			"participant_details":   []any{member("sam", "did:aw:sam"), member("yara", "did:key:yara")},
		}
	}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"conversations": []any{row("c-new", "m-new", 50), row("c-old", "m-old", 1)}})
	}))
	defer service.Close()
	client, err := awid.New(service.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, out, _ := testSync()
	s.newest = syncTime(syncTestTime(50))
	mails := &syncReaderFake{mails: []awid.InboxMessage{syncMailAt("m-old", "c-old", 1, awid.Verified), syncMailAt("m-new", "c-new", 50, awid.Verified)}}
	if err := s.catchUp(t.Context(), listedByClient{messaging{Client: &aweb.Client{Client: client}}, mails}); err != nil {
		t.Fatal(err)
	}
	lines := syncLinesOf(t, out)
	if got, want := shape(lines), []string{"thread c-new", "mail m-new", "thread c-old", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("lines %v, want %v", got, want)
	}
	for _, line := range lines {
		if line["type"] != "thread" {
			continue
		}
		thread := line["thread"].(map[string]any)
		if addresses, _ := json.Marshal(thread["participant_addresses"]); string(addresses) != `["acme.com/sam"]` {
			t.Errorf("%s: participant_addresses %s", thread["conversation_id"], addresses)
		}
		for i, want := range []any{"acme.com/sam", nil} {
			member := thread["participant_details"].([]any)[i].(map[string]any)
			if address, given := member["address"]; address != want || given != (want != nil) {
				t.Errorf("%s: %v has the address %v", thread["conversation_id"], member["alias"], address)
			}
		}
	}
}
