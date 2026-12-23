package awid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The list says when a thread's newest quiet line came and whether its agent
// works, also for a reader that does not ask for the lines, and none of it is
// in the row's JSON.
func TestConversationListNotesTheNewestThreadLine(t *testing.T) {
	line := func(conversation, id, body, at string) map[string]any {
		typed, ok := ThreadLineOfBody(body)
		if !ok {
			t.Fatalf("no line: %q", body)
		}
		return map[string]any{
			"message_id": id, "conversation_id": conversation, "from_did": "did:key:z6MkAgent", "body": body, "created_at": at,
			"signed_payload": CanonicalJSON(&MessageEnvelope{
				Type: "mail", MessageID: id, ConversationID: conversation, FromDID: "did:key:z6MkAgent", Body: body, ThreadLine: &typed,
			}),
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"quiet_lines_excluded": true, "conversations": []any{
			map[string]any{"conversation_type": "mail", "conversation_id": "works", "thread_lines": []any{
				line("works", "m1", "state: idle", "2026-12-21T10:00:00Z"), line("works", "m2", "state: working", "2026-12-21T10:01:00Z"),
			}},
			map[string]any{"conversation_type": "mail", "conversation_id": "idle", "thread_lines": []any{
				line("idle", "m3", "state: idle", "2026-12-21T10:02:00Z"), line("idle", "m4", "title: The count", "2026-12-21T10:03:00Z"),
			}},
			map[string]any{"conversation_type": "mail", "conversation_id": "none"},
		}})
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	page, err := client.ListConversationsWithParams(context.Background(), ConversationListParams{})
	if err != nil || len(page.Conversations) != 3 {
		t.Fatalf("the list: %v %v", page, err)
	}
	for i, want := range []struct {
		at      string
		working bool
	}{{"2026-12-21T10:01:00Z", true}, {"2026-12-21T10:03:00Z", false}, {"", false}} {
		row := page.Conversations[i]
		if row.NewestLineAt != want.at || row.Working != want.working {
			t.Errorf("%s: the newest line at %q, working %v; want %+v", row.ConversationID, row.NewestLineAt, row.Working, want)
		}
		if row.ThreadLines != nil {
			t.Errorf("%s: the row keeps lines that nobody asked for", row.ConversationID)
		}
	}
	raw, _ := json.Marshal(page.Conversations[0])
	for _, name := range []string{"NewestLineAt", "newest_line_at", "Working", "working", "thread_lines"} {
		if strings.Contains(string(raw), `"`+name+`"`) {
			t.Errorf("the row's JSON has %s: %s", name, raw)
		}
	}
}
