package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

const (
	localConversation = "0b7a6f0e-3c0b-4c8e-9a53-0d2f4c1e8a10"
	localMessage      = "5d1c2b3a-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	localInReplyTo    = "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c"
)

func localEvent(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal(line, &event); err != nil {
		t.Fatalf("line %q: %v", line, err)
	}
	return event
}

// A local draft is the event that the author's server would publish: the
// same fields, and no other.
func TestALocalDraftIsTheServersEvent(t *testing.T) {
	t.Parallel()
	did := didOf(newKey(t))
	draft := awid.MessageDraft{ConversationID: localConversation, MessageID: localMessage, InReplyTo: localInReplyTo, Seq: 3, Text: "The <whole> text & so far", Final: true}

	line, err := localDraftAuthor{DID: did, StableID: "did:aw:alice"}.line(draft)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"type": "message_draft", "conversation_id": localConversation, "message_id": localMessage,
		"in_reply_to": localInReplyTo, "seq": float64(3), "kind": "text", "text": "The <whole> text & so far",
		"final": true, "from_did": did, "from_stable_id": "did:aw:alice",
	}
	if got := localEvent(t, line); !reflect.DeepEqual(got, want) {
		t.Fatalf("event %v, want %v", got, want)
	}
	if strings.ContainsAny(string(line), "\n") {
		t.Fatalf("the event is not one line: %q", line)
	}

	// An author with no stable ID has a null one, as on the server.
	line, err = localDraftAuthor{DID: did}.line(draft)
	if err != nil {
		t.Fatal(err)
	}
	if got, has := localEvent(t, line)["from_stable_id"]; !has || got != nil {
		t.Fatalf("from_stable_id %v (present %t), want null", got, has)
	}

	// What the server would refuse is refused here.
	draft.Seq = 0
	if _, err := (localDraftAuthor{DID: did}).line(draft); err == nil {
		t.Fatal("a draft with seq 0 was taken")
	}
}

// The stream prints a local line only when it is a whole draft, and it
// prints the draft's fields only.
func TestTheStreamRefusesALocalLineThatIsNotAWholeDraft(t *testing.T) {
	t.Parallel()
	did := didOf(newKey(t))
	good := map[string]any{
		"type": "message_draft", "conversation_id": localConversation, "message_id": localMessage,
		"in_reply_to": localInReplyTo, "seq": 1, "kind": "thinking", "text": "I read the file",
		"final": false, "from_did": did, "from_stable_id": nil,
	}
	with := func(key string, value any) []byte {
		changed := map[string]any{}
		for k, v := range good {
			changed[k] = v
		}
		if value == nil && key != "from_stable_id" {
			delete(changed, key)
		} else {
			changed[key] = value
		}
		line, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		return line
	}

	line, err := checkedLocalDraft(with("from_stable_id", "did:aw:alice"))
	if err != nil {
		t.Fatal(err)
	}
	want := localEvent(t, with("from_stable_id", "did:aw:alice"))
	if got := localEvent(t, line); !reflect.DeepEqual(got, want) {
		t.Fatalf("event %v, want %v", got, want)
	}
	if _, err := checkedLocalDraft(with("from_stable_id", nil)); err != nil {
		t.Fatal(err)
	}

	for name, raw := range map[string][]byte{
		"not JSON":                       []byte("draft"),
		"a field of its own":             with("from_alias", "alice"),
		"another type":                   with("type", "actionable_mail"),
		"no type":                        with("type", nil),
		"a conversation that is no UUID": with("conversation_id", "thread-1"),
		"a message that is no UUID":      with("message_id", "m-1"),
		"no in_reply_to":                 with("in_reply_to", nil),
		"seq 0":                          with("seq", 0),
		"no kind":                        with("kind", nil),
		"another kind":                   with("kind", "mail"),
		"a text over the limit":          with("text", strings.Repeat("a", awid.MaxMessageDraftTextBytes+1)),
		"no author":                      with("from_did", nil),
		"an author that is no key":       with("from_did", "did:aw:alice"),
		"a stable ID that is none":       with("from_stable_id", "alice"),
		"two values":                     append(with("seq", 1), []byte(` {"seq":2}`)...),
	} {
		if line, err := checkedLocalDraft(raw); err == nil {
			t.Errorf("%s was taken: %s", name, line)
		}
	}
}
