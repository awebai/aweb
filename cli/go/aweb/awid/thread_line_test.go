package awid

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestThreadLineVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../docs/vectors/thread-line-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	type party struct {
		DID      string `json:"did"`
		StableID string `json:"stable_id"`
	}
	var vectors struct {
		Agent    party `json:"agent"`
		Person   party `json:"person"`
		Messages []struct {
			Name           string      `json:"name"`
			From           string      `json:"from"`
			MessageID      string      `json:"message_id"`
			ConversationID string      `json:"conversation_id"`
			Body           string      `json:"body"`
			SignedPayload  string      `json:"signed_payload"`
			Signature      string      `json:"signature"`
			Line           *ThreadLine `json:"line"`
			Agrees         bool        `json:"agrees_with_body"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, v := range vectors.Messages {
		sender := vectors.Agent
		if v.From == "person" {
			sender = vectors.Person
		}
		if status, err := VerifySignedPayload(v.SignedPayload, v.Signature, sender.DID, sender.DID); err != nil || status != Verified {
			t.Errorf("%s: %s, %v", v.Name, status, err)
		}
		message := InboxMessage{MessageID: v.MessageID, ConversationID: v.ConversationID, FromDID: sender.DID, FromStableID: sender.StableID, SignedPayload: v.SignedPayload}
		got := message.ThreadLine()
		if message.ThreadAct() != nil {
			t.Errorf("%s: read as an act", v.Name)
		}
		if v.Line == nil {
			if got != nil {
				t.Errorf("%s: read as %+v, want no line", v.Name, got.ThreadLine)
			}
			continue
		}
		lines++
		if got == nil || !reflect.DeepEqual(got.ThreadLine, *v.Line) || got.FromStableID != sender.StableID {
			t.Errorf("%s: read as %+v, want %+v", v.Name, got, v.Line)
			continue
		}
		if agrees := got.AgreesWithBody(v.Body); agrees != v.Agrees {
			t.Errorf("%s: agrees with its body %v, want %v", v.Name, agrees, v.Agrees)
		}
		// What is signed is what this client would sign.
		var env MessageEnvelope
		if err := json.Unmarshal([]byte(v.SignedPayload), &env); err != nil {
			t.Fatal(err)
		}
		env.ThreadLine = v.Line
		if payload := CanonicalJSON(&env); payload != v.SignedPayload {
			t.Errorf("%s: this client signs\n%s\nwant\n%s", v.Name, payload, v.SignedPayload)
		}
		if v.Agrees && !got.AgreesWithBody(got.BodyLine()) {
			t.Errorf("%s: its own body line does not say it", v.Name)
		}
	}
	if lines == 0 {
		t.Fatal("no lines")
	}
}
