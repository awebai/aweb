package awid

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestThreadReadersVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../docs/vectors/thread-readers-v1.json")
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
			Name           string         `json:"name"`
			From           string         `json:"from"`
			MessageID      string         `json:"message_id"`
			ConversationID string         `json:"conversation_id"`
			Body           string         `json:"body"`
			SignedPayload  string         `json:"signed_payload"`
			Signature      string         `json:"signature"`
			Readers        *ThreadReaders `json:"readers"`
			Agrees         bool           `json:"agrees_with_body"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, v := range vectors.Messages {
		sender := vectors.Agent
		if v.From == "person" {
			sender = vectors.Person
		}
		if status, err := VerifySignedPayload(v.SignedPayload, v.Signature, sender.DID, sender.DID); err != nil || status != Verified {
			t.Errorf("%s: %s, %v", v.Name, status, err)
		}
		message := InboxMessage{MessageID: v.MessageID, ConversationID: v.ConversationID, FromDID: sender.DID, FromStableID: sender.StableID, SignedPayload: v.SignedPayload}
		got := message.ThreadReaders()
		if !reflect.DeepEqual(got, v.Readers) {
			t.Errorf("%s: read as %+v, want %+v", v.Name, got, v.Readers)
		}
		if got == nil {
			continue
		}
		read++
		if agrees := got.AgreesWithBody(v.Body); agrees != v.Agrees {
			t.Errorf("%s: agrees with its body %v, want %v", v.Name, agrees, v.Agrees)
		}
		// What is signed is what this client would sign.
		var env MessageEnvelope
		if err := json.Unmarshal([]byte(v.SignedPayload), &env); err != nil {
			t.Fatal(err)
		}
		env.ThreadReaders = v.Readers
		if act := message.ThreadAct(); act != nil {
			env.ThreadAct = &act.ThreadAct
		}
		if line := message.ThreadLine(); line != nil {
			env.ThreadLine = &line.ThreadLine
		}
		if payload := CanonicalJSON(&env); payload != v.SignedPayload {
			t.Errorf("%s: this client signs\n%s\nwant\n%s", v.Name, payload, v.SignedPayload)
		}
	}
	if read == 0 {
		t.Fatal("no field was read")
	}
}

// The team stands in a sentence that the owner reads, so it is a team's ID and
// nothing else. server/tests/test_thread_readers.py holds the same list.
func TestThreadReadersNameATeamAndNothingElse(t *testing.T) {
	for _, team := range []string{"product:acme.com\n", "product\n:acme.com", "our product:acme.com", "product:acme.com.", "product:acme..com", "-product:acme.com", ":acme.com", "product:", "product:acme.com:x"} {
		if _, ok := (ThreadReaders{Automation: "nightly", Team: team}).fields(); ok {
			t.Errorf("%q is taken as a team", team)
		}
	}
	readers := ThreadReaders{Automation: "nightly", Team: "product:acme.com"}
	if _, ok := readers.fields(); !ok || !readers.AgreesWithBody(readers.BodyLine()) || readers.AgreesWithBody("Not so: "+readers.BodyLine()) {
		t.Error("the line stands alone, and is the whole last line")
	}
}
