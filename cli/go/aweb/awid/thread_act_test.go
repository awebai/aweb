package awid

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// threadActVectors are mails with a thread act, signed by one key, and what
// each says.
type threadActVectors struct {
	SeedHex  string `json:"seed_hex"`
	DID      string `json:"did"`
	Messages []struct {
		Name           string     `json:"name"`
		MessageID      string     `json:"message_id"`
		ConversationID string     `json:"conversation_id"`
		ToStableID     string     `json:"to_stable_id"`
		Body           string     `json:"body"`
		SignedPayload  string     `json:"signed_payload"`
		Signature      string     `json:"signature"`
		Act            *ThreadAct `json:"act"`
	} `json:"messages"`
}

func TestThreadActVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../docs/vectors/thread-act-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors threadActVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	acts := 0
	for _, v := range vectors.Messages {
		if status, err := VerifySignedPayload(v.SignedPayload, v.Signature, vectors.DID, vectors.DID); err != nil || status != Verified {
			t.Errorf("%s: %s, %v", v.Name, status, err)
		}
		got := InboxMessage{MessageID: v.MessageID, ConversationID: v.ConversationID, FromDID: vectors.DID, SignedPayload: v.SignedPayload}.ThreadAct()
		if v.Act == nil {
			if got != nil {
				t.Errorf("%s: read as %+v, want no act", v.Name, got)
			}
			continue
		}
		acts++
		if got == nil || !reflect.DeepEqual(got.ThreadAct, *v.Act) || got.FromDID != vectors.DID || got.ToStableID != v.ToStableID {
			t.Errorf("%s: read as %+v, want %+v", v.Name, got, v.Act)
			continue
		}
		// What is signed is what this client would sign.
		var env MessageEnvelope
		if err := json.Unmarshal([]byte(v.SignedPayload), &env); err != nil {
			t.Fatal(err)
		}
		env.ThreadAct = v.Act
		if payload := CanonicalJSON(&env); payload != v.SignedPayload {
			t.Errorf("%s: signs %s, want %s", v.Name, payload, v.SignedPayload)
		}
	}
	if acts != 5 {
		t.Fatalf("%d acts; want each of the five", acts)
	}
}
