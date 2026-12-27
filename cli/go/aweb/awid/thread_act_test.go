package awid

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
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

// threadActV2Party is a party of the v2 vectors.
type threadActV2Party struct {
	DID      string `json:"did"`
	StableID string `json:"stable_id"`
}

// threadActV2Vectors are mails of an agent and its person (and one to another
// identity), with the acts of a question of version 2, or of 3, and mails whose
// field is no act.
type threadActV2Vectors struct {
	Agent, Person, Other threadActV2Party
	Messages             []struct {
		Name           string     `json:"name"`
		From           string     `json:"from"`
		To             string     `json:"to"`
		MessageID      string     `json:"message_id"`
		ConversationID string     `json:"conversation_id"`
		SignedPayload  string     `json:"signed_payload"`
		Signature      string     `json:"signature"`
		Act            *ThreadAct `json:"act"`
	} `json:"messages"`
}

func TestThreadActV2Vectors(t *testing.T) {
	read := checkActVectors(t, "../../../../docs/vectors/thread-act-v2.json")
	if read["ask v2"] == 0 || read["ask v0"] == 0 || read[ThreadAnsweredBy+" v0"] == 0 {
		t.Fatalf("acts read %v; want a v2 question, a v1 question and answered_by", read)
	}
}

// An ask of several questions, its one answer, and an update: each at its
// limits, and each form beyond them as no act.
func TestThreadActV3Vectors(t *testing.T) {
	if raw, err := json.Marshal(ThreadAct{Act: ThreadAnswer, Question: "q"}); err == nil {
		t.Errorf("an answer of nothing is written as %s", raw)
	}
	read := checkActVectors(t, "../../../../docs/vectors/thread-act-v3.json")
	if read["ask v3"] != 2 || read["answer v0"] < 8 || read[ThreadUpdate+" v0"] != 1 {
		t.Fatalf("acts read %v; want asks of several questions, answers to them and an update", read)
	}
}

// checkActVectors checks each mail of file, and counts the acts by their name
// and version.
func checkActVectors(t *testing.T, file string) map[string]int {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var vectors threadActV2Vectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	parties := map[string]threadActV2Party{"agent": vectors.Agent, "person": vectors.Person, "other": vectors.Other}
	read := map[string]int{}
	for _, v := range vectors.Messages {
		sender, recipient := parties[v.From], parties[v.To]
		if sender.DID == "" || recipient.DID == "" {
			t.Fatalf("%s: from %q to %q", v.Name, v.From, v.To)
		}
		if status, err := VerifySignedPayload(v.SignedPayload, v.Signature, sender.DID, sender.DID); err != nil || status != Verified {
			t.Errorf("%s: %s, %v", v.Name, status, err)
		}
		got := InboxMessage{MessageID: v.MessageID, ConversationID: v.ConversationID, FromDID: sender.DID, FromStableID: sender.StableID, SignedPayload: v.SignedPayload}.ThreadAct()
		if v.Act == nil {
			if got != nil {
				t.Errorf("%s: read as %+v, want no act", v.Name, got)
			}
			continue
		}
		if got == nil || !reflect.DeepEqual(got.ThreadAct, *v.Act) || got.FromStableID != sender.StableID || got.ToStableID != recipient.StableID {
			t.Errorf("%s: read as %+v, want %+v", v.Name, got, v.Act)
			continue
		}
		read[fmt.Sprintf("%s v%d", got.Act, got.V)]++
		// A program reads the act as it was signed.
		if raw, err := json.Marshal(got.ThreadAct); err != nil || !strings.Contains(v.SignedPayload, `"thread_act":`+string(raw)) {
			t.Errorf("%s: written as %s, %v", v.Name, raw, err)
		}
		var env MessageEnvelope
		if err := json.Unmarshal([]byte(v.SignedPayload), &env); err != nil {
			t.Fatal(err)
		}
		env.ThreadAct = v.Act
		if payload := CanonicalJSON(&env); payload != v.SignedPayload {
			t.Errorf("%s: signs %s, want %s", v.Name, payload, v.SignedPayload)
		}
	}
	return read
}

// Words is a body for an act that says no more than itself. The answers to
// several questions are not one: their sender writes the body.
func TestTheWordsOfAThreadAct(t *testing.T) {
	for want, act := range map[string]ThreadAct{
		"2. Blue":   {Act: ThreadAnswer, Question: "q", Choice: 2, Text: "Blue"},
		"Resolved.": {Act: ThreadResolve},
		"Reopened.": {Act: ThreadReopen},
		"":          {Act: ThreadAnswer, Question: "q", Answers: []ThreadQuestionAnswer{{Choice: 2, Text: "Blue"}, {Text: "Medium."}}},
	} {
		if got := act.Words(); !act.Valid() || got != want {
			t.Errorf("%+v: valid %t, words %q, want %q", act, act.Valid(), got, want)
		}
	}
}
