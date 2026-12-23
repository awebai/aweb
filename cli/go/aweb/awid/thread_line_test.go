package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"reflect"
	"strings"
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
		// A program reads the line as its sender signed it.
		if marshaled, err := json.Marshal(*v.Line); err != nil || string(marshaled) != string(canonicalFields(v.SignedPayload)["thread_line"]) {
			t.Errorf("%s: marshals to %s, %v; want the signed field", v.Name, marshaled, err)
		}
		// Where field and body agree, a sender reads the same line from the
		// body, except a read state, whose message no body names.
		if v.Agrees {
			fromBody, ok := ThreadLineOfBody(v.Body)
			if wantOK := !(v.Line.Key == LineState && *v.Line.Value == LineRead); ok != wantOK || (ok && !reflect.DeepEqual(fromBody, *v.Line)) {
				t.Errorf("%s: the body gives %+v, %v", v.Name, fromBody, ok)
			}
		}
	}
	if lines == 0 {
		t.Fatal("no lines")
	}
}

// ThreadLineOfBody gives a line only when its own body line says it, and
// nothing for a body that says a line the grammar refuses: the mail then goes
// with no field, and its body is read as before.
func TestThreadLineOfBody(t *testing.T) {
	const thread = "0d3f6c1e-8a57-4b0e-9a36-5f2f1f0c7b12"
	for body, want := range map[string]*ThreadLine{
		"state: working\non: thread:" + thread:       {Key: LineState, Value: LineValue(LineWorking)},
		"  state: waiting the deploy\r\non: task:d1": {Key: LineState, Value: LineValue(LineWaiting), Note: "the deploy", On: "task:d1"},
		"points: <ol></ol>":                          {Key: LinePoints},
		"points:":                                    {Key: LinePoints},
		"parent: none\nwhy":                          {Key: LineParent},
		"title: a: b":                                {Key: LineTitle, Value: LineValue("a: b")},
		"state: read":                                nil,
		"state: waiting\non: nothing":                nil,
		"agent: weasley-fix | Fix\ntask: none":       nil,
		"starting: weasley-fix Fix":                  nil,
		"title:One":                                  nil,
		"title: One ":                                nil,
		"points:x":                                   nil,
		"view: more":                                 nil,
		"Hello":                                      nil,
		"state: sleeping":                            nil,
		"task: Not A Slug":                           nil,
	} {
		got, ok := ThreadLineOfBody(body)
		if ok != (want != nil) || (ok && !reflect.DeepEqual(got, *want)) {
			t.Errorf("%q: %+v, %v; want %+v", body, got, ok, want)
		}
	}
}

// A line goes only in a plain mail: one asked for in an encrypted mail is
// refused before any request (the client's address takes no connection), so
// no fact of an encrypted thread reaches the service beside its ciphertext.
func TestAThreadLineIsRefusedInAnEncryptedMail(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewWithIdentity("http://127.0.0.1:1", key, ComputeDIDKey(key.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	_, peer, _ := ed25519.GenerateKey(nil)
	line := ThreadLine{Key: LineThinking, Value: LineValue("Reading.")}
	_, err = client.SendMessageByIdentity(context.Background(), &SendMessageRequest{
		ToDID: ComputeDIDKey(peer.Public().(ed25519.PublicKey)), Subject: "Sealed", Body: line.BodyLine(),
		Priority: PriorityNormal, EncryptE2EE: true, ThreadLine: &line,
	})
	if err == nil || !strings.Contains(err.Error(), "a thread line is sent only in a plain mail") {
		t.Fatalf("an encrypted mail with a line: %v; want the refusal before any request", err)
	}
}

// A value that is no line has no JSON: there is no other form of a line.
func TestAThreadLineThatIsNoLineDoesNotMarshal(t *testing.T) {
	if raw, err := json.Marshal(ThreadLine{Key: LineState, Value: LineValue(LineRead)}); err == nil {
		t.Fatalf("a read with no message marshals to %s", raw)
	}
}
