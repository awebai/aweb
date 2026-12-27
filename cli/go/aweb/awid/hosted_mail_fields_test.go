package awid

import (
	"encoding/json"
	"os"
	"testing"
)

// hostedMail is a record of a mail that a hosted identity signs: the
// arguments of the server's builder (server/src/aweb/messaging/mail_fields.py).
type hostedMail struct {
	Name   string `json:"name"`
	Fields struct {
		Sender         string      `json:"sender"`
		SenderDIDKey   string      `json:"sender_did_key"`
		SenderDIDAW    string      `json:"sender_did_aw"`
		To             string      `json:"to"`
		ToDID          string      `json:"to_did"`
		ToStableID     string      `json:"to_stable_id"`
		Subject        string      `json:"subject"`
		Body           string      `json:"body"`
		Priority       string      `json:"priority"`
		MessageID      string      `json:"message_id"`
		ConversationID string      `json:"conversation_id"`
		Timestamp      string      `json:"timestamp"`
		ThreadAct      *ThreadAct  `json:"thread_act"`
		ThreadLine     *ThreadLine `json:"thread_line"`
	} `json:"fields"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
}

// envelope is the mail as this client signs it: an act or a line whose
// body is not given has the words this client writes.
func (m hostedMail) envelope() *MessageEnvelope {
	f := m.Fields
	body := f.Body
	if body == "" && f.ThreadAct != nil {
		body = f.ThreadAct.Words()
	}
	if body == "" && f.ThreadLine != nil {
		body = f.ThreadLine.BodyLine()
	}
	return &MessageEnvelope{
		Type: "mail", From: f.Sender, FromDID: f.SenderDIDKey, FromStableID: f.SenderDIDAW,
		To: f.To, ToDID: f.ToDID, ToStableID: f.ToStableID, Subject: f.Subject, Body: body,
		Priority: f.Priority, MessageID: f.MessageID, ConversationID: f.ConversationID,
		Timestamp: f.Timestamp, ThreadAct: f.ThreadAct, ThreadLine: f.ThreadLine,
	}
}

func TestHostedMailFieldsVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../docs/vectors/hosted-mail-fields-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Person  threadActV2Party `json:"person"`
		Mails   []hostedMail     `json:"mails"`
		Refused []hostedMail     `json:"refused"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Mails) == 0 || len(vectors.Refused) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vectors.Mails {
		if payload := CanonicalJSON(v.envelope()); payload != v.SignedPayload {
			t.Errorf("%s: signs %s, want %s", v.Name, payload, v.SignedPayload)
		}
		if status, err := VerifySignedPayload(v.SignedPayload, v.Signature, vectors.Person.DID, vectors.Person.DID); err != nil || status != Verified {
			t.Errorf("%s: %s, %v", v.Name, status, err)
		}
		mail := InboxMessage{MessageID: v.Fields.MessageID, ConversationID: v.Fields.ConversationID, FromDID: vectors.Person.DID, FromStableID: vectors.Person.StableID, SignedPayload: v.SignedPayload}
		if act := mail.ThreadAct(); (act != nil) != (v.Fields.ThreadAct != nil) {
			t.Errorf("%s: read act %+v", v.Name, act)
		}
		line := mail.ThreadLine()
		if (line != nil) != (v.Fields.ThreadLine != nil) {
			t.Errorf("%s: read line %+v", v.Name, line)
		} else if line != nil && !line.AgreesWithBody(line.Body) {
			t.Errorf("%s: the body %q does not say the line", v.Name, line.Body)
		}
	}
	// A refused record is one this client would not read as the act or the
	// line it was meant to be, or whose body says something else.
	var records struct {
		Refused []struct {
			Fields map[string]any `json:"fields"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	for i, v := range vectors.Refused {
		env := v.envelope()
		env.ThreadAct, env.ThreadLine = nil, nil
		var fields map[string]any
		if err := json.Unmarshal([]byte(CanonicalJSON(env)), &fields); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"thread_act", "thread_line"} {
			if value, ok := records.Refused[i].Fields[name]; ok {
				fields[name] = value
			}
		}
		signed, err := CanonicalJSONValue(fields)
		if err != nil {
			t.Fatal(err)
		}
		mail := InboxMessage{MessageID: v.Fields.MessageID, ConversationID: v.Fields.ConversationID, FromDID: vectors.Person.DID, FromStableID: vectors.Person.StableID, SignedPayload: signed}
		if act := mail.ThreadAct(); act != nil && act.Words() == env.Body {
			t.Errorf("%s: this client reads the act %+v", v.Name, act)
		}
		if line := mail.ThreadLine(); line != nil && line.AgreesWithBody(env.Body) {
			t.Errorf("%s: this client reads the line %+v", v.Name, line)
		}
	}
}
