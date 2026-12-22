package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

func summaryOf(conversation string, pair [2]string, evidence []awid.InboxMessage) *awid.ConversationItem {
	item := &awid.ConversationItem{ConversationType: "mail", ConversationID: conversation}
	for _, did := range pair {
		item.ParticipantDetails = append(item.ParticipantDetails, awid.ConversationParticipant{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: did}})
	}
	if evidence != nil {
		item.StateEvidence = &evidence
	}
	return item
}

// The public vector: what a summary carries for each thread, and whether the
// reader can tell the state from it. When it can, the state is the whole
// read's, with the thread's last question only.
func TestThreadStateEvidenceVector(t *testing.T) {
	var vector struct {
		Source  string `json:"source"`
		Threads []struct {
			Thread   string   `json:"thread"`
			Evidence []string `json:"evidence"`
			Unknown  bool     `json:"unknown"`
		} `json:"threads"`
	}
	raw, err := os.ReadFile("../../../../../docs/vectors/thread-state-evidence-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	type party struct {
		DID      string `json:"did"`
		StableID string `json:"stable_id"`
	}
	var source struct {
		Agent    party `json:"agent"`
		Person   party `json:"person"`
		Other    party `json:"other"`
		Messages []struct {
			Name           string `json:"name"`
			From           string `json:"from"`
			MessageID      string `json:"message_id"`
			ConversationID string `json:"conversation_id"`
			SignedPayload  string `json:"signed_payload"`
		} `json:"messages"`
		Threads []struct {
			Name string `json:"name"`
			Mail []struct {
				Message string                  `json:"message"`
				Status  awid.VerificationStatus `json:"status"`
			} `json:"mail"`
		} `json:"threads"`
	}
	if vector.Source != "thread-act-v2.json" {
		t.Fatalf("source %q", vector.Source)
	}
	raw, err = os.ReadFile("../../../../../docs/vectors/thread-act-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	parties := map[string]party{"agent": source.Agent, "person": source.Person, "other": source.Other}
	mails := map[string]awid.InboxMessage{}
	for _, m := range source.Messages {
		sender := parties[m.From]
		mails[m.Name] = awid.InboxMessage{MessageID: m.MessageID, ConversationID: m.ConversationID, FromDID: sender.DID, FromStableID: sender.StableID, SignedPayload: m.SignedPayload}
	}
	pair := [2]string{source.Agent.StableID, source.Person.StableID}
	if len(vector.Threads) != len(source.Threads) || len(vector.Threads) == 0 {
		t.Fatalf("%d cases for %d threads", len(vector.Threads), len(source.Threads))
	}
	for i, c := range vector.Threads {
		thread := source.Threads[i]
		if thread.Name != c.Thread {
			t.Fatalf("case %d is %q; the source thread is %q", i, c.Thread, thread.Name)
		}
		var whole []awid.InboxMessage
		status := map[string]awid.VerificationStatus{}
		conversation := ""
		for _, mail := range thread.Mail {
			message := mails[mail.Message]
			message.VerificationStatus = mail.Status
			status[mail.Message], conversation = mail.Status, message.ConversationID
			whole = append(whole, message)
		}
		var evidence []awid.InboxMessage
		if c.Evidence != nil {
			evidence = []awid.InboxMessage{}
		}
		for _, name := range c.Evidence {
			message, ok := mails[name]
			if !ok {
				t.Fatalf("%s: no message %q", c.Thread, name)
			}
			message.VerificationStatus = status[name]
			evidence = append(evidence, message)
		}
		got, ok := threadStateFromSummary(summaryOf(conversation, pair, evidence), source.Person.StableID)
		if ok == c.Unknown {
			t.Errorf("%s: settled is %v; want unknown %v", c.Thread, ok, c.Unknown)
			continue
		}
		if !ok {
			continue
		}
		want := threadStateOf(conversation, whole, pair)
		if want.Unknown != "" {
			t.Errorf("%s: the summary settles what the whole read cannot (%s)", c.Thread, want.Unknown)
			continue
		}
		if got.Resolved != want.Resolved || got.ResolvedBy != want.ResolvedBy || len(got.Questions) > 1 || (len(got.Questions) == 1) != (len(want.Questions) > 0) {
			t.Errorf("%s: from the summary %+v; the whole read %+v", c.Thread, got, want)
			continue
		}
		if len(got.Questions) == 1 {
			q, last := got.Questions[0], want.Questions[len(want.Questions)-1]
			if q.MessageID != last.MessageID || q.State != last.State || q.V != last.V || q.Choice != last.Choice || q.ClosedBy != last.ClosedBy || q.AnsweredByAct != last.AnsweredByAct || q.To != last.To {
				t.Errorf("%s: question %+v; the whole read %+v", c.Thread, q, last)
			}
		}
	}
}

// What the summary cannot settle is read from the thread: no evidence, an
// act that does not verify, an act that does not count, and a resolve with
// no ordinary mail that shows its pair.
func TestThreadStateFromSummary(t *testing.T) {
	person, agent, other := threadIdentity{"did:key:person", "did:aw:person"}, threadIdentity{"did:key:agent", "did:aw:agent"}, threadIdentity{"did:key:other", "did:aw:other"}
	pair := [2]string{agent.id(), person.id()}
	choices := []string{"Red", "Blue"}
	first := threadMailOf("first", agent, person, awid.ThreadAct{})
	ask := threadMailOf("ask", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: choices, V: awid.ThreadAskV2})
	answer := threadMailOf("answer", person, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: "ask", Choice: 2, Text: "Blue"})
	withdraw := threadMailOf("withdraw", agent, person, awid.ThreadAct{Act: awid.ThreadWithdraw, Question: "ask"})
	resolve := threadMailOf("resolve", person, agent, awid.ThreadAct{Act: awid.ThreadResolve})
	asked := threadMailOf("resolve", agent, person, awid.ThreadAct{Act: awid.ThreadResolve})
	with := func(message awid.InboxMessage, status awid.VerificationStatus) awid.InboxMessage {
		message.VerificationStatus = status
		return message
	}
	said := func(state threadState) string {
		out := "open"
		if state.Resolved {
			out = "resolved by " + state.ResolvedBy
		}
		for _, q := range state.Questions {
			out += "; " + q.MessageID + " " + q.State
		}
		return out
	}
	for _, c := range []struct {
		name     string
		evidence []awid.InboxMessage
		want     string
	}{
		{"the service carries none", nil, ""},
		{"a thread with no act", []awid.InboxMessage{}, "open"},
		{"a question", []awid.InboxMessage{ask}, "open; ask open"},
		{"answered by choice", []awid.InboxMessage{ask, answer}, "open; ask answered"},
		{"withdrawn", []awid.InboxMessage{ask, withdraw}, "open; ask withdrawn"},
		{"dropped by the person's resolve", []awid.InboxMessage{ask, resolve}, "resolved by resolve; ask dropped"},
		{"answered, then resolved", []awid.InboxMessage{ask, answer, asked}, "resolved by resolve; ask answered"},
		{"resolved with no question", []awid.InboxMessage{first, resolve}, "resolved by resolve"},
		{"a resolve with no mail that shows its pair", []awid.InboxMessage{resolve}, ""},
		{"a resolve whose first mail is another pair's", []awid.InboxMessage{threadMailOf("first", other, agent, awid.ThreadAct{}), resolve}, ""},
		{"two ordinary mails stand for nothing", []awid.InboxMessage{first, with(first, awid.Verified), resolve, threadMailOf("more", agent, person, awid.ThreadAct{})}, ""},
		{"a forged question", []awid.InboxMessage{with(ask, awid.Failed)}, ""},
		{"an altered answer", []awid.InboxMessage{ask, with(answer, awid.Failed)}, ""},
		{"a question that cannot be checked now", []awid.InboxMessage{with(ask, awid.VerificationStatus("verification_stale"))}, ""},
		{"an answer without its question", []awid.InboxMessage{answer}, ""},
		{"a withdrawal without its question", []awid.InboxMessage{withdraw}, ""},
		{"the asker's resolve over its open question", []awid.InboxMessage{ask, asked}, ""},
		{"an answer from someone else", []awid.InboxMessage{ask, threadMailOf("answer", other, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: "ask", Choice: 2, Text: "Blue"})}, ""},
	} {
		state, ok := threadStateFromSummary(summaryOf("thread", pair, c.evidence), person.id())
		got := ""
		if ok {
			got = said(state)
		}
		if got != c.want {
			t.Errorf("%s: %q; want %q", c.name, got, c.want)
		}
	}
	// Evidence of a conversation the reader is no participant of, or of a
	// chat, settles nothing.
	if _, ok := threadStateFromSummary(summaryOf("thread", [2]string{agent.id(), other.id()}, []awid.InboxMessage{first, resolve}), person.id()); ok {
		t.Error("a pair without the reader settled a resolve")
	}
	chat := summaryOf("thread", pair, []awid.InboxMessage{})
	chat.ConversationType = "chat"
	if _, ok := threadStateFromSummary(chat, person.id()); ok {
		t.Error("a chat has a thread state")
	}
}
