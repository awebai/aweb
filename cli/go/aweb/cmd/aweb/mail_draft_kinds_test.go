package main

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Every kind of draft that the client sends, the real service takes, and a
// kind that the client does not know the service refuses too: the two lists
// are one (aweb-aegn.18).
func TestTheServiceTakesEveryKindOfDraftTheClientSends(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bob, _, bobClient := member(t, ctx, w, "bob")
	mail := func(home string, args ...string) commandRun {
		return runCommandLine(t, w.stack.TXTResolver(), home, append([]string{"--team", w.teamID, "mail"}, args...)...)
	}
	asked := idAnswer(t, mail(alice.Root, "send", "--to", "bob", "--subject", "Plan", "--body", "What is the plan?"))
	conversation, _ := asked["conversation_id"].(string)
	question, _ := asked["message_id"].(string)
	if conversation == "" || question == "" {
		t.Fatalf("the question: %v", asked)
	}

	// Each kind is the first draft of a mail of its own, so that the
	// service's shortest time between two drafts of one mail never applies.
	for kind, text := range map[string]string{
		"text":             "The plan so far",
		"thinking":         "I read the plan.",
		"model_thinking":   "The question is about the plan.",
		"step":             "Read the plan",
		"received":         "",
		"thinking_started": "",
	} {
		args := []string{"draft", "--conversation-id", conversation, "--message-id", newMessageID(t), "--in-reply-to", question, "--seq", "1", "--kind", kind}
		if text != "" {
			args = append(args, "--body", text)
		}
		if run := mail(bob.Root, args...); run.exit != 0 || idAnswer(t, run)["status"] != "accepted" {
			t.Errorf("a %s draft: exit %d; stdout %s; stderr %s", kind, run.exit, run.stdout, run.stderr)
		}
	}

	// The client refuses any other kind before a request, so this one goes
	// to the service as it is.
	err := bobClient.Post(ctx, "/v1/messages/conversations/"+conversation+"/draft", map[string]any{
		"message_id": newMessageID(t), "in_reply_to": question, "seq": 1, "kind": "typing",
	}, nil)
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusUnprocessableEntity {
		t.Fatalf("a draft of a kind the client does not send: %v; want the service's 422", err)
	}
	if err := (&awid.MessageDraft{ConversationID: conversation, MessageID: newMessageID(t), InReplyTo: question, Seq: 1, Kind: "typing"}).Validate(); err == nil {
		t.Fatal("the client takes a kind that the service refuses")
	}
}
