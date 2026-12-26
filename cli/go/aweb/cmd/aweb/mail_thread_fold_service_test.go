package main

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// On the real service: the agent's waiting line with its second line, and
// its dropped line, are the thread's state and dropped fields for both
// sides, in `mail show` and in `mail threads --state`. The person's mail
// that looks like a line is a message, and sets neither.
func TestThreadStateAndDroppedOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	thread := agent("send", "--to-did", w.person.Person.StableID, "--subject", "State", "--body", "The fix is in review.").thread(t).ConversationID

	read := func(wantState *threadStateLine, wantDropped *threadDropped) {
		t.Helper()
		for side, run := range map[string]func(...string) commandRun{"agent": agent, "person": person} {
			shown := run("show", "--conversation-id", thread).thread(t).Thread
			if !reflect.DeepEqual(shown.State, wantState) || !reflect.DeepEqual(shown.Dropped, wantDropped) || shown.StateCheck != nil {
				t.Fatalf("the %s's show: state %+v, check %+v, dropped %+v; want %+v and %+v", side, shown.State, shown.StateCheck, shown.Dropped, wantState, wantDropped)
			}
			var page mailThreadsAnswer
			listed := run("threads", "--state")
			if listed.exit != 0 || json.Unmarshal(listed.stdout, &page) != nil {
				t.Fatalf("the %s's threads --state: exit %d: %s %s", side, listed.exit, listed.stdout, listed.stderr)
			}
			found := false
			for _, item := range page.Conversations {
				if item.ConversationID != thread {
					continue
				}
				found = true
				if !reflect.DeepEqual(item.Thread.State, wantState) || !reflect.DeepEqual(item.Thread.Dropped, wantDropped) {
					t.Fatalf("the %s's threads --state: state %+v, dropped %+v; want %+v and %+v", side, item.Thread.State, item.Thread.Dropped, wantState, wantDropped)
				}
			}
			if !found {
				t.Fatalf("the %s's threads --state does not list %s: %s", side, thread, listed.stdout)
			}
		}
	}
	read(nil, nil)

	waiting := agent("send", "--conversation-id", thread, "--body", "state: waiting for the review\non: task:fix-the-count").thread(t).MessageID
	wantState := &threadStateLine{Word: "waiting", Note: "for the review", MessageID: waiting, On: &waitOn{Kind: "task", ID: "fix-the-count"}}
	read(wantState, nil)

	// The person's words are a message: neither the state nor a dropped line.
	person("send", "--conversation-id", thread, "--body", "state: idle").thread(t)
	person("send", "--conversation-id", thread, "--body", "dropped: Never mind.").thread(t)
	read(wantState, nil)

	dropped := agent("send", "--conversation-id", thread, "--body", "dropped: The person chose another fix.").thread(t).MessageID
	read(wantState, &threadDropped{Reason: "The person chose another fix.", MessageID: dropped})

	raw := agent("show", "--conversation-id", thread)
	var fields struct {
		Thread map[string]json.RawMessage `json:"thread"`
	}
	if err := json.Unmarshal(raw.stdout, &fields); err != nil {
		t.Fatal(err)
	}
	if got, want := string(fields.Thread["state"]), `{"word":"waiting","note":"for the review","message_id":"`+waiting+`","on":{"kind":"task","id":"fix-the-count"}}`; got != want {
		t.Fatalf("thread.state is %s; want %s", got, want)
	}
}
