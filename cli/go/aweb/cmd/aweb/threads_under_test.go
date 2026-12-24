package main

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The threads under the thread, open and resolved. A thread that could not be
// read, and a walk that stopped, are said: they may hide an open one.
func TestThreadsUnder(t *testing.T) {
	state := map[string]threadState{
		"a": {ParentConversationID: "t"},
		"b": {ParentConversationID: "u"},
		"c": {unread: true},
		"d": {ParentConversationID: "t", Resolved: true},
		"e": {threadParentCheck: threadParentCheck{ParentCheck: unavailableParent("m9")}},
		"f": {ParentConversationID: "t", Resolved: true, Unknown: "message m8 cannot be checked"},
		"g": {Unknown: "its mail is encrypted"},
		"h": {threadParentCheck: threadParentCheck{ParentCheck: &parentCheckState{MessageID: "m7", Status: parentCheckCycle}}},
	}
	read := func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		answer := mailThreadsAnswer{}
		for _, item := range page.Conversations {
			answer.Conversations = append(answer.Conversations, mailThreadItem{item, state[item.ConversationID]})
		}
		return answer, nil
	}
	page := func(next string, ids ...string) *awid.ConversationsResponse {
		answer := &awid.ConversationsResponse{NextCursor: next}
		for _, id := range ids {
			answer.Conversations = append(answer.Conversations, awid.ConversationItem{ConversationID: id, Title: "Title " + id})
		}
		return answer
	}
	since := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	quiet := func(next string, items ...awid.ConversationItem) *awid.ConversationsResponse {
		return &awid.ConversationsResponse{Conversations: items, NextCursor: next, QuietLinesExcluded: true}
	}
	at := func(id string, last, line time.Duration) awid.ConversationItem {
		item := awid.ConversationItem{ConversationID: id, Title: "Title " + id, LastMessageAt: since.Add(last).Format(time.RFC3339)}
		if line != 0 {
			item.NewestLineAt = since.Add(line).Format(time.RFC3339)
		}
		return item
	}
	first, both := cardThread{"a", "Title a", false}, []cardThread{{"a", "Title a", false}, {"d", "Title d", true}}
	for _, c := range []struct {
		name    string
		list    func(cursor string) (*awid.ConversationsResponse, error)
		threads []cardThread
		untold  []untoldThing
	}{
		{"open and resolved, on two pages", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return page("2", "t", "a", "b"), nil
			}
			return page("", "d"), nil
		}, both, nil},
		{"a thread that cannot be read, and then the service", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return page("2", "a", "c"), nil
			}
			return nil, errors.New("the service\nis down")
		}, []cardThread{first}, []untoldThing{{owedThread, "the service is down"}, {owedThread, "1 thread could not be read or checked"}}},
		{"a list past the walk's bound", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return page("on", "a"), nil
			}
			return page("on", "b"), nil
		}, []cardThread{first}, []untoldThing{{owedThread, "only the 2000 newest threads were looked at"}}},
		{"a parent line that could not be checked", func(string) (*awid.ConversationsResponse, error) {
			return page("", "e"), nil
		}, []cardThread{}, []untoldThing{{owedThread, "1 thread could not be read or checked"}}},
		{"a thread under it whose last act could not be checked", func(string) (*awid.ConversationsResponse, error) {
			return page("", "f"), nil
		}, []cardThread{{"f", "Title f", true}}, []untoldThing{{owedThread, "1 thread could not be read or checked"}}},
		{"threads that are known not to be under it", func(string) (*awid.ConversationsResponse, error) {
			return page("", "g", "h"), nil
		}, []cardThread{}, nil},
		{"older threads, two of them put under it later", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor == "" {
				return quiet("2", at("b", time.Hour, 0), at("a", -time.Hour, time.Minute), at("c", -time.Hour, 0)), nil
			}
			return quiet("", at("c", -2*time.Hour, -time.Hour), at("d", -72*time.Hour, time.Second)), nil
		}, both, nil},
		{"a service that counts each line as activity", func(cursor string) (*awid.ConversationsResponse, error) {
			if cursor != "" {
				t.Error("the walk went on past the first older thread")
			}
			answer := quiet("2", at("a", time.Hour, 0), at("d", -time.Hour, time.Minute))
			answer.QuietLinesExcluded = false
			return answer, nil
		}, []cardThread{first}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if threads, untold := threadsUnder("t", since, c.list, read); !reflect.DeepEqual(threads, c.threads) || !reflect.DeepEqual(untold, c.untold) {
				t.Errorf("threads %+v, cannot tell %+v; want %+v, %+v", threads, untold, c.threads, c.untold)
			}
		})
	}
}
