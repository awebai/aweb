package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Conversation and message IDs of the notice tests.
const (
	noticeThread    = "c1111111-2222-4333-8444-555555555555"
	noticeParent    = "c2222222-2222-4333-8444-555555555555"
	noticeResolve   = "a1111111-2222-4333-8444-555555555555"
	noticeOrdinary  = "a2222222-2222-4333-8444-555555555555"
	noticePrinted   = "a3333333-2222-4333-8444-555555555555"
	noticeExpected  = "a4444444-2222-4333-8444-555555555555"
	noticeRecipient = "did:key:z6MkPerson"
)

// noticeMailOf is a signed mail of the agent to the person in conversation,
// with the act act when it is not empty.
func noticeMailOf(messageID, conversation, body, act string, status awid.VerificationStatus) awid.InboxMessage {
	envelope := &awid.MessageEnvelope{
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", ToDID: noticeRecipient, ToStableID: "did:aw:person",
		Type: "mail", MessageID: messageID, ConversationID: conversation, Body: body,
	}
	if act != "" {
		envelope.ThreadAct = &awid.ThreadAct{Act: act}
	}
	return awid.InboxMessage{
		MessageID: messageID, ConversationID: conversation,
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", FromAlias: "helper",
		Body: body, SignedPayload: awid.CanonicalJSON(envelope), Signature: "sig", VerificationStatus: status,
		CreatedAt: "2026-12-22T00:10:00Z",
	}
}

// A resolve or reopen notice is a verified mail whose sender signed the act,
// with the body that makes it a notice for the service. Nothing else is.
func TestMailSyncNoticeIsASignedResolveOrReopen(t *testing.T) {
	for name, tc := range map[string]struct {
		mail awid.InboxMessage
		want bool
	}{
		"a resolve":                     {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified), true},
		"a reopen":                      {noticeMailOf(noticeResolve, noticeThread, "Reopened.", awid.ThreadReopen, awid.Verified), true},
		"a custodial resolve":           {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerifiedCustodial), true},
		"an unverified resolve":         {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Unverified), false},
		"a resolve whose check failed":  {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Failed), false},
		"a resolve not checked for now": {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerificationStale), false},
		"a resolve with other words":    {noticeMailOf(noticeResolve, noticeThread, "Done, resolving.", awid.ThreadResolve, awid.Verified), false},
		"the words with no act":         {noticeMailOf(noticeResolve, noticeThread, "Resolved.", "", awid.Verified), false},
		"a withdraw":                    {noticeMailOf(noticeResolve, noticeThread, "Withdrawn: Blue?", awid.ThreadWithdraw, awid.Verified), false},
		"a resolve of another thread":   {noticeMailOf(noticeResolve, noticeParent, "Resolved.", awid.ThreadResolve, awid.Verified), false},
	} {
		if got := isThreadStateNotice(tc.mail, noticeThread); got != tc.want {
			t.Errorf("%s: a notice %v; want %v", name, got, tc.want)
		}
		// Before the check: the act and the words, whatever the check says.
		looks := tc.want || strings.HasPrefix(name, "an unverified") || strings.HasPrefix(name, "a resolve whose check") || strings.HasPrefix(name, "a resolve not checked")
		if got := looksLikeThreadStateNotice(tc.mail, noticeThread); got != looks {
			t.Errorf("%s: looks like a notice %v; want %v", name, got, looks)
		}
	}
}

// fakeNotices is a participant stream and the reads of the follower. Each

// An agent's resolve and reopen reach the person's copy at once: the
// notice's mail line, and then its thread's line with the thread's state, as
// `aweb mail threads --state --json` folds it. A notice that fails its check
// is a withheld line, and no state line follows it.
func TestMailSyncPrintsAnAgentsResolveAndReopenAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	// The proxy changes the words of a resolve in transit while tamper is
	// set, so that its signature does not check.
	var backend string
	var tamper atomic.Bool
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		request, err := http.NewRequestWithContext(r.Context(), r.Method, backend+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		request.Header.Del("Accept-Encoding")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			w.WriteHeader(response.StatusCode)
			flusher, _ := w.(http.Flusher)
			buffer := make([]byte, 4096)
			for {
				n, err := response.Body.Read(buffer)
				if n > 0 {
					_, _ = w.Write(buffer[:n])
					if flusher != nil {
						flusher.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var value any
		if tamper.Load() && json.Unmarshal(body, &value) == nil && replaceString(value, "Resolved.", "Resolved, says the wire.") {
			body, _ = json.Marshal(value)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(body)
	})
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, run := w.mailing(t, ctx)
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	agent := helperAgent(t, ctx, w, founder, team, run)

	parent := agent("send", "--to-did", founder.ID, "--subject", "Fix the count", "--body", "I start on the count.").thread(t).ConversationID
	child := agent("send", "--to-did", founder.ID, "--subject", "Review of the fix", "--body", "The review starts.", "--parent", parent).thread(t).ConversationID

	in, write := io.Pipe()
	out, publish := io.Pipe()
	root := newRootCommand(publish, io.Discard)
	root.SetIn(in)
	root.SetArgs(append([]string{"mail", "sync", "--json"}, asFounder...))
	done := make(chan error, 1)
	go func() {
		done <- root.ExecuteContext(ctx)
		_ = publish.Close()
	}()
	lines := make(chan map[string]any, 64)
	go func() {
		defer close(lines)
		dec := json.NewDecoder(out)
		for {
			var line map[string]any
			if dec.Decode(&line) != nil {
				return
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() { _ = write.Close(); _ = out.Close() })
	// until reads lines up to the first that want takes, and gives them all.
	until := func(what string, want func(map[string]any) bool) []map[string]any {
		t.Helper()
		var read []map[string]any
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatalf("mail sync ended before the %s; its lines: %v", what, read)
				}
				read = append(read, line)
				if want(line) {
					return read
				}
			case <-ctx.Done():
				t.Fatalf("no %s: %v; lines: %v", what, ctx.Err(), read)
			}
		}
	}
	isThreadOf := func(conversation string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			thread, _ := line["thread"].(map[string]any)
			return line["type"] == "thread" && thread["conversation_id"] == conversation
		}
	}
	until("synced line", func(line map[string]any) bool { return line["type"] == "synced" })

	// The thread as the person's own client folds it.
	folded := func() map[string]any {
		t.Helper()
		out := run(append([]string{"mail", "threads", "--state"}, asFounder...)...)
		var page struct {
			Conversations []map[string]any `json:"conversations"`
		}
		if out.exit != 0 || json.Unmarshal(out.stdout, &page) != nil {
			t.Fatalf("threads --state: exit %d: %s %s", out.exit, out.stdout, out.stderr)
		}
		for _, item := range page.Conversations {
			if item["conversation_id"] == child {
				state, _ := item["thread"].(map[string]any)
				return state
			}
		}
		t.Fatalf("no thread %s in threads --state", child)
		return nil
	}

	for _, act := range []struct{ verb, body string }{{"resolve", "Resolved."}, {"reopen", "Reopened."}} {
		agent(act.verb, child).thread(t)
		acted := time.Now()
		read := until("thread line after the "+act.verb, isThreadOf(child))
		if took := time.Since(acted); took > 5*time.Second {
			t.Fatalf("the %s came %s after the command ended", act.verb, took)
		}
		if len(read) < 2 {
			t.Fatalf("the %s printed %v", act.verb, read)
		}
		notice, _ := read[len(read)-2]["mail"].(map[string]any)
		if read[len(read)-2]["type"] != "mail" || notice["body"] != act.body || notice["conversation_id"] != child {
			t.Fatalf("the %s printed %v; want its mail line just before its thread line", act.verb, read)
		}
		if notice["signed_payload"] != nil || notice["signature"] != nil {
			t.Fatalf("the notice's mail line has its evidence: %v", notice)
		}
		thread, _ := read[len(read)-1]["thread"].(map[string]any)
		state, _ := thread["thread"].(map[string]any)
		if state["resolved"] != (act.verb == "resolve") || state["parent_conversation_id"] != parent {
			t.Fatalf("the thread line after the %s: %v", act.verb, thread)
		}
		// As every thread line: the title that the client checked, and
		// nothing that nobody checked.
		if thread["title"] != "Review of the fix" || thread["subject"] != nil || thread["last_message_preview"] != nil || thread["last_message_from"] != nil {
			t.Fatalf("the thread line after the %s has unchecked words, or no checked title: %v", act.verb, thread)
		}
		if want := folded(); !reflect.DeepEqual(state, want) {
			t.Fatalf("the thread line after the %s has the state\n%v\nand threads --state folds\n%v", act.verb, state, want)
		}
	}

	// A resolve whose words changed in transit fails its check: it is a
	// withheld line, and the next synced line comes with no state line.
	tamper.Store(true)
	resolved := agent("resolve", child).thread(t)
	read := until("withheld line of the tampered resolve", func(line map[string]any) bool {
		return line["type"] == "withheld" && line["message_id"] == resolved.MessageID
	})
	read = append(read, until("synced line after it", func(line map[string]any) bool { return line["type"] == "synced" })...)
	for _, line := range read {
		if isThreadOf(child)(line) {
			if thread, _ := line["thread"].(map[string]any); thread["thread"] != nil {
				t.Fatalf("a resolve that failed its check printed its thread's state: %v", read)
			}
		}
		if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" && mail["message_id"] == resolved.MessageID {
			t.Fatalf("a resolve that failed its check printed its mail line: %v", read)
		}
	}
	tamper.Store(false)

	_ = write.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
