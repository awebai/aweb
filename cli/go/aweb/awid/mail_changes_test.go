package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// mailChangesServer serves the participant stream: each open sends ready,
// then hint if it is not empty, and stays open until the client leaves, as a
// stream does until its deadline. Each open's time goes to opens.
func mailChangesServer(t *testing.T, hint string, read http.HandlerFunc) (*httptest.Server, <-chan time.Time) {
	t.Helper()
	opens := make(chan time.Time, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages/changes" {
			read(w, r)
			return
		}
		opens <- time.Now()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "event: ready\ndata: {}\n\n")
		if hint != "" {
			fmt.Fprintf(w, "event: mail_change\ndata: %s\n\n", hint)
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	return server, opens
}

// watch runs WatchMailChanges until it has opened the stream `count` times,
// and returns the gaps between the opens.
func watch(t *testing.T, client *Client, opens <-chan time.Time, count int, apply func(context.Context, InboxMessage) error, checkpoint func(string, bool) error) []time.Duration {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.WatchMailChanges(ctx, "", apply, checkpoint, nil, nil) }()
	var times []time.Time
	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()
	for len(times) < count {
		select {
		case opened := <-opens:
			times = append(times, opened)
		case err := <-done:
			t.Fatalf("the watch ended after %d opens: %v", len(times), err)
		case <-timeout.C:
			t.Fatalf("the watch opened %d times, want %d", len(times), count)
		}
	}
	cancel()
	<-done
	var gaps []time.Duration
	for i := 1; i < len(times); i++ {
		gaps = append(gaps, times[i].Sub(times[i-1]))
	}
	return gaps
}

// A generation that reaches its own deadline ended as generations do: the
// next opens a second later, every time, however quiet the mail is
// (aweb-aegm.13). The server ends a stream at the same deadline, so the
// client mostly sees its deadline pass, not the server's close.
func TestMailWatchRenewsAfterASecondWhenAGenerationReachesItsDeadline(t *testing.T) {
	lifetime := mailChangeLifetime
	mailChangeLifetime = 300 * time.Millisecond
	t.Cleanup(func() { mailChangeLifetime = lifetime })
	server, opens := mailChangesServer(t, "", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	gaps := watch(t, client, opens, 4, func(context.Context, InboxMessage) error {
		t.Error("nothing to apply")
		return nil
	}, func(string, bool) error { return nil })
	for i, gap := range gaps {
		if gap > mailChangeLifetime+1500*time.Millisecond {
			t.Fatalf("generation %d reopened %s after the previous one opened (all: %v), want its lifetime and a second", i+2, gap, gaps)
		}
	}
}

// A row whose verification is only stale is retried, not applied, and each
// retry that moves nothing waits longer than the one before.
func TestMailWatchRetriesAStaleRowAndBacksOff(t *testing.T) {
	lifetime := mailChangeLifetime
	mailChangeLifetime = time.Minute
	t.Cleanup(func() { mailChangeLifetime = lifetime })
	senderPub, senderPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderDID := ComputeDIDKey(senderPub)
	const messageID, conversationID = "6f1c3c1e-8d3a-4c51-9a63-2b0f9b7d4e01", "0a8a5d43-3f6e-4b7e-8c1d-7e2a9b4c5d60"
	env := &MessageEnvelope{
		From: "myco/stale-bot", FromDID: senderDID, To: "myco/monitor", Type: "mail",
		Subject: "hello", Body: "stale evidence", Timestamp: "2026-02-22T00:00:00Z",
		MessageID: messageID, ConversationID: conversationID,
	}
	signature, err := SignMessage(senderPriv, env)
	if err != nil {
		t.Fatal(err)
	}
	hint, err := json.Marshal(MailChange{MessageID: messageID, ConversationID: conversationID, RecipientKey: "did:key:zMonitor", Seq: 1, Cursor: "after-the-stale-row"})
	if err != nil {
		t.Fatal(err)
	}
	var reads sync.Map
	server, opens := mailChangesServer(t, string(hint), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages/"+messageID {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		reads.Store(time.Now(), true)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message_id": messageID, "conversation_id": conversationID,
			"from_alias": "myco/stale-bot", "from_address": "myco/stale-bot",
			"to_alias": "myco/monitor", "to_address": "myco/monitor",
			"subject": "hello", "body": "stale evidence", "priority": "normal",
			"created_at": "2026-02-22T00:00:00Z", "from_did": senderDID,
			"signature": signature, "signing_key_id": senderDID,
		})
	})
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client.SetPinStore(NewPinStore(), "")
	// The sender's identity cannot be read now: the row is stale.
	client.SetResolver(stubIdentityResolver{resolve: func(context.Context, string) (*ResolvedIdentity, error) {
		return nil, context.DeadlineExceeded
	}})
	gaps := watch(t, client, opens, 3, func(_ context.Context, row InboxMessage) error {
		t.Errorf("a stale row was applied: %s %s", row.MessageID, row.VerificationStatus)
		return nil
	}, func(cursor string, incomplete bool) error {
		if cursor == "after-the-stale-row" {
			t.Error("the cursor moved past a stale row")
		}
		return nil
	})
	if gaps[1] < gaps[0]+500*time.Millisecond {
		t.Fatalf("retries of a stale row did not wait longer each time: %v", gaps)
	}
	count := 0
	reads.Range(func(any, any) bool { count++; return true })
	// The watch stops as the third attempt opens, before that attempt reads.
	if count < 2 {
		t.Fatalf("the stale row was read %d times, want once per finished attempt", count)
	}
}
