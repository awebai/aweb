package wake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// A sender whose mail cannot be checked now stands ahead of nobody: thirty of
// theirs come before the mail of a sender who is well. Theirs come out when they
// can be checked, also when the broker was started again in between, and are
// marked read only then.
func TestMailThatCannotBeCheckedIsSetAside(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) { testMailIsSetAside(t, restart) })
	}
}

func testMailIsSetAside(t *testing.T, restart bool) {
	const others = 30
	var recovered atomic.Bool
	var mu sync.Mutex
	opened, acked := []string{}, map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/events/stream":
			after := r.URL.Query().Get("after")
			mu.Lock()
			opened = append(opened, after)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, sseEvent("connected", "{}"))
			from := 0
			if after == "" {
				fmt.Fprint(w, sseEvent("cursor", `{"cursor":"at-0","reset":true}`))
			} else {
				_, _ = fmt.Sscanf(after, "at-%d", &from)
			}
			for i := from; i <= others; i++ {
				fmt.Fprint(w, sseEvent("actionable_mail", fmt.Sprintf(`{"message_id":"mail-%d","cursor":"at-%d"}`, i, i+1)))
			}
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case r.URL.Path == "/v1/messages/inbox":
			id := r.URL.Query().Get("message_id")
			mu.Lock()
			read := acked[id] > 0
			mu.Unlock()
			if id == "" || read {
				_, _ = fmt.Fprint(w, `{"messages":[]}`)
				return
			}
			message := signedWakeMessage(t, "mail", map[string]any{"message_id": id, "conversation_id": "conv-" + id, "from_agent_id": "agent-bob",
				"from_alias": "bob", "subject": "s", "body": "text of " + id + ".", "priority": "normal", "created_at": "2026-01-01T00:00:00Z"})
			if id != fmt.Sprintf("mail-%d", others) && !recovered.Load() {
				row := message["sender_membership"].(map[string]any)
				delete(row, "member_did_key")
				delete(row, "member_alias")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{message}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			mu.Lock()
			acked[strings.Split(r.URL.Path, "/")[3]]++
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	cfg, _, cursor := cursorBrokerFixture(t, root, server.URL, frameworktest.Write(t, writeFakeOATS(t, root, inputPath)))
	input := func() string { data, _ := os.ReadFile(inputPath); return string(data) }
	within := func(what string, limit time.Duration, done func() bool) time.Duration {
		t.Helper()
		started := time.Now()
		for !done() {
			if time.Since(started) > limit {
				mu.Lock()
				defer mu.Unlock()
				t.Fatalf("%s: not within %s; the stream was opened at %q; read: %d; typed:\n%.1500s", what, limit, opened, len(acked), input())
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(started)
	}

	broker, stop := liveBroker(t, cfg)
	defer func() { stop() }()
	last := fmt.Sprintf("mail-%d", others)
	t.Logf("the mail behind them came after %s", within("the mail behind them", 60*time.Second, func() bool { return strings.Contains(input(), "text of "+last+".") }))
	within("the cursor behind them all", 10*time.Second, func() bool { at, _ := readWakeCursor(cursor); return at == fmt.Sprintf("at-%d", others+1) })
	within("the line for the agent", 30*time.Second, func() bool { return strings.Contains(input(), "30 whose sender cannot be checked now") })
	mu.Lock()
	// The stream opens without a position until the worker is ready, and never again from before a mail that waits.
	if strings.Join(opened, "") != "" || len(acked) != 1 || acked[last] != 1 {
		t.Fatalf("the stream was opened at %q, and read: %v", opened, acked)
	}
	mu.Unlock()
	if text := input(); strings.Count(text, "were not shown") != 1 || strings.Contains(text, "claimed sender") || strings.Contains(text, "text of mail-0.") {
		t.Fatalf("typed:\n%s", text)
	}
	if restart {
		stop()
		waitForBrokerEnd(t, broker)
		_, stop = liveBroker(t, cfg)
	}
	recovered.Store(true)
	within("all of them, once they can be checked", 90*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(acked) == others+1
	})
	for i := 0; i <= others; i++ {
		if got := strings.Count(input(), fmt.Sprintf("text of mail-%d.", i)); got != 1 {
			t.Fatalf("mail-%d was shown %d times", i, got)
		}
	}
}

func waitForBrokerEnd(t *testing.T, broker *Broker) {
	t.Helper()
	broker.mu.Lock()
	runners := make([]*instanceRunner, 0, len(broker.instances))
	for _, runner := range broker.instances {
		runners = append(runners, runner)
	}
	broker.mu.Unlock()
	for _, runner := range runners {
		select {
		case <-runner.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the runner did not end")
		}
	}
}
