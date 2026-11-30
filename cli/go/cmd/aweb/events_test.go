package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Copied from aw's events stream tests (cmd/aw/events_test.go,
// events_reconnect_test.go), run against a standing home bound to the test
// service under a mount.

const eventsConnected = "event: connected\ndata: {\"agent_id\":\"a-1\",\"team_id\":\"backend:awebai.org\"}\n\n"

func eventsMail(messageID, subject string) string {
	return fmt.Sprintf("event: actionable_mail\ndata: {\"message_id\":%q,\"from_alias\":\"alice\",\"from_address\":\"acme.com/alice\",\"subject\":%q,\"wake_mode\":\"prompt\",\"unread_count\":2}\n\n", messageID, subject)
}

// eventsAbruptClose writes an SSE prologue and then kills the connection
// without a terminating chunk, which reaches the client as "unexpected EOF".
func eventsAbruptClose(t *testing.T, w http.ResponseWriter, events ...string) {
	t.Helper()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		t.Fatal("test server does not support hijacking")
	}
	conn, buf, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("hijack: %v", err)
	}
	fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
	for _, ev := range events {
		fmt.Fprintf(buf, "%x\r\n%s\r\n", len(ev), ev)
	}
	_ = buf.Flush()
	_ = conn.Close()
}

// eventsServe writes events on an open stream and then ends it cleanly.
func eventsServe(t *testing.T, w http.ResponseWriter, events ...string) {
	t.Helper()
	flusher, ok := w.(http.Flusher)
	if !ok {
		t.Fatal("no flusher")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	for _, ev := range events {
		fmt.Fprint(w, ev)
		flusher.Flush()
	}
}

// eventsService serves the event stream under /mount, refusing any stream
// request without the team certificate the standing binding signs with.
func eventsService(t *testing.T, stream func(open int64, w http.ResponseWriter, r *http.Request)) (*atomic.Int64, string) {
	t.Helper()
	var opens atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/mount/v1/events/stream"):
			if r.Header.Get("X-AWID-Team-Certificate") == "" {
				t.Errorf("a stream request without the team certificate")
			}
			stream(opens.Add(1), w, r)
		case r.URL.Path == "/mount/v1/agents/heartbeat":
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected path=%s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return &opens, server.URL + "/mount"
}

// runEvents runs `aweb events stream` for a home bound to base.
func runEvents(t *testing.T, base string, timeoutSeconds int, extra ...string) (string, error) {
	t.Helper()
	w := newWakeWorld(t)
	seat := w.boundSeat("seat", base, base)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds+60)*time.Second)
	defer cancel()
	args := append([]string{"--identity-home", seat, "events", "stream", "--timeout", fmt.Sprint(timeoutSeconds)}, extra...)
	cmd := exec.CommandContext(ctx, awebBinary(t), args...)
	cmd.Dir = w.instance
	cmd.Env = []string{"HOME=" + w.home, "PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func eventLines(output string) []map[string]any {
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ev); err == nil {
			events = append(events, ev)
		}
	}
	return events
}

func TestEventsStreamPrintsEventsAsJSON(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, eventsMail("m-1", "hello"))
	})
	output, err := runEvents(t, base, 3, "--json")
	if err != nil {
		t.Fatalf("events stream: %v\n%s", err, output)
	}
	events := eventLines(output)
	var mail map[string]any
	for _, ev := range events {
		if ev["message_id"] == "m-1" {
			mail = ev
		}
	}
	if mail == nil || mail["type"] != "actionable_mail" || mail["subject"] != "hello" {
		t.Fatalf("the mail event was not printed as JSON:\n%s", output)
	}
}

func TestEventsStreamPrintsEventsAsText(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, eventsMail("m-1", "hello"))
	})
	output, err := runEvents(t, base, 3)
	if err != nil {
		t.Fatalf("events stream: %v\n%s", err, output)
	}
	if !strings.Contains(output, "[connected] agent_id=a-1 team_id=backend:awebai.org") ||
		!strings.Contains(output, `[actionable_mail] from=acme.com/alice wake_mode=prompt unread=2 message_id=m-1 subject="hello"`) {
		t.Fatalf("text output:\n%s", output)
	}
}

// A stream cut mid-chunk is a reconnect, and the next stream delivers what
// the cut one never carried, printed once.
func TestEventsStreamReconnectsAfterAStreamIsCut(t *testing.T) {
	opens, base := eventsService(t, func(open int64, w http.ResponseWriter, _ *http.Request) {
		if open == 1 {
			eventsAbruptClose(t, w, eventsConnected)
			return
		}
		eventsServe(t, w, eventsConnected, eventsMail("m-after-cut", "survived"))
	})
	output, err := runEvents(t, base, 4, "--json")
	if err != nil {
		t.Fatalf("events stream exited non-zero after a cut stream (%v):\n%s", err, output)
	}
	if opens.Load() < 2 {
		t.Fatalf("the client opened %d stream(s); it must reconnect after a cut", opens.Load())
	}
	n := 0
	for _, ev := range eventLines(output) {
		if ev["message_id"] == "m-after-cut" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the reconnected stream's event was printed %d times:\n%s", n, output)
	}
}

func TestEventsStreamStopsWhenTheServerRefusesTheStream(t *testing.T) {
	opens, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"detail":"certificate revoked"}`)
	})
	output, err := runEvents(t, base, 4, "--json")
	if err == nil {
		t.Fatalf("events stream exited zero after a refused stream:\n%s", output)
	}
	if opens.Load() != 1 {
		t.Fatalf("the client opened %d stream(s) against a refusal; it must stop after the first", opens.Load())
	}
}

func TestEventsStreamStopsAndNamesAMalformedFrame(t *testing.T) {
	opens, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, "event: actionable_mail\ndata: {not json\n\n")
	})
	output, err := runEvents(t, base, 4, "--json")
	if err == nil || !strings.Contains(output, "invalid character") {
		t.Fatalf("a malformed frame: err %v\n%s", err, output)
	}
	if opens.Load() != 1 {
		t.Fatalf("the client opened %d streams after a malformed frame", opens.Load())
	}
}

// A home with no verified binding is refused before any request.
func TestEventsStreamRefusesAHomeWithoutABinding(t *testing.T) {
	w := newWakeWorld(t)
	r := w.run("", "--identity-home", w.verifiedHome("seat"), "events", "stream", "--timeout", "2")
	if r.exit == 0 {
		t.Fatalf("an unbound home streamed: stdout %q stderr %q", r.stdout, r.stderr)
	}
}
