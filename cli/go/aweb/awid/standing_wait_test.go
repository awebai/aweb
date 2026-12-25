package awid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A service that has just started refuses everybody until it has read their
// registry's feed. A request waits for that, also a first mail, which is never
// sent again after any other failure.
func TestARequestWaitsForAServiceThatCannotCheckItsCallerYet(t *testing.T) {
	const cannotCheck = `{"detail":{"code":"standing_unavailable","message":"Member standing cannot be checked right now. Retry shortly."}}`
	var bodies []string
	refusals, retryAfter, refusal := 0, "0", cannotCheck
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			return // The client asks what the service can read.
		}
		data, _ := ReadAllBounded(r.Body, MaxResponseSize)
		bodies = append(bodies, string(data))
		if len(bodies) <= refusals {
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(refusal))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	first := map[string]any{"message_id": "m-1", "new_conversation": true}
	for _, c := range []struct {
		what                 string
		refusals             int
		retryAfter, refusal  string
		within               time.Duration
		tries                int
		succeeds, saysItOnce bool
	}{
		{"until it can", 5, "0", cannotCheck, time.Minute, 6, true, true},
		{"but not for ever", 100, "0", cannotCheck, time.Minute, 1 + standingMaxWaits, false, true},
		{"nor longer than its own time", 100, "5", cannotCheck, 2 * time.Second, 1, false, false},
		{"nor as long as it may be told", 100, "3600", cannotCheck, time.Minute, 1, false, false},
		{"nor for another refusal", 100, "0", `{"detail":{"code":"grant_freshness_unavailable","message":"x"}}`, time.Minute, 1, false, false},
	} {
		bodies, refusals, retryAfter, refusal = nil, c.refusals, c.retryAfter, c.refusal
		ctx, cancel := context.WithTimeout(context.Background(), c.within)
		var out map[string]any
		said := captureStderrForTest(t, func() { err = client.Post(ctx, "/v1/messages", first, &out) })
		cancel()
		if (err == nil) != c.succeeds || len(bodies) != c.tries {
			t.Errorf("%s: %d tries, %v", c.what, len(bodies), err)
		}
		if times := strings.Count(said, "The service cannot check your ID yet; waiting."); (times == 1) != c.saysItOnce || times > 1 {
			t.Errorf("%s: it says %q", c.what, said)
		}
		if gaveUp := strings.Contains(said, "Whoever runs it finds the reason in its log."); gaveUp != (c.tries == 1+standingMaxWaits) {
			t.Errorf("%s: it says %q", c.what, said)
		}
		for _, body := range bodies {
			if body != bodies[0] {
				t.Errorf("%s: the tries differ: %q", c.what, bodies)
			}
		}
		if status, _ := HTTPStatusCode(err); !c.succeeds && status != http.StatusServiceUnavailable {
			t.Errorf("%s: the refusal is lost: %v", c.what, err)
		}
	}
}
