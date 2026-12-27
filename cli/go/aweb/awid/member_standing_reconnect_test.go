package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type reconnectingSource struct{ renewed, reconnected int }

func (s *reconnectingSource) Statements(context.Context) ([]json.RawMessage, error) {
	return []json.RawMessage{json.RawMessage(`{"s":1}`)}, nil
}
func (s *reconnectingSource) Renew() { s.renewed++ }
func (s *reconnectingSource) ReconnectForStanding(context.Context) bool {
	s.reconnected++
	return true
}

// A standing_denied refusal asks a source that can reconnect to do so, once,
// before the one retry; standing_invalid and standing_required only renew
// (aweb-adyx.43.3.1).
func TestOnlyAStandingDenialAsksTheSourceToReconnect(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code      string
		reconnect int
	}{{"standing_denied", 1}, {"standing_invalid", 0}, {"standing_required", 0}} {
		t.Run(tc.code, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				w.Header().Set("Content-Type", "application/json")
				if requests == 1 {
					status := http.StatusUnauthorized
					if tc.code == "standing_denied" {
						status = http.StatusForbidden
					}
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"detail":{"code":"` + tc.code + `","message":"no"}}`))
					return
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			client, err := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "starter"))
			if err != nil {
				t.Fatal(err)
			}
			source := &reconnectingSource{}
			client.SetMemberStandingSource(source)
			var out map[string]any
			if err := client.Get(context.Background(), "/v1/team", &out); err != nil {
				t.Fatalf("the retried request: %v", err)
			}
			if requests != 2 || source.renewed != 1 || source.reconnected != tc.reconnect {
				t.Fatalf("requests %d, renewed %d, reconnected %d; want 2, 1, %d", requests, source.renewed, source.reconnected, tc.reconnect)
			}
		})
	}
}

// A server that refuses the new statement too is asked no third time.
func TestAStandingRefusedAgainIsNotAskedForever(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":{"code":"standing_invalid","message":"no"}}`))
	}))
	defer server.Close()
	client, err := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "starter"))
	if err != nil {
		t.Fatal(err)
	}
	source := &reconnectingSource{}
	client.SetMemberStandingSource(source)
	var out map[string]any
	if err := client.Get(context.Background(), "/v1/team", &out); err == nil {
		t.Fatal("a refused request succeeded")
	}
	if requests != 2 || source.renewed != 1 {
		t.Fatalf("requests %d, renewed %d; want 2, 1", requests, source.renewed)
	}
}
