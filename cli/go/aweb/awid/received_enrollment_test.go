package awid

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type receivedEnrollmentTransport func(*http.Request) (*http.Response, error)

func (f receivedEnrollmentTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The answer that proved a key says the enrollment for a minute; then the same
// registry is asked again.
func TestTheAnswerThatProvedAKeySaysTheEnrollmentForAMinute(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	reads := 0
	registry := NewRegistryResolver(&http.Client{Transport: receivedEnrollmentTransport(func(request *http.Request) (*http.Response, error) {
		reads++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"did_aw":"did:aw:sender","current_did_key":"did:key:sender","id_tree":{"enrolled":false}}`))}, nil
	})}, nil)
	routeUntrustedResolverRegistriesToInjectedClient(registry)
	registry.Now = func() time.Time { return now }
	if err := registry.SetFallbackRegistryURL("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	url, scoped, err := registry.receivedRegistry(context.Background(), "selected:example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.resolveKeyFresh(context.Background(), url, "did:aw:sender", true); err != nil {
		t.Fatal(err)
	}
	proof := keyProof{registry: scoped, url: url}
	for _, c := range []struct{ age, reads int }{{0, 1}, {60, 1}, {61, 2}, {62, 2}} {
		now = time.Date(2026, 10, 30, 0, 0, c.age, 0, time.UTC)
		if got := proof.enrollment(context.Background(), "did:aw:sender"); got.State != "not_enrolled" || reads != c.reads {
			t.Fatalf("after %d s: %+v, %d reads, want %d", c.age, got, reads, c.reads)
		}
	}
	if got := proof.enrollment(context.Background(), "did:aw:other"); got.State != "unknown" {
		t.Fatalf("an answer about another ID: %+v", got)
	}
}
