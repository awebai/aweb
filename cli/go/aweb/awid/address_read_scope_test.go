package awid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Within one received-message read an address is asked for once: the
// registry's answer, the address or a 404, serves every row. A read that
// failed is no answer, and the next row asks again. Another read asks anew.
func TestAddressReadScopeSharesAnswersAndNotFailures(t *testing.T) {
	const domain = "acme.com"
	status, asked := http.StatusOK, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/namespaces/"+domain+"/addresses/alice" {
			t.Errorf("path=%q", r.URL.Path)
		}
		asked++
		if status != http.StatusOK {
			http.Error(w, "refused", status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "addr-1", "domain": domain, "name": "alice", "did_aw": "did:aw:alice"})
	}))
	t.Cleanup(server.Close)
	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache[domain] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	// read is what a row gets: the HTTP status of its answer.
	read := func(ctx context.Context) int {
		t.Helper()
		address, err := resolver.resolveAddressForRead(ctx, domain, "alice", true)
		if err == nil {
			if address.response.DIDAW != "did:aw:alice" {
				t.Fatalf("the address: %+v", address.response)
			}
			return http.StatusOK
		}
		code, ok := HTTPStatusCode(err)
		if !ok {
			t.Fatal(err)
		}
		return code
	}

	for _, tc := range []struct{ status, requests int }{
		{http.StatusOK, 1}, {http.StatusNotFound, 1}, {http.StatusInternalServerError, 3},
	} {
		status, asked = tc.status, 0
		scope := WithSenderRosterRead(t.Context())
		for range 3 {
			if got := read(scope); got != tc.status {
				t.Fatalf("a row got %d, want %d", got, tc.status)
			}
		}
		if asked != tc.requests {
			t.Errorf("three rows answered %d asked the registry %d times, want %d", tc.status, asked, tc.requests)
		}
	}

	// A scope recovers from a failed read, and a new scope asks again.
	scope := WithSenderRosterRead(t.Context())
	status = http.StatusInternalServerError
	read(scope)
	status, asked = http.StatusOK, 0
	if read(scope) != http.StatusOK || read(scope) != http.StatusOK || read(WithSenderRosterRead(t.Context())) != http.StatusOK || asked != 2 {
		t.Errorf("after a failed read: %d requests, want one for its scope and one for the next", asked)
	}
}
