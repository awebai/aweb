package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// compressionCacheKeys is the set of server bases this process has
// recorded a compression answer for.
func compressionCacheKeys() map[string]bool {
	keys := map[string]bool{}
	requestCompressionServers.Range(func(key, _ any) bool {
		keys[key.(string)] = true
		return true
	})
	return keys
}

// A fixture that teaches the process "gzip" for a server must forget it
// before the server's port can go to another test's server; otherwise that
// server receives gzipped bodies it never advertised (aweb-aeha: the bare
// alias send test read to_alias=<nil> from a body it could not decode).
// Not parallel: no other test adds entries while this one compares them.
func TestCompressionFixturesForgetTheirServers(t *testing.T) {
	before := compressionCacheKeys()
	t.Run("reused base", TestForgetRequestCompressionProbesAReusedBaseAgain)
	var leaked []string
	for key := range compressionCacheKeys() {
		if !before[key] {
			leaked = append(leaked, key)
		}
	}
	if len(leaked) == 0 {
		return
	}
	// What the leak does to the next server on that port: the bare alias
	// send test's handler, which reads the body as JSON.
	for _, base := range leaked {
		ForgetRequestCompression(base)
	}
	for _, base := range leaked {
		parsed, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", parsed.Host)
		if err != nil {
			t.Fatalf("leaked %v; port %s not free to show its effect: %v", leaked, parsed.Host, err)
		}
		requestCompressionServers.Store(base, enabledCompressionSupport())
		alias := sendBareAliasThrough(t, listener)
		ForgetRequestCompression(base)
		t.Fatalf("leaked compression for %v after the fixture's server closed; the next server on %s read to_alias=%v", leaked, parsed.Host, alias)
	}
}

func enabledCompressionSupport() *requestCompressionSupport {
	support := &requestCompressionSupport{ready: make(chan struct{})}
	support.enabled.Store(true)
	close(support.ready)
	return support
}

// sendBareAliasThrough serves the bare alias send test's handler on listener
// and answers the to_alias it read.
func sendBareAliasThrough(t *testing.T, listener net.Listener) any {
	t.Helper()
	var gotBody map[string]any
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveUnadvertisedHealth(w, r) {
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode(map[string]string{"message_id": "msg-1", "status": "delivered", "delivered_at": "2026-02-22T00:00:00Z"})
	}))
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	defer server.Close()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	c.SetAddress("myco/alice")
	if _, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAlias: "bob", Body: "hello"}); err != nil {
		t.Fatal(err)
	}
	return gotBody["to_alias"]
}
