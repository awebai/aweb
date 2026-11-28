package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/awid"
)

// A real-server world forgets what this test process learned about its
// server's request compression when it ends. Without that, a later test
// server given the same loopback port receives gzip bodies it never
// advertised (vm-3ada7934: TestHostedRosterRunsNativeChildExchange read
// '\x1f' after the rotation tests ran in the same process).
func TestRealServerWorldForgetsRequestCompressionForItsAddress(t *testing.T) {
	var serverURL string
	t.Run("world", func(t *testing.T) {
		world := newRealCommandWorld(t)
		serverURL = world.Stack.ServerURL
		request, err := http.NewRequestWithContext(world.Context, http.MethodPost, serverURL+"/health", bytes.NewReader([]byte(`{"probe":true}`)))
		if err != nil {
			t.Fatal(err)
		}
		response, err := awid.DoServerRequest(&http.Client{Timeout: 10 * time.Second}, request, serverURL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	})

	// The cache is keyed by the server's base URL, not by whoever listens
	// there. A replacement server on any free port, reached by dialling it
	// for the ended world's URL, sees what the process remembers for that
	// URL without the world's port having to be free again.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	replacement := listener.Addr().String()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, replacement)
		},
	}}
	var mu sync.Mutex
	var discoveries int
	encodings := make(chan string, 4)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/health" {
			mu.Lock()
			discoveries++
			mu.Unlock()
		}
		if r.Method == http.MethodPost {
			encodings <- r.Header.Get("Content-Encoding")
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); awid.ForgetRequestCompression(serverURL) })

	request, err := http.NewRequest(http.MethodPost, serverURL+"/v1/anything", bytes.NewReader([]byte(`{"plain":true}`)))
	if err != nil {
		t.Fatal(err)
	}
	response, err := awid.DoServerRequest(client, request, serverURL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	encoding := <-encodings
	// A plain body alone also follows a remembered refusal, such as a failed
	// /health; only a fresh discovery shows nothing about the ended world was
	// reused, whichever answer it had cached.
	mu.Lock()
	defer mu.Unlock()
	if discoveries != 1 {
		t.Fatalf("a server reached at the ended world's URL received %d GET /health, want 1 fresh discovery", discoveries)
	}
	if encoding != "" {
		t.Fatalf("a server reached at the ended world's URL received Content-Encoding %q it never advertised", encoding)
	}
}
