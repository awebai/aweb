package awid

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// staleConnServer is a real HTTP/1.1 server on a loopback socket. It answers
// with keep-alive, except that on its first connection it reads the first
// request for stalePath and closes the connection before any response byte:
// what a server's idle timer does when it fires as a pooled connection is
// reused (aweb-adzj.34). Every later connection is served normally.
type staleConnServer struct {
	listener  net.Listener
	stalePath string
	mu        sync.Mutex
	seen      []string // "conn<n> METHOD path" for every request read
}

func newStaleConnServer(t *testing.T, stalePath string) *staleConnServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &staleConnServer{listener: listener, stalePath: stalePath}
	t.Cleanup(func() { _ = listener.Close() })
	go s.serve()
	return s
}

func (s *staleConnServer) url() string { return "http://" + s.listener.Addr().String() }

func (s *staleConnServer) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func (s *staleConnServer) serve() {
	for n := 1; ; n++ {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handle(n, conn)
	}
}

func (s *staleConnServer) handle(n int, conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		s.mu.Lock()
		s.seen = append(s.seen, fmt.Sprintf("conn%d %s %s", n, req.Method, req.URL.Path))
		s.mu.Unlock()
		if n == 1 && req.URL.Path == s.stalePath {
			return // the idle close: the request was read, no response is written
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"); err != nil {
			return
		}
	}
}

// stalePooledRequest warms the client's pool on the first connection with a
// GET and a POST (whose first use also probes /health for request
// compression), then sends method path with body on that connection again,
// where the server closes it before answering.
func stalePooledRequest(t *testing.T, method, path string, body any) (*staleConnServer, error) {
	t.Helper()
	oldBaseDelay := apiTransientRetryBaseDelay
	t.Cleanup(func() { apiTransientRetryBaseDelay = oldBaseDelay })
	apiTransientRetryBaseDelay = 0
	server := newStaleConnServer(t, path)
	t.Cleanup(func() { ForgetRequestCompression(server.url()) })
	client, err := New(server.url())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Get(ctx, "/v1/warm", nil); err != nil {
		t.Fatalf("warm GET: %v", err)
	}
	if err := client.Post(ctx, "/v1/warm", map[string]any{}, nil); err != nil {
		t.Fatalf("warm POST: %v", err)
	}
	return server, client.Do(ctx, method, path, body, nil)
}

const warmed = "conn1 GET /v1/warm conn1 GET /health conn1 POST /v1/warm "

// requireRequests compares what the server read, space-joined, with want.
func requireRequests(t *testing.T, server *staleConnServer, want string) {
	t.Helper()
	got := strings.Join(server.requests(), " ")
	if got != want {
		t.Fatalf("server read %q, want %q", got, want)
	}
}

// A safe request that meets a pooled connection the server closed is sent
// again on a fresh connection, and the caller sees only the answer.
func TestStalePooledConnectionRetriesASafeRequest(t *testing.T) {
	server, err := stalePooledRequest(t, http.MethodGet, "/v1/conversations", nil)
	if err != nil {
		t.Fatalf("GET on a stale pooled connection: %v", err)
	}
	requireRequests(t, server, warmed+"conn1 GET /v1/conversations conn2 GET /v1/conversations")
}

// A mail send that names its message ID is sent again on a fresh connection:
// the server keeps one delivery per message ID.
func TestStalePooledConnectionRetriesAnIdempotentSend(t *testing.T) {
	send := map[string]any{"message_id": "6f6ebcac-cf5f-440d-b8b9-e68961a292b5", "to_alias": "bob", "body": "hello"}
	server, err := stalePooledRequest(t, http.MethodPost, "/v1/messages", send)
	if err != nil {
		t.Fatalf("send on a stale pooled connection: %v", err)
	}
	requireRequests(t, server, warmed+"conn1 POST /v1/messages conn2 POST /v1/messages")
}

// Any other unsafe request is not sent again: the server may have applied
// it, so the caller gets the transport error and decides.
func TestStalePooledConnectionDoesNotRetryAnUnsafeRequest(t *testing.T) {
	server, err := stalePooledRequest(t, http.MethodPost, "/v1/messages/6f6ebcac-cf5f-440d-b8b9-e68961a292b5/ack", map[string]any{})
	if err == nil {
		t.Fatal("an unsafe request on a stale pooled connection reported success")
	}
	requireRequests(t, server, warmed+"conn1 POST /v1/messages/6f6ebcac-cf5f-440d-b8b9-e68961a292b5/ack")
}
