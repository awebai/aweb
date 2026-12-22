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
	"sync/atomic"
	"testing"
	"time"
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
	return newStaleConnServerOn(t, listenLoopback(t), stalePath)
}

func newStaleConnServerOn(t *testing.T, listener net.Listener, stalePath string) *staleConnServer {
	t.Helper()
	s := &staleConnServer{listener: listener, stalePath: stalePath}
	forgetCompressionOfEarlierServers(t, s.url())
	t.Cleanup(func() { _ = listener.Close() })
	go s.serve()
	return s
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

// forgetCompressionOfEarlierServers drops what this process learned about
// request compression at serverURL's origin, before the server's first
// request and again after its test: an earlier test's server may have had
// this port, and the probe these tests count would then be skipped
// (aweb-adyx.44.1.1).
func forgetCompressionOfEarlierServers(t *testing.T, serverURL string) {
	t.Helper()
	ForgetRequestCompression(serverURL)
	t.Cleanup(func() { ForgetRequestCompression(serverURL) })
}

// rememberCompressionOfAnEarlierServer leaves what an earlier test's server
// on serverURL's port would have taught this process: compression probed,
// and not accepted.
func rememberCompressionOfAnEarlierServer(serverURL string) {
	support := &requestCompressionSupport{ready: make(chan struct{})}
	close(support.ready)
	requestCompressionServers.Store(serverURL, support)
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

// uvicornKeepAlive is Uvicorn's default keep-alive (timeout_keep_alive=5 in
// uvicorn/config.py): it closes a connection that stays idle this long after
// a response. It is the lowest idle timeout an aweb server normally runs with.
const uvicornKeepAlive = 5 * time.Second

// keepAliveServer is a real HTTP/1.1 loopback server that keeps connections
// alive the way Uvicorn does. After each response it starts a keep-alive
// timer. If the timer fires before the client sends again, the connection is
// expired, and the next request read on it is closed before any response
// byte. That models the race of aweb-adzj.34: the server's close is still in
// flight when the client reuses the connection. Each connection reports how
// its first idle period ended on ended: "client" if the client dropped it,
// "server" if the keep-alive fired first.
type keepAliveServer struct {
	*staleConnServer
	keepAlive time.Duration
	ended     chan string
}

func newKeepAliveServer(t *testing.T, keepAlive time.Duration) *keepAliveServer {
	t.Helper()
	return newKeepAliveServerOn(t, listenLoopback(t), keepAlive)
}

func newKeepAliveServerOn(t *testing.T, listener net.Listener, keepAlive time.Duration) *keepAliveServer {
	t.Helper()
	s := &keepAliveServer{staleConnServer: &staleConnServer{listener: listener}, keepAlive: keepAlive, ended: make(chan string, 16)}
	forgetCompressionOfEarlierServers(t, s.url())
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for n := 1; ; n++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.handleKeepAlive(n, conn)
		}
	}()
	return s
}

func (s *keepAliveServer) handleKeepAlive(n int, conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	var expired atomic.Bool
	var timer *time.Timer
	for {
		_, peekErr := reader.Peek(1) // wait for the next request, or the client's close
		if timer != nil && timer.Stop() && peekErr != nil {
			s.ended <- fmt.Sprintf("conn%d client", n)
		}
		if peekErr != nil {
			return
		}
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		s.mu.Lock()
		s.seen = append(s.seen, fmt.Sprintf("conn%d %s %s", n, req.Method, req.URL.Path))
		s.mu.Unlock()
		if expired.Load() {
			return // the keep-alive close raced this request: no response
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"); err != nil {
			return
		}
		timer = time.AfterFunc(s.keepAlive, func() {
			expired.Store(true)
			s.ended <- fmt.Sprintf("conn%d server", n)
		})
	}
}

// A pooled API connection is dropped by the client before the server's
// keep-alive closes it, so a request that is never retried (here a mail ack)
// does not meet a closed connection after an idle pause (aweb-adyx.44.1).
func TestAPIClientDropsIdleConnectionsBeforeTheServerKeepAlive(t *testing.T) {
	requireIdleDrop(t, newKeepAliveServer(t, uvicornKeepAlive))
}

// The idle-drop test holds when an earlier test's server had the port and
// left what it taught this process about request compression: the probe it
// counts still happens (aweb-adyx.44.1.1).
func TestAPIClientDropsIdleConnectionsOnAPortAnEarlierServerUsed(t *testing.T) {
	listener := listenLoopback(t)
	rememberCompressionOfAnEarlierServer("http://" + listener.Addr().String())
	requireIdleDrop(t, newKeepAliveServerOn(t, listener, uvicornKeepAlive))
}

func requireIdleDrop(t *testing.T, server *keepAliveServer) {
	t.Helper()
	client, err := New(server.url())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Post(ctx, "/v1/warm", map[string]any{}, nil); err != nil {
		t.Fatalf("warm POST: %v", err)
	}
	// Wait for conn1's idle period to end, whichever side ends it.
	var ended string
	select {
	case ended = <-server.ended:
	case <-time.After(4 * uvicornKeepAlive):
		t.Fatal("conn1 stayed idle past four keep-alives")
	}
	ack := "/v1/messages/6f6ebcac-cf5f-440d-b8b9-e68961a292b5/ack"
	if err := client.Post(ctx, ack, map[string]any{}, nil); err != nil {
		t.Fatalf("ack after an idle pause: %v (conn1 ended by the %s)", err, strings.TrimPrefix(ended, "conn1 "))
	}
	if ended != "conn1 client" {
		t.Fatalf("conn1 ended by %q, want the client to drop it before the server's keep-alive", ended)
	}
	requireRequests(t, server.staleConnServer, "conn1 GET /health conn1 POST /v1/warm conn2 POST "+ack)
}
