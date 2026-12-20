package main

import (
	"net"
	"os/exec"
	"strings"
	"testing"
)

// foreignServer listens on a loopback port and answers every connection with
// an HTTP refusal, as an unrelated server holding a fixture's port would.
func foreignServer(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 64)
				_, _ = conn.Read(buffer)
				_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// When something else holds the Redis fixture's port, redis-server cannot
// bind it; the fixture must say a foreign server answered, not start the
// stack against it (aweb-adzj.37).
func TestRedisFixtureRefusesAForeignServerOnItsPort(t *testing.T) {
	if _, err := exec.LookPath("redis-server"); err != nil {
		t.Skipf("no redis-server: %v", err)
	}
	port := foreignServer(t)
	url, stop, err := startRedisAt(port, func() {}, func() {})
	if err == nil {
		stop()
		t.Fatalf("the Redis fixture started against a foreign server on its port: %s", url)
	}
	if !strings.Contains(err.Error(), "foreign") || !strings.Contains(err.Error(), "HTTP/1.1 400") {
		t.Fatalf("the refusal does not name the foreign answer: %v", err)
	}
}

// The fixture still starts a real redis-server and answers its URL.
func TestRedisFixtureStartsARealRedis(t *testing.T) {
	if _, err := exec.LookPath("redis-server"); err != nil {
		t.Skipf("no redis-server: %v", err)
	}
	url, stop, err := startRedis()
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if !strings.HasPrefix(url, "redis://127.0.0.1:") {
		t.Fatalf("redis URL = %q", url)
	}
}
