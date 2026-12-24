package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tool call's request body may be 64 MiB, from --body-file or stdin, and a
// tool's response may be 64 MiB: an agent posts and reads what a person can
// through the app (a reply with a photo is about 11.7 MiB as base64, an
// article about 43.7 MiB). One byte more is refused, the request before the
// app sees it. Mail reply's --body-file keeps its own 10 MiB bound.
func TestAToolCallCarriesBodiesUpTo64MiB(t *testing.T) {
	const bound = 64 << 20
	var received []byte
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
		}
		received = body
		if r.URL.Path == "/v1/presentations" {
			size := bound
			if r.URL.Query().Get("tag") == "over" {
				size++
			}
			_, _ = w.Write(bytes.Repeat([]byte("r"), size))
		}
	}))
	defer server.Close()
	home, _, _ := standingResident(t, server.URL)
	dir := t.TempDir()

	upload := func(name string, size int) (*installedManifestToolResult, error) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, bytes.Repeat([]byte("b"), size), 0o600); err != nil {
			t.Fatal(err)
		}
		result, exists, err := executeInstalledApp(home, "", nil, "folio", []string{"upload", "--body-file", path})
		if !exists {
			t.Fatalf("%s: the app is not installed", name)
		}
		return result, err
	}

	if _, err := upload("at-bound", bound); err != nil {
		t.Fatalf("a %d-byte body is refused: %v", bound, err)
	}
	if calls != 1 || len(received) != bound {
		t.Fatalf("the app saw %d calls and a %d-byte body, want 1 and %d", calls, len(received), bound)
	}
	if _, err := upload("over-bound", bound+1); err == nil || !strings.Contains(err.Error(), "exceeds maximum size of 67108864 bytes") {
		t.Fatalf("a %d-byte body: err=%v", bound+1, err)
	}
	if calls != 1 {
		t.Fatalf("an oversize body reached the app: %d calls", calls)
	}

	// stdin (--body-file -) has the same bound.
	for _, size := range []int{bound, bound + 1} {
		path := filepath.Join(dir, "stdin")
		if err := os.WriteFile(path, bytes.Repeat([]byte("s"), size), 0o600); err != nil {
			t.Fatal(err)
		}
		in, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		stdin := os.Stdin
		os.Stdin = in
		_, _, err = executeInstalledApp(home, "", nil, "folio", []string{"upload", "--body-file", "-"})
		os.Stdin = stdin
		_ = in.Close()
		if size == bound && (err != nil || calls != 2 || len(received) != bound) {
			t.Fatalf("a %d-byte stdin body: err=%v calls=%d received=%d", size, err, calls, len(received))
		}
		if size > bound && (err == nil || calls != 2) {
			t.Fatalf("a %d-byte stdin body: err=%v calls=%d", size, err, calls)
		}
	}

	result, _, err := executeInstalledApp(home, "", nil, "folio", []string{"list", "--tag", "at"})
	if err != nil || len(result.Body) != bound {
		t.Fatalf("a %d-byte response: err=%v", bound, err)
	}
	if _, _, err := executeInstalledApp(home, "", nil, "folio", []string{"list", "--tag", "over"}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("a %d-byte response: err=%v", bound+1, err)
	}

	reply := filepath.Join(dir, "reply")
	if err := os.WriteFile(reply, bytes.Repeat([]byte("m"), int(maxBodyFileBytes)+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if maxBodyFileBytes != 10<<20 {
		t.Fatalf("mail reply's bound is %d, want 10 MiB", maxBodyFileBytes)
	}
	if _, err := readFileBounded(reply, maxBodyFileBytes); err == nil {
		t.Fatal("a mail reply body over 10 MiB is accepted")
	}
}
