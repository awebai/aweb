//go:build unix

package localdrafts

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runtimeDir is a runtime folder of this user for one test. Its path is
// short: a socket's path has a limit near 100 bytes.
func runtimeDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", dir)
	return dir
}

func listen(t *testing.T) (*Listener, chan string) {
	t.Helper()
	lines := make(chan string, 16)
	listener, err := Listen(func(line []byte) { lines <- string(line) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.Close)
	return listener, lines
}

func take(t *testing.T, lines chan string) string {
	t.Helper()
	select {
	case line := <-lines:
		return line
	case <-time.After(5 * time.Second):
		t.Fatal("no line arrived")
		return ""
	}
}

func TestADraftReachesEveryStreamThatListens(t *testing.T) {
	runtimeDir(t)
	first, firstLines := listen(t)
	_, secondLines := listen(t)
	sender, err := NewSender()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	if took := sender.Send([]byte(`{"seq":1}`)); took != 2 {
		t.Fatalf("%d streams took the line, want 2", took)
	}
	for _, lines := range []chan string{firstLines, secondLines} {
		if line := take(t, lines); line != `{"seq":1}` {
			t.Fatalf("line %q", line)
		}
	}

	// A stream that ended takes nothing more, and the other one goes on.
	first.Close()
	if _, err := os.Stat(first.Path()); !os.IsNotExist(err) {
		t.Fatalf("the closed stream's socket is still there: %v", err)
	}
	if took := sender.Send([]byte(`{"seq":2}`)); took != 1 {
		t.Fatalf("%d streams took the line, want 1", took)
	}
	if line := take(t, secondLines); line != `{"seq":2}` {
		t.Fatalf("line %q", line)
	}
}

func TestWithNoStreamADraftGoesNowhere(t *testing.T) {
	runtimeDir(t)
	sender, err := NewSender()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if took := sender.Send([]byte(`{"seq":1}`)); took != 0 {
		t.Fatalf("%d streams took the line, want 0", took)
	}
}

func TestASenderFindsAStreamThatStartsLater(t *testing.T) {
	runtimeDir(t)
	_, firstLines := listen(t)
	sender, err := NewSender()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if took := sender.Send([]byte("1")); took != 1 {
		t.Fatalf("%d streams took the line, want 1", took)
	}
	take(t, firstLines)

	_, secondLines := listen(t)
	time.Sleep(rescanEvery + 100*time.Millisecond)
	if took := sender.Send([]byte("2")); took != 2 {
		t.Fatalf("%d streams took the line, want 2", took)
	}
	if line := take(t, secondLines); line != "2" {
		t.Fatalf("line %q", line)
	}
}

// A stream that was killed leaves its socket. The next sender removes it.
func TestASocketThatAStreamLeftIsRemoved(t *testing.T) {
	runtimeDir(t)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(dir, "1-00000000"+socketSuffix)
	ln, err := net.Listen("unix", left)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	if _, err := os.Stat(left); err != nil {
		t.Fatal(err)
	}

	sender, err := NewSender()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if took := sender.Send([]byte("1")); took != 0 {
		t.Fatalf("%d streams took the line, want 0", took)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatalf("the socket that was left is still there: %v", err)
	}
}

func TestOnlyThisUserReachesTheSockets(t *testing.T) {
	base := runtimeDir(t)
	listener, _ := listen(t)
	for path, want := range map[string]os.FileMode{
		filepath.Join(base, "aweb"):           0o700,
		filepath.Join(base, "aweb", "drafts"): 0o700,
		listener.Path():                       0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s has mode %04o, want %04o", path, got, want)
		}
	}

	// A folder on the way that another user can enter: nothing listens there
	// and nothing is sent there.
	if err := os.Chmod(filepath.Join(base, "aweb"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(func([]byte) {}); err == nil || !strings.Contains(err.Error(), "open to other users") {
		t.Fatalf("Listen: %v", err)
	}
	if _, err := NewSender(); err == nil || !strings.Contains(err.Error(), "open to other users") {
		t.Fatalf("NewSender: %v", err)
	}
}

func TestARuntimeFolderThatIsNotThereIsRefused(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(runtimeDir(t), "gone"))
	if _, err := Dir(); err == nil {
		t.Fatal("Dir made a runtime folder of its own")
	}
}
