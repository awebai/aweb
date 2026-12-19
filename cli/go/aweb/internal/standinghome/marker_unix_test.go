//go:build !windows

package standinghome

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// withinDeadline fails the test if call blocks, as opening a FIFO would.
func withinDeadline(t *testing.T, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("reading the marker blocked")
		return nil
	}
}

// The marker is trusted only as a regular, unlinked file: a link to a valid
// marker elsewhere or a special file never passes, and a FIFO never blocks.
func TestMarkerMustBeARegularUnlinkedFile(t *testing.T) {
	isolate(t)
	valid := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "valid"))

	linked := filepath.Join(canonicalTempDir(t), "linked")
	if err := os.MkdirAll(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(valid, MarkerFile), filepath.Join(linked, MarkerFile)); err != nil {
		t.Fatal(err)
	}

	fifo := filepath.Join(canonicalTempDir(t), "fifo")
	if err := os.MkdirAll(fifo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifo, MarkerFile), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		root   string
		reason Reason
	}{
		{"linked marker", linked, ReasonLinked},
		{"fifo marker", fifo, ReasonUnrecognized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := withinDeadline(t, func() error { return WriteMarker(tc.root) }); err == nil {
				t.Fatal("WriteMarker must refuse a marker that is not a regular, unlinked file")
			}
			err := withinDeadline(t, func() error {
				_, err := Resolve(canonicalTempDir(t), &tc.root)
				return err
			})
			var refusal *NotStandingError
			if !errors.As(err, &refusal) || refusal.Reason != tc.reason {
				t.Fatalf("resolve: want %s refusal, got %v", tc.reason, err)
			}
		})
	}
}

func TestLoadInstalledChainNeverOpensAFIFO(t *testing.T) {
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "fifo-chain"))
	if err := syscall.Mkfifo(filepath.Join(root, InstalledChainFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := withinDeadline(t, func() error {
		_, err := LoadInstalledChain(root)
		return err
	}); err == nil {
		t.Fatal("a FIFO chain must refuse")
	}
}
