package founderauth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A read that never ends is left behind when the context ends: ReadUntil
// returns the context's error, so the caller can release its lock.
func TestReadUntilReturnsWhenTheContextEnds(t *testing.T) {
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	text, err := ReadUntil(ctx, -1, func() (string, error) {
		<-never
		return "68195342", nil
	})
	if text != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read %q, %v", text, err)
	}
}

// A read that ends first is what ReadUntil returns, error included, and an
// ended context is refused before anything is read.
func TestReadUntilReturnsTheReadsAnswer(t *testing.T) {
	text, err := ReadUntil(t.Context(), -1, func() (string, error) { return "68195342", nil })
	if text != "68195342" || err != nil {
		t.Fatalf("read %q, %v", text, err)
	}
	failed := errors.New("closed")
	if _, err := ReadUntil(t.Context(), -1, func() (string, error) { return "", failed }); !errors.Is(err, failed) {
		t.Fatalf("a failed read: %v", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	if _, err := ReadUntil(ended, -1, func() (string, error) { called = true; return "", nil }); !errors.Is(err, context.Canceled) || called {
		t.Fatalf("an ended context: %v, read %v", err, called)
	}
}
