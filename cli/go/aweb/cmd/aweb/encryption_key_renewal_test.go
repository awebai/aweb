package main

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A writer of a home waits for another that holds it for a moment, as an
// agent's keeper and the start of its run meet; and one that is held on says
// what to do, with nothing written.
func TestAWriterWaitsForTheHomesLock(t *testing.T) {
	root := canonicalDir(t)
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	home := standinghome.Home{Root: root}
	held := func() io.Closer {
		t.Helper()
		lock, err := awconfig.TryLockExistingExclusive(filepath.Join(root, standinghome.MarkerFile))
		if err != nil {
			t.Fatal(err)
		}
		return lock
	}
	lock := held()
	waited := make(chan error, 1)
	wrote := false
	go func() { waited <- withHomeLock(home, func() error { wrote = true; return nil }) }()
	select {
	case err := <-waited:
		t.Fatalf("it didn't wait: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	lock.Close()
	if err := <-waited; err != nil || !wrote {
		t.Fatalf("after the other was done: %v, written: %v", err, wrote)
	}

	lock = held()
	defer lock.Close()
	err := withHomeLock(home, func() error { t.Error("two wrote at once"); return nil })
	if !errors.Is(err, awconfig.ErrLockUnavailable) || !strings.Contains(err.Error(), "run the same command again") {
		t.Fatalf("a home that stays held: %v", err)
	}
}
