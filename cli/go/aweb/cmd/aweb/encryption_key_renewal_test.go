package main

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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
	wrote := false
	for name, writer := range map[string]struct {
		write func() error
		// after is what the writer answers once it has the lock: this home has
		// a marker and nothing else, so only the first has something to write.
		after func(error) bool
	}{
		"a write": {func() error { return withHomeLock(home, func() error { wrote = true; return nil }) },
			func(err error) bool { return err == nil && wrote }},
		"a connect, before its request": {func() error {
			_, _, err := lockedSelection(home, "main:example.test", "https://service.example.test", nil)
			return err
		}, notTheLock},
		"a connect, recording its answer": {func() error {
			return recordConnect(home, connectSelection{teamID: "main:example.test"}, "https://service.example.test", "host", &connectResponse{TeamID: "main:example.test"}, nil)
		}, notTheLock},
		"an install of a certificate": {func() error {
			_, _, err := commitTeamCertificate(home, &awid.TeamCertificate{Team: "main:example.test"}, "install", certificateReplacement(0), certificateMember{}, "https://registry.example.test")
			return err
		}, notTheLock},
	} {
		lock, waited := held(), make(chan error, 1)
		go func() { waited <- writer.write() }()
		select {
		case err := <-waited:
			t.Errorf("%s didn't wait: %v", name, err)
			lock.Close()
			continue
		case <-time.After(100 * time.Millisecond):
		}
		lock.Close()
		if err := <-waited; !writer.after(err) {
			t.Errorf("%s, after the other was done: %v", name, err)
		}

		lock = held()
		wrote = false
		err := writer.write()
		lock.Close()
		if wrote || !errors.Is(err, awconfig.ErrLockUnavailable) || !strings.Contains(err.Error(), "run the same command again") {
			t.Errorf("%s in a home that stays held: %v, written: %v", name, err, wrote)
		}
	}
}

// notTheLock holds of what a writer refuses once it has the lock.
func notTheLock(err error) bool {
	return err != nil && !errors.Is(err, awconfig.ErrLockUnavailable)
}
