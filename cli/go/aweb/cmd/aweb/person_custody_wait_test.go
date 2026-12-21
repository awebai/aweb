package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// heldAlone holds home's founder lock alone, as a founding or a founder
// team's authority does, until release, or the test's end: a person's signer,
// which takes it shared, cannot open it meanwhile.
func heldAlone(t *testing.T, home string) (release func()) {
	t.Helper()
	lock, err := awconfig.TryLockExclusive(filepath.Join(home, "founder.lock"))
	if err != nil {
		t.Fatalf("hold the founder home alone: %v", err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = lock.Close() }) }
	t.Cleanup(release)
	return release
}

// A person's custody is held when another call holds a founder home
// (founding_in_progress) or a hosted sign-in (the lock's own error, as the
// sign-in wraps it), also under the command's own words; nothing else is.
// A held custody is asked again until it is free.
func TestAPersonsCustodyIsHeldOnlyByACallThatHoldsItsLock(t *testing.T) {
	founding := &orgcreate.Error{Code: "founding_in_progress", Message: "Another call owns this founder setup; retry the same command when it finishes."}
	signIn := fmt.Errorf("another invocation owns this retained sign-in; resume it after that invocation finishes: %w", awconfig.ErrLockUnavailable)
	for _, held := range []error{founding, signIn, fmt.Errorf("--human signs as did:aw:x through the selected custody: %w", founding)} {
		if !personCustodyHeld(held) {
			t.Fatalf("%v is not a held custody", held)
		}
	}
	for _, other := range []error{&orgcreate.Error{Code: "selected_person_mismatch", Message: "another person"}, errors.New("unreadable"), os.ErrNotExist} {
		if personCustodyHeld(other) {
			t.Fatalf("%v is a held custody", other)
		}
	}

	founderHomeWaits(t, time.Minute, time.Millisecond)
	asked := 0
	opened, err := whileHeld(context.Background(), personCustodyHeld, func() (int, error) {
		if asked++; asked < 3 {
			return 0, signIn
		}
		return asked, nil
	})
	if err != nil || opened != 3 {
		t.Fatalf("opened %d, %v; want the third ask's answer", opened, err)
	}
}

// A person's command waits for a call that holds their custody alone, and
// goes on when that call ends; a custody still held when the wait has passed
// is the custody's own refusal, with its code and exit status, and says how
// long the command waited. The first stream of their events waits the same
// way: before, only a stream that had opened once was tried again.
func TestAPersonsCommandsWaitForACallThatHoldsTheirCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, teamID, run := w.mailing(t, ctx)
	as := func(args ...string) []string {
		return append(args, "--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain)
	}

	t.Run("a read goes on when the call ends", func(t *testing.T) {
		founderHomeWaits(t, time.Minute, 10*time.Millisecond)
		found := releasedWhenFound(t, heldAlone(t, w.home), 3)
		if out := run(as("mail", "inbox")...); out.exit != 0 || *found < 3 {
			t.Fatalf("exit %d after %d tries found the custody held: %s %s", out.exit, *found, out.stdout, out.stderr)
		}
	})

	t.Run("the first stream of their events goes on when the call ends", func(t *testing.T) {
		founderHomeWaits(t, time.Minute, 10*time.Millisecond)
		found := releasedWhenFound(t, heldAlone(t, w.home), 3)
		if out := run(as("events", "stream", "--timeout", "2")...); out.exit != 0 || *found < 3 {
			t.Fatalf("exit %d after %d tries found the custody held: %s %s", out.exit, *found, out.stdout, out.stderr)
		}
	})

	t.Run("a custody held past the wait is its own refusal, and says how long", func(t *testing.T) {
		founderHomeWaits(t, 200*time.Millisecond, 10*time.Millisecond)
		found := releasedWhenFound(t, heldAlone(t, w.home), 0)
		out := run(as("mail", "inbox")...)
		text := string(out.stdout) + string(out.stderr)
		if out.exit != 2 || *found < 2 || !strings.Contains(text, "founding_in_progress") || !strings.Contains(text, "stayed held by another call for the 200ms this command waits for it") {
			t.Fatalf("exit %d after %d tries found the custody held: %s", out.exit, *found, text)
		}
	})
}
