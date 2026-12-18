package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// founderHomeWaits sets, for one test, how long a command waits for a founder
// home another run holds, and how often it asks again.
func founderHomeWaits(t *testing.T, wait, poll time.Duration) {
	t.Helper()
	previousWait, previousPoll := founderHomeWait, founderHomePoll
	founderHomeWait, founderHomePoll = wait, poll
	t.Cleanup(func() { founderHomeWait, founderHomePoll = previousWait, previousPoll })
}

// heldFounderHome holds home's founder lock as a person's signer does while
// it opens (orgcreate.OpenFounderPerson: shared), until release, or
// the test's end.
func heldFounderHome(t *testing.T, home string) (release func()) {
	t.Helper()
	lock, err := awconfig.TryLockShared(filepath.Join(home, "founder.lock"))
	if err != nil {
		t.Fatalf("hold the founder home: %v", err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = lock.Close() }) }
	t.Cleanup(release)
	return release
}

// releasedWhenFound counts, for one test, the tries that find a founder home
// held, and ends the hold at the try numbered at: the run that held the home
// ends while a command waits for it. With at 0 the hold is never ended.
func releasedWhenFound(t *testing.T, release func(), at int) (found *int) {
	t.Helper()
	found = new(int)
	whenFounderHomeHeld = func() {
		if *found++; *found == at {
			release()
		}
	}
	t.Cleanup(func() { whenFounderHomeHeld = nil })
	return found
}

// A command waits for a founder home another run holds, and for nothing
// else: it asks again until the home is free; any other refusal is its
// answer at once; and a home still held when the wait has passed, or when
// the command is ended, is the refusal the home gave.
func TestAloneInFounderHomeWaitsOnlyForAHeldHome(t *testing.T) {
	held := &orgcreate.Error{Code: "founding_in_progress", Message: "held"}
	// asks is an open that gives answers in turn, the last one for ever, with
	// the number of times it was asked.
	asks := func(answers ...error) (func() (int, error), *int) {
		asked := 0
		return func() (int, error) {
			err := answers[min(asked, len(answers)-1)]
			asked++
			return asked, err
		}, &asked
	}

	t.Run("a held home is asked again until it is free", func(t *testing.T) {
		founderHomeWaits(t, time.Minute, time.Millisecond)
		open, asked := asks(held, held, nil)
		if opened, err := aloneInFounderHome(context.Background(), open); err != nil || opened != 3 || *asked != 3 {
			t.Fatalf("opened %d, %v, asked %d times; want the third ask's answer", opened, err, *asked)
		}
	})

	t.Run("any other refusal is the answer at once", func(t *testing.T) {
		founderHomeWaits(t, time.Minute, time.Millisecond)
		for _, refusal := range []error{&orgcreate.Error{Code: "founder_team_mismatch", Message: "another team"}, errors.New("unreadable")} {
			open, asked := asks(refusal)
			if _, err := aloneInFounderHome(context.Background(), open); err != refusal || *asked != 1 {
				t.Fatalf("%v, asked %d times; want %v, asked once", err, *asked, refusal)
			}
		}
	})

	t.Run("a home held past the wait is the home's refusal", func(t *testing.T) {
		founderHomeWaits(t, 30*time.Millisecond, time.Millisecond)
		open, asked := asks(held)
		started := time.Now()
		_, err := aloneInFounderHome(context.Background(), open)
		if err != held || *asked < 2 || time.Since(started) < founderHomeWait {
			t.Fatalf("%v after %s, asked %d times; want the held home's refusal once the wait has passed", err, time.Since(started), *asked)
		}
	})

	t.Run("an ended command stops waiting", func(t *testing.T) {
		founderHomeWaits(t, time.Minute, time.Hour)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		open, asked := asks(held)
		if _, err := aloneInFounderHome(ctx, open); err != held || *asked != 1 {
			t.Fatalf("%v, asked %d times; want the held home's refusal, asked once", err, *asked)
		}
	})
}

// The founder home's guarded admission waits for a run that holds the home,
// as a person's signed read does for moments, and admits when that run ends.
// A home still held when the wait has passed refuses with nothing kept, and
// the same F is admitted afterwards.
func TestFounderHomeAdmissionWaitsForARunThatHoldsTheHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	w, f := newFounderSeatWorld(t, ctx)
	binding, key := w.handedOff(t, "a8b9c0d1-e2f3-4a45-8b67-c8d9e0f1a2b3")
	bindingID := binding["binding_id"].(string)
	file := w.admitEffect(t, binding, key, admitAttempt)

	// Held for longer than the command waits.
	founderHomeWaits(t, 200*time.Millisecond, 10*time.Millisecond)
	release := heldFounderHome(t, f.home)
	found := releasedWhenFound(t, release, 0)
	refused := w.founderAdmit(t, f.home, key, file)
	requireGuardRefusal(t, refused, codeSeatBindingUnavailable, 1)
	if message, _ := refused.refusal(t)["message"].(string); !strings.Contains(message, "stayed held by other runs for the 200ms") || !strings.Contains(message, "retry the same F") {
		t.Fatalf("the refusal %q does not say how long the home stayed held, and to retry the same F", message)
	}
	if *found < 2 {
		t.Fatalf("the admission found the home held %d times; want it to ask again before it refuses", *found)
	}
	if record, err := readAdmissionRecord(f.home, bindingID); err != nil || record != nil {
		t.Fatalf("a founder home that stayed held kept the admission %+v, %v", record, err)
	}

	// Held when the command asks for it, and free while it waits.
	founderHomeWaits(t, time.Minute, 10*time.Millisecond)
	found = releasedWhenFound(t, release, 3)
	admitted := admitAnswer(t, w.founderAdmit(t, f.home, key, file))
	if *found != 3 {
		t.Fatalf("the admission found the home held %d times; want the 3 before its release", *found)
	}
	record, err := readAdmissionRecord(f.home, bindingID)
	if err != nil || record == nil || record.State != admissionRegistered {
		t.Fatalf("the founder home's kept admission %+v, %v", record, err)
	}
	if admitted["status"] != admissionStatusAdmitted || admitted["registration"] != registrationCurrent ||
		admitted["admission"].(map[string]any)["certificate_id"] != record.CertificateID || admitted["intent_sha256"] != fileSHA256(t, file) {
		t.Fatalf("answer %v", admitted)
	}
}
