package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// kindsOf is the types of the lines out since the last look.
func kindsOf(t *testing.T, out *syncBuffer) (kinds []string) {
	t.Helper()
	for _, line := range syncLinesOf(t, out) {
		kinds = append(kinds, line["type"].(string))
	}
	return kinds
}

// A start with no cursor, with one that is not of this person, team and service, or
// with the cursor of nothing reads every thread whole, and says so before the
// first of them. So does one with a cursor of a client that did not know quiet
// lines, which reads each thread that has one whole. A start with any other
// cursor, one that names no service among them, says nothing: what follows is
// newer.
func TestMailSyncSaysReplayWhenItStartsFromNothing(t *testing.T) {
	mails := []awid.InboxMessage{syncMailAt("m-1", "c-1", 1, awid.Verified)}
	whole := []string{"thread", "mail", "synced"}
	s, _, _ := testSync()
	for _, c := range []struct {
		name, since string
		want        []string
	}{
		{"a cursor of another team", syncCursor(syncScope{current: "fedcba9876543210"}, syncTime(syncTestTime(1))), append([]string{"replay"}, whole...)},
		{"a cursor of the sync before this one", "s2." + s.scope.current + ".abc", append([]string{"replay"}, whole...)},
		{"its own cursor", syncCursor(s.scope, syncTime(syncTestTime(1))), whole},
		{"a cursor that names no service", "s3." + strings.TrimPrefix(syncCursor(syncScope{current: s.scope.older}, syncTime(syncTestTime(1))), "s4."), whole},
		{"a cursor of before quiet lines", "s1." + strings.TrimPrefix(syncCursor(syncScope{current: s.scope.older}, syncTime(syncTestTime(1))), "s4."), append([]string{"replay"}, whole...)},
		{"its own cursor of nothing", syncCursor(s.scope, time.Time{}), append([]string{"replay"}, whole...)},
		{"no cursor", " ", append([]string{"replay"}, whole...)},
	} {
		s, out, errOut := testSync()
		s.startFrom(c.since)
		for _, again := range []bool{false, true} {
			if err := s.catchUp(t.Context(), &syncReaderFake{mails: mails}); err != nil {
				t.Fatal(err)
			}
			got := kindsOf(t, out)
			if want := c.want; !again && !slices.Equal(got, want) {
				t.Errorf("%s: the first catch-up printed %v; want %v", c.name, got, want)
			}
			if again && slices.Contains(got, "replay") {
				t.Errorf("%s: a later catch-up printed %v", c.name, got)
			}
		}
		// Only a cursor that was given and not taken is a word on stderr.
		_, taken := parseSyncCursor(c.since, s.scope)
		if said, want := errOut.String() != "", !taken && c.name != "no cursor"; said != want {
			t.Errorf("%s: stderr says %q", c.name, errOut)
		}
	}
}

// A change stream that no longer serves its cursor makes the next catch-up a
// replay. The line comes with that catch-up, and not at the reset, so that no
// synced line of an earlier read ends it.
func TestMailSyncSaysReplayAfterAReset(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	s, out, _ := noticeSync()
	service := &syncReaderFake{mails: []awid.InboxMessage{syncMailAt("m-1", "c-1", 1, awid.Verified)}}
	if err := s.catchUp(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	kindsOf(t, out)
	src := &fakeNotices{streams: []fakeNoticeStream{
		replayed(true, noticeFrame("cursor", map[string]any{"cursor": "c-1"})),
		{frames: []string{noticeFrame("ready", map[string]any{}), noticeFrame("reset", map[string]any{"cursor": "c-9"})}, hold: true},
	}}
	stop, _ := follow(s, src)
	waitFor(t, "catch-up asked", func() bool { return len(s.asked) == 1 })
	stop()
	if got := kindsOf(t, out); len(got) != 0 {
		t.Fatalf("the reset printed %v before its catch-up", got)
	}
	service.mails = append(service.mails, syncMailAt("m-2", "c-1", 2, awid.Verified))
	if err := s.catchUp(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	// The mail of before the reset is in the catch-up's overlap.
	if got, want := kindsOf(t, out), []string{"replay", "thread", "mail", "mail", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("the catch-up after the reset printed %v; want %v", got, want)
	}
}

// The catch-up that a reset asks for looks for quiet lines too, however soon
// it begins: its replay line and its look for them come together.
func TestMailSyncReplayAlwaysLooksForQuietLines(t *testing.T) {
	s, _, _ := testSync()
	s.takeDue()
	for range 2000 {
		done := make(chan struct{})
		go func() { defer close(done); s.dueReplay() }()
		for {
			if replay, lines := s.takeDue(); replay != lines {
				t.Fatalf("a catch-up is a replay: %v, and looks for quiet lines: %v", replay, lines)
			} else if replay {
				break
			}
		}
		<-done
	}
}

// A replay whose read fails goes on in the next catch-up: it has one replay
// line, also when the change stream is reset again meanwhile, and no synced
// line before its own, also when a held mail is printed meanwhile. A reset
// after that synced line is a new replay.
func TestMailSyncReplayEndsWithItsOwnSyncedLine(t *testing.T) {
	s, out, _ := testSync()
	mail, late := syncMailAt("m-1", "c-1", 1, awid.Verified), syncMailAt("m-held", "c-1", 0, awid.VerificationStale)
	service := &syncReaderFake{mails: []awid.InboxMessage{late, mail}}
	if err := s.catchUp(t.Context(), service); err != nil || !s.isHeld("m-held") {
		t.Fatalf("the first catch-up: %v, held %v", err, s.isHeld("m-held"))
	}
	kindsOf(t, out)
	s.dueReplay()
	down := failingThreads{&quietService{syncReaderFake: syncReaderFake{mails: service.mails}}}
	for range 2 {
		if err := s.catchUp(t.Context(), down); err == nil {
			t.Fatal("the catch-up did not fail")
		}
		s.dueReplay()
	}
	service.set("m-held", func(m *awid.InboxMessage) { m.VerificationStatus = awid.Verified })
	if progress, err := s.retryHeld(t.Context(), service); !progress || err != nil {
		t.Fatalf("the retry of the held mail: %v, %v", progress, err)
	}
	if err := s.catchUp(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	got := slices.DeleteFunc(kindsOf(t, out), func(kind string) bool { return kind == "thread" })
	if want := []string{"replay", "error", "error", "mail", "mail", "mail", "synced"}; !slices.Equal(got, want) {
		t.Fatalf("the replay printed %v; want %v", got, want)
	}
	s.dueReplay()
	if err := s.catchUp(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	if got := kindsOf(t, out); got[0] != "replay" {
		t.Fatalf("a reset after the replay printed %v", got)
	}
}
