package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// An agent that opens threads with its own person checks, for each, at the
// registry that the person is its responsible person. When the registry
// limits those reads, the send answers that: the registry's own refusal,
// which a later send does not meet. It never answers that the person is not
// the agent's responsible person, which is false and reads as final.
func TestMailToOnesPersonAnswersTheRegistrysLimitAsThat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, _, _ := personAndHelper(t, ctx)
	open := func(subject string) commandRun {
		return agent("send", "--to-did", w.person.Person.StableID, "--subject", subject, "--body", "It starts.")
	}
	limited := func(t *testing.T, run commandRun) {
		t.Helper()
		if out := string(run.stdout); run.exit == 0 || !strings.Contains(out, `"http_status":429`) || !strings.Contains(out, "rate limit exceeded") {
			t.Fatalf("at the registry's limit the send answered exit %d: %s; want the registry's 429", run.exit, run.stdout)
		}
	}

	// The registry limits one caller's reads of a minute; each send makes a
	// few, so a run of sends meets the limit.
	const most = 120
	sent := 0
	for ; sent < most; sent++ {
		run := open(fmt.Sprintf("Thread %d", sent+1))
		if run.exit != 0 {
			limited(t, run)
			break
		}
	}
	if sent == most {
		t.Fatalf("%d threads met no registry limit: this test no longer reaches the fault", most)
	}
	if sent == 0 {
		t.Fatal("the first thread was refused")
	}
	// With the limit spent, the first registry read of each send fails: the
	// agent's check of its own chain, which used to be read as "no person".
	for range 3 {
		limited(t, open("At the limit"))
	}
}
