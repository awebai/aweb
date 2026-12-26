package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// An agent that opens threads with its own person checks, for each, at the
// registry that the person is its responsible person, and the person's current
// key. When the registry limits one of those reads, the send answers that: the
// registry's own refusal, which a later send does not meet. It never answers
// that the person is not the agent's responsible person, or that their key
// does not verify, which is false and reads as final.
func TestMailToOnesPersonAnswersTheRegistrysLimitAsThat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	// Limits of the test's own, low enough that a run of sends meets them.
	w, agent, _, _ := personAndHelperIn(t, ctx, newPersonTeamWorldWith(t, ctx, false, "AWID_RATE_LIMITS=did_log=30,id_certificate_status=60"))
	open := func(subject string) commandRun {
		return agent("send", "--to-did", w.person.Person.StableID, "--subject", subject, "--body", "It starts.")
	}
	// Each read of the send that the registry refuses names itself, with the
	// registry's status.
	limited := func(t *testing.T, run commandRun, read string) {
		t.Helper()
		if out := string(run.stdout); run.exit == 0 || !strings.Contains(out, `"http_status":429`) || !strings.Contains(out, read) {
			t.Fatalf("at the registry's limit the send answered exit %d: %s; want the registry's 429 for %q", run.exit, run.stdout, read)
		}
	}

	// The registry limits one caller's reads of a minute, each route by itself.
	// Each send reads the person's DID log once, and that limit is the lowest,
	// so a run of sends meets it first.
	const most = 120
	sent := 0
	for ; sent < most; sent++ {
		run := open(fmt.Sprintf("Thread %d", sent+1))
		if run.exit != 0 {
			limited(t, run, "read the current identity and DID log of "+w.person.Person.StableID)
			break
		}
	}
	if sent == most {
		t.Fatalf("%d threads met no registry limit: this test no longer reaches the fault", most)
	}
	if sent == 0 {
		t.Fatal("the first thread was refused")
	}

	// With the limit of the status reads spent, a send fails at its one status
	// read: the agent's check of its own chain, which used to be read as "no
	// person". The registry counts anew each minute, so a send that a new
	// minute may have reached shows nothing and is made again.
	spend := func() {
		for range most {
			status, err := pinnedStatus(ctx, w.op.stack.TXTResolver(), w.person.Domain, w.op.pin(t))
			if err != nil {
				t.Fatal(err)
			}
			_, err = status.ReadIDChainEvidence(ctx, nil, awid.IDChainSubject{ID: w.person.Person.StableID, DIDKey: w.person.Person.DIDKey}, w.person.Domain)
			if code, _ := awid.HTTPStatusCode(err); code == http.StatusTooManyRequests {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Fatalf("%d status reads met no registry limit", most)
	}
	minute := func() int64 { return time.Now().Unix() / 60 }
	for {
		started := minute()
		spend()
		run := open("At the limit")
		if minute() == started {
			limited(t, run, "verify the sending agent's responsible person")
			return
		}
	}
}
