package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A local seat under its machine, at the machine's own registry, with member
// standing on, stops being admitted once its machine is revoked: within the
// bound of the ID-tree check the server runs for it, as with standing off
// (aweb-aehq; Gate VMs 62a81a12). Its team statement attests only its team
// certificate, which the machine's revocation does not end, so the server
// does not take that statement as covering its chain.
func TestASameRegistrySeatIsRefusedOnceItsMachineIsRevoked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorldWith(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true", shortEvidenceSetting)
	binding, _, _, _ := w.connectedByGuard(t, ctx, "4f506172-8394-4a5b-8c6d-7e8f90011223")
	seat := binding["seat_home"].(string)
	inbox := func() commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat, "mail", "inbox", "--team", w.binding.Team.ID)
	}
	// Under its live machine it is admitted, again and again.
	for range 2 {
		if run := inbox(); run.exit != 0 {
			t.Fatalf("the seat under its live machine: exit %d; %s %s", run.exit, run.stdout, run.stderr)
		}
	}

	w.revokeMachine(t, ctx)
	// Refused within the ID-tree status bound: fresh for shortEvidence, read
	// once more.
	limit := 2*shortEvidence + slowMachine
	deadline := time.Now().Add(limit)
	for {
		run := inbox()
		if run.exit != 0 {
			if !strings.Contains(string(run.stdout), "revoked") {
				t.Fatalf("the seat of a revoked machine: exit %d; %s; want refused as revoked", run.exit, run.stdout)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the seat of a revoked machine is still admitted after %s", limit)
		}
		time.Sleep(time.Second)
	}
}
