package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const inviteAttempt = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"

// exchangeEffect is the effect file of an exchange operation for binding's
// seat at seatKey. membership names the world's G5 artifact when the
// operation carries one.
func (w seatBindingMembershipWorld) exchangeEffect(t *testing.T, binding map[string]any, seatKey, operation, attempt string, arguments, prior map[string]any, membership bool) map[string]any {
	t.Helper()
	effect := map[string]any{
		"surface": seatBindingTestSurface(), "mode": "effect", "binding": binding,
		"seat":       map[string]any{"did_key": seatKey},
		"call":       map[string]any{"operation": operation, "attempt_key": attempt, "arguments": arguments},
		"prior":      nil,
		"membership": nil,
	}
	if prior != nil {
		effect["prior"] = prior
	}
	if membership {
		ref := handbackRef(t, encodeMembershipHandback(w.handback))
		effect["membership"] = map[string]any{"path": ref.Path, "sha256": ref.SHA256}
	}
	if team, _ := binding["team"].(map[string]any); operation == "admit" && team["admission"] == "handoff" {
		effect["evidence"] = handoffEvidence(t, binding["seat_home"].(string), encodeMembershipHandback(w.handback))
	}
	return effect
}

// handoffEvidence is what a seat start hands off with its admit request: the
// seat home's installed chain as an ID chain header, and the hand-back's
// exact bytes in standard base64.
func handoffEvidence(t *testing.T, seatHome string, handback []byte) map[string]any {
	t.Helper()
	chain, err := os.ReadFile(filepath.Join(seatHome, standinghome.InstalledChainFile))
	if err != nil {
		t.Fatalf("the seat's installed chain: %v", err)
	}
	return map[string]any{
		"seat_chain": base64.RawURLEncoding.EncodeToString(chain),
		"membership": base64.StdEncoding.EncodeToString(handback),
	}
}

func inviteArguments() map[string]any {
	return map[string]any{"kind": "agent", "recipient": "seat", "expires_seconds": float64(3600)}
}

// guardedInvite runs the guarded invite in home with the flags arguments
// name.
func (w seatBindingMembershipWorld) guardedInvite(t *testing.T, home, file string) commandRun {
	t.Helper()
	return runCommandLine(t, w.op.stack.TXTResolver(), home, "id", "child", "invite", "--kind", "agent", "--recipient", "seat", "--expires", "1h", "--expected-binding-file", file)
}

func (w seatBindingMembershipWorld) invitations(t *testing.T) []*awid.IDInvitation {
	t.Helper()
	invitations, err := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(w.machine.Root)}.Invitations()
	if err != nil {
		t.Fatal(err)
	}
	return invitations
}

// TestGuardedInvite is the machine's invitation for this binding's seat,
// fixed once: the attempt is stamped on the invitation in the write that
// keeps it, and the same attempt answers it again.
func TestGuardedInvite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	machine := w.machine.Root

	answer := func(t *testing.T, run commandRun) map[string]any {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("exit %d; stdout %s; stderr %s", run.exit, run.stdout, run.stderr)
		}
		var out map[string]any
		if err := json.Unmarshal(run.stdout, &out); err != nil {
			t.Fatalf("stdout %q: %v", run.stdout, err)
		}
		return out
	}

	t.Run("fixes one invitation and answers it again for the same attempt", func(t *testing.T) {
		binding, key := w.createdSeatFor(t, "2d4e6f80-1a2b-4c3d-8e5f-6a7b8c9d0e1f")
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
		before := len(w.invitations(t))
		first := answer(t, w.guardedInvite(t, machine, file))
		if first["status"] != "done" || first["binding_id"] != binding["binding_id"] || first["attempt_key"] != inviteAttempt || first["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", first)
		}
		invitations := w.invitations(t)
		if len(invitations) != before+1 {
			t.Fatalf("%d invitations, want %d", len(invitations), before+1)
		}
		var kept *awid.IDInvitation
		for _, inv := range invitations {
			if inv.InvitationID == first["invitation_id"] {
				kept = inv
			}
		}
		want := &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: inviteAttempt, IntentSHA256: fileSHA256(t, file)}
		if kept == nil || kept.Effects == nil || !reflect.DeepEqual(kept.Effects.Invite, want) || kept.Kind != "agent" {
			t.Fatalf("kept invitation %+v", kept)
		}

		again := answer(t, w.guardedInvite(t, machine, file))
		if again["status"] != "replayed" || again["invitation_id"] != first["invitation_id"] || again["expires_at"] != first["expires_at"] {
			t.Fatalf("replay %v after %v", again, first)
		}
		if len(w.invitations(t)) != before+1 {
			t.Fatal("the replay fixed another invitation")
		}

		// The kept invitation is answered from its record alone: with no
		// DNS, and once the seat has moved on past it.
		offline := runCommandLine(t, failingTXTResolver{}, machine, "id", "child", "invite", "--kind", "agent", "--recipient", "seat", "--expires", "1h", "--expected-binding-file", file)
		if out := answer(t, offline); out["status"] != "replayed" || out["invitation_id"] != first["invitation_id"] {
			t.Fatalf("offline replay %v", out)
		}
		w.issueSeat(t, ctx, w.machine, binding["seat_home"].(string))
		if out := answer(t, w.guardedInvite(t, machine, file)); out["status"] != "replayed" || out["invitation_id"] != first["invitation_id"] {
			t.Fatalf("replay after the seat was issued %v", out)
		}
		before = len(w.invitations(t)) - 1

		other := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", "8b3c4d5e-6f7a-4b2c-9d3e-4f5a6b7c8d9e", inviteArguments(), nil, true))
		requireGuardRefusal(t, w.guardedInvite(t, machine, other), codeSeatBindingMismatch, 2)
		if len(w.invitations(t)) != before+1 {
			t.Fatal("another attempt fixed another invitation")
		}
	})

	t.Run("concurrent attempts for one binding fix one invitation", func(t *testing.T) {
		binding, key := w.createdSeatFor(t, "3e5f7081-2b3c-4d4e-9f60-7b8c9d0e1f2a")
		files := []string{
			writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true)),
			writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", "9c4d5e6f-7a8b-4c3d-8e4f-5a6b7c8d9e0f", inviteArguments(), nil, true)),
		}
		before := len(w.invitations(t))
		runs := make([]commandRun, len(files))
		var group sync.WaitGroup
		for i, file := range files {
			group.Add(1)
			go func(i int, file string) {
				defer group.Done()
				runs[i] = w.guardedInvite(t, machine, file)
			}(i, file)
		}
		group.Wait()
		if len(w.invitations(t)) != before+1 {
			t.Fatalf("%d invitations, want %d; runs %+v", len(w.invitations(t)), before+1, runs)
		}
		done := 0
		for _, run := range runs {
			if run.exit == 0 {
				done++
			}
		}
		if done != 1 {
			t.Fatalf("%d attempts answered; want exactly one", done)
		}
	})

	t.Run("an attempt kept while this one was checked wins under the lock", func(t *testing.T) {
		binding, key := w.createdSeatFor(t, "b6d74859-a3b4-45c6-91e8-5d6e7f809102")
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
		before := len(w.invitations(t))
		afterGuardedInviteChecks = func() {
			competing := &awid.IDInvitation{
				InvitationID: "1f2e3d4c-5b6a-4978-9887-766554433221", Mode: awid.IDInvitationSelfCustodial,
				Parent: map[string]any{"kind": "identity", "id": w.binding.Issuer.ID}, Domain: w.binding.Issuer.Domain,
				Kind: "agent", Recipient: "seat", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				Effects: &awid.IDInvitationEffects{Invite: &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: "9c4d5e6f-7a8b-4c3d-8e4f-5a6b7c8d9e0f", IntentSHA256: fileSHA256(t, file)}},
			}
			if err := (awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(machine)}).PutInvitation(competing); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedInviteChecks = nil }()
		requireGuardRefusal(t, w.guardedInvite(t, machine, file), codeSeatBindingMismatch, 2)
		if len(w.invitations(t)) != before+1 {
			t.Fatalf("%d invitations, want only the competing one added", len(w.invitations(t))-before)
		}
	})

	t.Run("refuses before fixing anything", func(t *testing.T) {
		for name, c := range map[string]struct {
			prepare func(t *testing.T) (home, file string)
			code    string
			exit    int
		}{
			"from a home that is not the bound machine": {func(t *testing.T) (string, string) {
				binding, key := w.createdSeat(t)
				return binding["seat_home"].(string), writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
			}, codeSeatBindingMismatch, 2},
			"flags that are not the arguments": {func(t *testing.T) (string, string) {
				binding, key := w.createdSeat(t)
				arguments := inviteArguments()
				arguments["recipient"] = "someone else"
				return machine, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, arguments, nil, true))
			}, codeSeatBindingMismatch, 2},
			"a seat that is not this binding's": {func(t *testing.T) (string, string) {
				binding, _ := w.createdSeat(t)
				return machine, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, w.binding.Issuer.DIDKey, "invite", inviteAttempt, inviteArguments(), nil, true))
			}, codeSeatBindingMismatch, 2},
			"a seat already issued": {func(t *testing.T) (string, string) {
				binding, key := w.createdSeat(t)
				w.issueSeat(t, ctx, w.machine, binding["seat_home"].(string))
				return machine, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
			}, codeSeatBindingMismatch, 2},
			"no membership": {func(t *testing.T) (string, string) {
				binding, key := w.createdSeat(t)
				return machine, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, false))
			}, codeSeatBindingInput, 2},
			"a prior for invite": {func(t *testing.T) (string, string) {
				binding, key := w.createdSeat(t)
				return machine, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), map[string]any{"request_id": "x"}, true))
			}, codeSeatBindingInput, 2},
		} {
			t.Run(name, func(t *testing.T) {
				home, file := c.prepare(t)
				before := len(w.invitations(t))
				requireGuardRefusal(t, w.guardedInvite(t, home, file), c.code, c.exit)
				if len(w.invitations(t)) != before {
					t.Fatal("the refusal fixed an invitation")
				}
			})
		}
	})
}
