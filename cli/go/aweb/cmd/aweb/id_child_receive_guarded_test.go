package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

const receiveAttempt = "c7e8596a-b4c5-46d7-82f9-6e7f8091a2b3"

// requestedBySeat is a created seat for bindingID, invited by the bound
// machine, that has made its guarded request: the binding, the seat's key,
// the invitation, the published request file and its request ID.
func (w seatBindingMembershipWorld) requestedBySeat(t *testing.T, bindingID string) (binding map[string]any, key, invitation, q, requestID string) {
	t.Helper()
	binding, key, invitation = w.invitedSeat(t, bindingID)
	q = filepath.Join(canonicalDir(t), "request.json")
	arguments := w.requestArguments(invitation, q)
	file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
	run := w.guardedRequest(t, w.op.stack.TXTResolver(), binding["seat_home"].(string), arguments, file)
	if run.exit != 0 {
		t.Fatalf("request: exit %d; %s", run.exit, run.stdout)
	}
	var out map[string]any
	if err := json.Unmarshal(run.stdout, &out); err != nil {
		t.Fatal(err)
	}
	return binding, key, invitation, q, out["request_id"].(string)
}

// requestPrior is the prior of an operation that continues the request in
// q.
func requestPrior(t *testing.T, requestID, q string) map[string]any {
	t.Helper()
	return map[string]any{"request_id": requestID, "request_file": map[string]any{"path": q, "sha256": fileSHA256(t, q)}}
}

func (w seatBindingMembershipWorld) guardedReceive(t *testing.T, resolver awid.TXTResolver, home, q, file string) commandRun {
	t.Helper()
	return runCommandLine(t, resolver, home, "id", "child", "receive", q, "--expected-binding-file", file)
}

func (w seatBindingMembershipWorld) machineInvitation(t *testing.T, invitationID string) *awid.IDInvitation {
	t.Helper()
	inv, err := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(w.machine.Root)}.Invitation(invitationID)
	if err != nil || inv == nil {
		t.Fatalf("invitation %s: %+v, %v", invitationID, inv, err)
	}
	return inv
}

// TestGuardedReceive is the machine's receipt of this binding's seat
// request, kept once: the attempt is stamped on the invitation in the same
// write that keeps the received request.
func TestGuardedReceive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	machine := w.machine.Root
	effect := func(t *testing.T, binding map[string]any, key, attempt, requestID, q string) string {
		prior := requestPrior(t, requestID, q)
		return writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "receive", attempt, map[string]any{"request_file": prior["request_file"]}, prior, false))
	}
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

	t.Run("keeps the request once and answers it again for the same attempt", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.requestedBySeat(t, "d8f96a7b-c5d6-47e8-93fa-7f8091a2b3c4")
		file := effect(t, binding, key, receiveAttempt, requestID, q)
		first := answer(t, w.guardedReceive(t, resolver, machine, q, file))
		if first["status"] != "done" || first["request_id"] != requestID || first["id"] != key || first["attempt_key"] != receiveAttempt || first["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", first)
		}
		inv := w.machineInvitation(t, invitation)
		want := &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: receiveAttempt, IntentSHA256: fileSHA256(t, file)}
		if inv.Request == nil || inv.Request.RequestID != requestID || inv.Effects == nil || !reflect.DeepEqual(inv.Effects.Receive, want) || inv.Effects.Invite == nil {
			t.Fatalf("kept invitation %+v effects %+v", inv, inv.Effects)
		}
		again := answer(t, w.guardedReceive(t, failingTXTResolver{}, machine, q, file))
		if again["status"] != "replayed" || again["request_id"] != requestID {
			t.Fatalf("replay %v", again)
		}
		other := effect(t, binding, key, "e90a7b8c-d6e7-48f9-a40b-8091a2b3c4d5", requestID, q)
		requireGuardRefusal(t, w.guardedReceive(t, resolver, machine, q, other), codeSeatBindingMismatch, 2)
	})

	t.Run("refusing the kept request keeps the invitation's stamps", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.requestedBySeat(t, "f7a8b9c0-d1e2-43f4-8506-a7b8c9d0e1f2")
		answer(t, w.guardedReceive(t, resolver, machine, q, effect(t, binding, key, receiveAttempt, requestID, q)))
		stamped := w.machineInvitation(t, invitation).Effects
		if err := executeIDChildRefuse(ctx, issuerSelection{Home: resolvedHome(t, machine)}, requestID); err != nil {
			t.Fatal(err)
		}
		inv := w.machineInvitation(t, invitation)
		if inv.Request.State != awid.IDRequestFailed || !reflect.DeepEqual(inv.Effects, stamped) {
			t.Fatalf("after refuse: request %+v effects %+v, want effects %+v", inv.Request, inv.Effects, stamped)
		}
	})

	t.Run("an attempt kept while this one was checked wins under the lock", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.requestedBySeat(t, "e9a07b8c-d6e7-48f9-a40b-8091a2b3c4d6")
		file := effect(t, binding, key, receiveAttempt, requestID, q)
		afterGuardedReceiveChecks = func() {
			store := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(machine)}
			inv, err := store.Invitation(invitation)
			if err != nil {
				t.Fatal(err)
			}
			inv.Effects.Receive = &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: "f0a18c9d-e7f8-490a-b51c-91a2b3c4d5e6", IntentSHA256: fileSHA256(t, file)}
			if err := store.PutInvitation(inv); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedReceiveChecks = nil }()
		requireGuardRefusal(t, w.guardedReceive(t, resolver, machine, q, file), codeSeatBindingMismatch, 2)
		if inv := w.machineInvitation(t, invitation); inv.Request != nil {
			t.Fatalf("the refused attempt kept the request: %+v", inv.Request)
		}
	})

	t.Run("refuses before keeping the request", func(t *testing.T) {
		for name, c := range map[string]struct {
			prepare func(t *testing.T) (home, q, file, invitation string)
			code    string
		}{
			"from a home that is not the bound machine": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.requestedBySeat(t, "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
				return binding["seat_home"].(string), q, effect(t, binding, key, receiveAttempt, requestID, q), invitation
			}, codeSeatBindingMismatch},
			"a request file that is not the effect's": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.requestedBySeat(t, "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e")
				file := effect(t, binding, key, receiveAttempt, requestID, q)
				_, _, _, otherQ, _ := w.requestedBySeat(t, "4e5f6071-8293-4eaf-a0b1-3c4d5e6f7081")
				other, err := os.ReadFile(otherQ)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(q, other, 0o644); err != nil {
					t.Fatal(err)
				}
				return machine, q, file, invitation
			}, codeSeatBindingInput},
			"another seat's request to this binding's invitation": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation := w.invitedSeat(t, "5f607182-93a4-4fb0-b1c2-4d5e6f708192")
				other, _ := localSeat(t, ctx)
				_, raw, err := executeIDParentRequest(other, idParentRequestInput{InvitationID: invitation, Parent: w.binding.Issuer.ID, Domain: w.binding.Issuer.Domain})
				if err != nil {
					t.Fatal(err)
				}
				q := filepath.Join(canonicalDir(t), "request.json")
				if err := os.WriteFile(q, raw, 0o644); err != nil {
					t.Fatal(err)
				}
				request, err := awid.DecodeIDCertificateRequest(raw)
				if err != nil {
					t.Fatal(err)
				}
				return machine, q, effect(t, binding, key, receiveAttempt, request.RequestID(), q), invitation
			}, codeSeatBindingMismatch},
			"a request already received without the guard": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.requestedBySeat(t, "2c3d4e5f-6071-4c8d-8e9f-1a2b3c4d5e6f")
				raw, err := os.ReadFile(q)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := executeIDChildReceive(ctx, issuerSelection{Home: resolvedHome(t, machine)}, raw, resolver); err != nil {
					t.Fatal(err)
				}
				return machine, q, effect(t, binding, key, receiveAttempt, requestID, q), invitation
			}, codeSeatBindingMismatch},
			"a request to an invitation this binding did not make": {func(t *testing.T) (string, string, string, string) {
				binding, key := w.createdSeatFor(t, "3d4e5f60-7182-4d9e-9fa0-2b3c4d5e6f70")
				seat := binding["seat_home"].(string)
				invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: resolvedHome(t, machine)}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
				if err != nil {
					t.Fatal(err)
				}
				q := filepath.Join(canonicalDir(t), "request.json")
				arguments := w.requestArguments(invitation.InvitationID, q)
				run := w.guardedRequest(t, resolver, seat, arguments, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false)))
				var out map[string]any
				if run.exit != 0 || json.Unmarshal(run.stdout, &out) != nil {
					t.Fatalf("request: %d %s", run.exit, run.stdout)
				}
				return machine, q, effect(t, binding, key, receiveAttempt, out["request_id"].(string), q), invitation.InvitationID
			}, codeSeatBindingMismatch},
		} {
			t.Run(name, func(t *testing.T) {
				home, q, file, invitation := c.prepare(t)
				var before *awid.IDInvitation
				if invitation != "" {
					before = w.machineInvitation(t, invitation)
				}
				requireGuardRefusal(t, w.guardedReceive(t, resolver, home, q, file), c.code, 2)
				if invitation != "" && !reflect.DeepEqual(w.machineInvitation(t, invitation), before) {
					t.Fatal("the refusal changed the invitation")
				}
			})
		}
	})
}
