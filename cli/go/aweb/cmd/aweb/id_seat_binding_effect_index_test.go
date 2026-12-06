package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// holdHome holds home's own lock, as another run of a standing writer would,
// until the returned release.
func holdHome(t *testing.T, home string) func() {
	t.Helper()
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home, standinghome.MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	return func() { lock.Close() }
}

// TestGuardedExchangeHeldHome is each guarded exchange operation meeting its
// home held by another run: a temporary refusal that keeps nothing, after
// which the same file goes on.
func TestGuardedExchangeHeldHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var w seatBindingMembershipWorld
	var resolver awid.TXTResolver
	fresh := func(t *testing.T) {
		w = newSeatBindingMembershipWorld(t, ctx)
		resolver = w.op.stack.TXTResolver()
	}
	succeeds := func(t *testing.T, run commandRun) {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("after release: exit %d; %s", run.exit, run.stdout)
		}
	}

	t.Run("invite", func(t *testing.T) {
		fresh(t)
		binding, key := w.createdSeatFor(t, "a1b2c3d4-0001-4000-8000-000000000001")
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
		before := len(w.invitations(t))
		release := holdHome(t, w.machine.Root)
		requireGuardRefusal(t, w.guardedInvite(t, w.machine.Root, file), codeSeatBindingUnavailable, 1)
		release()
		if len(w.invitations(t)) != before {
			t.Fatal("the held home fixed an invitation")
		}
		succeeds(t, w.guardedInvite(t, w.machine.Root, file))
	})

	t.Run("request", func(t *testing.T) {
		fresh(t)
		binding, key, invitation := w.invitedSeat(t, "a1b2c3d4-0002-4000-8000-000000000002")
		seat := binding["seat_home"].(string)
		arguments := w.requestArguments(invitation, filepath.Join(canonicalDir(t), "q.json"))
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
		release := holdHome(t, seat)
		requireGuardRefusal(t, w.guardedRequest(t, resolver, seat, arguments, file), codeSeatBindingUnavailable, 1)
		release()
		if len(outgoingRequests(t, seat)) != 0 {
			t.Fatal("the held home kept a request")
		}
		succeeds(t, w.guardedRequest(t, resolver, seat, arguments, file))
	})

	t.Run("receive", func(t *testing.T) {
		fresh(t)
		binding, key, invitation, q, requestID := w.requestedBySeat(t, "a1b2c3d4-0003-4000-8000-000000000003")
		prior := requestPrior(t, requestID, q)
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "receive", receiveAttempt, map[string]any{"request_file": prior["request_file"]}, prior, false))
		release := holdHome(t, w.machine.Root)
		requireGuardRefusal(t, w.guardedReceive(t, resolver, w.machine.Root, q, file), codeSeatBindingUnavailable, 1)
		release()
		if w.machineInvitation(t, invitation).Request != nil {
			t.Fatal("the held home kept the request")
		}
		succeeds(t, w.guardedReceive(t, resolver, w.machine.Root, q, file))
	})

	t.Run("approve", func(t *testing.T) {
		fresh(t)
		binding, key, invitation, q, requestID := w.receivedFromSeat(t, "a1b2c3d4-0004-4000-8000-000000000004")
		file := w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)
		release := holdHome(t, w.machine.Root)
		requireGuardRefusal(t, w.guardedApprove(t, resolver, w.machine.Root, requestID, file), codeSeatBindingUnavailable, 1)
		release()
		if w.machineInvitation(t, invitation).Request.State != awid.IDRequestPending {
			t.Fatal("the held home signed")
		}
		succeeds(t, w.guardedApprove(t, resolver, w.machine.Root, requestID, file))
	})

	t.Run("import", func(t *testing.T) {
		fresh(t)
		binding, key, q, requestID, response := w.approvedForSeat(t, "a1b2c3d4-0005-4000-8000-000000000005")
		seat := binding["seat_home"].(string)
		file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
		release := holdHome(t, seat)
		requireGuardRefusal(t, w.guardedImport(t, resolver, seat, response, file), codeSeatBindingUnavailable, 1)
		release()
		if kept := keptOutgoing(t, seat, requestID); kept.State != awconfig.IDRequestOutstanding || kept.Effects.Import != nil {
			t.Fatalf("the held home kept the import: %+v", kept)
		}
		succeeds(t, w.guardedImport(t, resolver, seat, response, file))
	})
}

// TestGuardedExchangeStampIndex is the stamp index read whole: a malformed,
// partial or duplicated stamp is refused, never taken for another binding or
// an absent one, while a valid other binding's stamp and an unstamped
// record are left to their owners.
func TestGuardedExchangeStampIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	store := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(w.machine.Root)}
	// putInvitation keeps an extra invitation of the machine carrying stamp.
	putInvitation := func(t *testing.T, id string, stamp *awid.IDEffectStamp) {
		t.Helper()
		if err := store.PutInvitation(&awid.IDInvitation{
			InvitationID: id, Mode: awid.IDInvitationSelfCustodial,
			Parent: map[string]any{"kind": "identity", "id": w.binding.Issuer.ID}, Domain: w.binding.Issuer.Domain,
			Kind: "agent", Recipient: "seat", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			Effects: &awid.IDInvitationEffects{Invite: stamp},
		}); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(t *testing.T, id string) {
		t.Helper()
		t.Cleanup(func() {
			if err := os.Remove(filepath.Join(awconfig.IdentityInvitationsDir(w.machine.Root), id+".json")); err != nil {
				t.Error(err)
			}
		})
	}

	t.Run("a stamp missing its binding refuses, not another invitation", func(t *testing.T) {
		binding, key := w.createdSeatFor(t, "b1b2c3d4-0001-4000-8000-000000000001")
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
		putInvitation(t, "c1c2c3d4-0001-4000-8000-000000000001", &awid.IDEffectStamp{AttemptKey: inviteAttempt, IntentSHA256: fileSHA256(t, file)})
		remove(t, "c1c2c3d4-0001-4000-8000-000000000001")
		before := len(w.invitations(t))
		requireGuardRefusal(t, w.guardedInvite(t, w.machine.Root, file), codeSeatBindingMismatch, 2)
		if len(w.invitations(t)) != before {
			t.Fatal("a malformed stamp let another invitation be fixed")
		}
	})

	t.Run("two records of one attempt refuse, not a replay", func(t *testing.T) {
		binding, key := w.createdSeatFor(t, "b1b2c3d4-0002-4000-8000-000000000002")
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
		run := w.guardedInvite(t, w.machine.Root, file)
		if run.exit != 0 {
			t.Fatalf("invite: %s", run.stdout)
		}
		stamp := &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: inviteAttempt, IntentSHA256: fileSHA256(t, file)}
		putInvitation(t, "c1c2c3d4-0002-4000-8000-000000000002", stamp)
		remove(t, "c1c2c3d4-0002-4000-8000-000000000002")
		requireGuardRefusal(t, w.guardedInvite(t, w.machine.Root, file), codeSeatBindingMismatch, 2)
	})

	t.Run("a valid other binding's stamp and an unstamped record are left alone", func(t *testing.T) {
		putInvitation(t, "c1c2c3d4-0003-4000-8000-000000000003", &awid.IDEffectStamp{BindingID: "d1d2d3d4-0003-4000-8000-000000000003", AttemptKey: inviteAttempt, IntentSHA256: strings.Repeat("a", 64)})
		remove(t, "c1c2c3d4-0003-4000-8000-000000000003")
		putInvitation(t, "c1c2c3d4-0004-4000-8000-000000000004", nil)
		remove(t, "c1c2c3d4-0004-4000-8000-000000000004")
		binding, key := w.createdSeatFor(t, "b1b2c3d4-0003-4000-8000-000000000003")
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
		if run := w.guardedInvite(t, w.machine.Root, file); run.exit != 0 {
			t.Fatalf("invite beside valid neighbours: %s", run.stdout)
		}
	})

	t.Run("receive refuses an invitation whose invite stamp is not whole", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.requestedBySeat(t, "b1b2c3d4-0005-4000-8000-000000000005")
		inv, err := store.Invitation(invitation)
		if err != nil {
			t.Fatal(err)
		}
		whole := *inv.Effects.Invite
		inv.Effects.Invite.BindingID = ""
		if err := store.PutInvitation(inv); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			inv.Effects.Invite = &whole
			if err := store.PutInvitation(inv); err != nil {
				t.Error(err)
			}
		})
		prior := requestPrior(t, requestID, q)
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "receive", receiveAttempt, map[string]any{"request_file": prior["request_file"]}, prior, false))
		requireGuardRefusal(t, w.guardedReceive(t, resolver, w.machine.Root, q, file), codeSeatBindingMismatch, 2)
		if run := w.guardedReceive(t, resolver, w.machine.Root, q, file); !bytes.Contains(run.stdout, []byte("not whole")) {
			t.Fatalf("refusal %s does not name the stamp", run.stdout)
		}
	})

	t.Run("the seat's outgoing requests: a malformed or duplicate stamp refuses", func(t *testing.T) {
		binding, key, invitation := w.invitedSeat(t, "b1b2c3d4-0004-4000-8000-000000000004")
		seat := binding["seat_home"].(string)
		arguments := w.requestArguments(invitation, filepath.Join(canonicalDir(t), "q.json"))
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
		requests := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seat)}
		malformed := &awconfig.IDOutgoingRequest{RequestID: "e1e2e3e4-0004-4000-8000-000000000004", InvitationID: invitation, Request: "{}", State: awconfig.IDRequestOutstanding,
			Effects: &awconfig.IDRequestEffects{Request: &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: "not-a-uuid", IntentSHA256: fileSHA256(t, file)}}}
		if err := requests.Put(malformed); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, w.guardedRequest(t, resolver, seat, arguments, file), codeSeatBindingMismatch, 2)
		if err := os.Remove(filepath.Join(awconfig.IdentityRequestsDir(seat), malformed.RequestID+".json")); err != nil {
			t.Fatal(err)
		}
		run := w.guardedRequest(t, resolver, seat, arguments, file)
		if run.exit != 0 {
			t.Fatalf("request: %s", run.stdout)
		}
		var out map[string]any
		if err := json.Unmarshal(run.stdout, &out); err != nil {
			t.Fatal(err)
		}
		kept := keptOutgoing(t, seat, out["request_id"].(string))
		// Records after the exact one are read too: another binding's stamp
		// that is not whole, and a later conflicting attempt of this one.
		for name, stamp := range map[string]*awid.IDEffectStamp{
			"another binding's stamp that is not whole": {BindingID: "f1f2f3f4-0006-4000-8000-000000000006", AttemptKey: requestAttempt, IntentSHA256: "not-a-digest"},
			"a later conflicting attempt":               {BindingID: binding["binding_id"].(string), AttemptKey: "f1f2f3f4-0007-4000-8000-000000000007", IntentSHA256: fileSHA256(t, file)},
		} {
			later := &awconfig.IDOutgoingRequest{RequestID: "ffffffff-0006-4000-8000-000000000006", InvitationID: invitation, Request: "{}", State: awconfig.IDRequestOutstanding,
				Effects: &awconfig.IDRequestEffects{Request: stamp}}
			if err := requests.Put(later); err != nil {
				t.Fatal(err)
			}
			if run := w.guardedRequest(t, resolver, seat, arguments, file); run.exit != 2 || !bytes.Contains(run.stdout, []byte(codeSeatBindingMismatch)) {
				t.Fatalf("%s: exit %d; %s", name, run.exit, run.stdout)
			}
			if err := os.Remove(filepath.Join(awconfig.IdentityRequestsDir(seat), later.RequestID+".json")); err != nil {
				t.Fatal(err)
			}
		}
		if run := w.guardedRequest(t, resolver, seat, arguments, file); run.exit != 0 {
			t.Fatalf("the exact record alone: %s", run.stdout)
		}
		duplicate := *kept
		duplicate.RequestID = "e1e2e3e4-0005-4000-8000-000000000005"
		if err := requests.Put(&duplicate); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(arguments["out"].(string))
		requireGuardRefusal(t, w.guardedRequest(t, resolver, seat, arguments, file), codeSeatBindingMismatch, 2)
		if after, _ := os.ReadFile(arguments["out"].(string)); !bytes.Equal(before, after) {
			t.Fatal("the refusal changed the request file")
		}
	})
}

// TestGuardedExchangeOperationIndex is each continuing operation's own
// index read whole: receive, approve and import refuse a second or
// malformed record of their stamp kept elsewhere, before a replay as well
// as before a new effect, and answer again once only the exact one is left.
func TestGuardedExchangeOperationIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var w seatBindingMembershipWorld
	var resolver awid.TXTResolver
	fresh := func(t *testing.T) {
		w = newSeatBindingMembershipWorld(t, ctx)
		resolver = w.op.stack.TXTResolver()
	}
	// strayInvitation keeps another invitation of the machine with effects,
	// removed again by the returned function.
	strayInvitation := func(t *testing.T, effects *awid.IDInvitationEffects) func() {
		t.Helper()
		store := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(w.machine.Root)}
		const id = "aaaaaaaa-0000-4000-8000-00000000000a"
		if err := store.PutInvitation(&awid.IDInvitation{
			InvitationID: id, Mode: awid.IDInvitationSelfCustodial,
			Parent: map[string]any{"kind": "identity", "id": w.binding.Issuer.ID}, Domain: w.binding.Issuer.Domain,
			Kind: "agent", Recipient: "seat", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), Effects: effects,
		}); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.Remove(filepath.Join(awconfig.IdentityInvitationsDir(w.machine.Root), id+".json")); err != nil {
				t.Fatal(err)
			}
		}
	}
	refusesThenAnswers := func(t *testing.T, run func() commandRun, stray func(*awid.IDEffectStamp) func(), stamp awid.IDEffectStamp) {
		t.Helper()
		broken := stamp
		broken.BindingID = ""
		for name, s := range map[string]awid.IDEffectStamp{"a second record of the attempt": stamp, "a record whose stamp is not whole": broken} {
			remove := stray(&s)
			if out := run(); out.exit != 2 || !bytes.Contains(out.stdout, []byte(codeSeatBindingMismatch)) {
				t.Fatalf("%s: exit %d; %s", name, out.exit, out.stdout)
			}
			remove()
		}
		if out := run(); out.exit != 0 {
			t.Fatalf("the exact record alone: exit %d; %s", out.exit, out.stdout)
		}
	}

	t.Run("receive", func(t *testing.T) {
		fresh(t)
		binding, key, _, q, requestID := w.requestedBySeat(t, "aaaaaaaa-0001-4000-8000-000000000001")
		prior := requestPrior(t, requestID, q)
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "receive", receiveAttempt, map[string]any{"request_file": prior["request_file"]}, prior, false))
		run := func() commandRun { return w.guardedReceive(t, resolver, w.machine.Root, q, file) }
		stamp := awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: receiveAttempt, IntentSHA256: fileSHA256(t, file)}
		// Before the effect: the attempt already kept on another record.
		elsewhere := stamp
		remove := strayInvitation(t, &awid.IDInvitationEffects{Receive: &elsewhere})
		requireGuardRefusal(t, run(), codeSeatBindingMismatch, 2)
		remove()
		if out := run(); out.exit != 0 {
			t.Fatalf("receive: %s", out.stdout)
		}
		refusesThenAnswers(t, run, func(s *awid.IDEffectStamp) func() {
			return strayInvitation(t, &awid.IDInvitationEffects{Receive: s})
		}, stamp)
	})

	t.Run("approve", func(t *testing.T) {
		fresh(t)
		binding, key, _, q, requestID := w.receivedFromSeat(t, "aaaaaaaa-0002-4000-8000-000000000002")
		file := w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)
		run := func() commandRun { return w.guardedApprove(t, resolver, w.machine.Root, requestID, file) }
		stamp := awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: approveAttempt, IntentSHA256: fileSHA256(t, file)}
		elsewhere := stamp
		remove := strayInvitation(t, &awid.IDInvitationEffects{Approve: &elsewhere})
		requireGuardRefusal(t, run(), codeSeatBindingMismatch, 2)
		remove()
		if out := run(); out.exit != 0 {
			t.Fatalf("approve: %s", out.stdout)
		}
		refusesThenAnswers(t, run, func(s *awid.IDEffectStamp) func() {
			return strayInvitation(t, &awid.IDInvitationEffects{Approve: s})
		}, stamp)
	})

	t.Run("import", func(t *testing.T) {
		fresh(t)
		binding, key, q, requestID, response := w.approvedForSeat(t, "aaaaaaaa-0003-4000-8000-000000000003")
		seat := binding["seat_home"].(string)
		file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
		run := func() commandRun { return w.guardedImport(t, resolver, seat, response, file) }
		requests := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seat)}
		before := *keptOutgoing(t, seat, requestID)
		early := before
		early.RequestID = "aaaaaaaa-0005-4000-8000-000000000005"
		early.Effects = &awconfig.IDRequestEffects{Import: &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: importAttempt, IntentSHA256: fileSHA256(t, file)}}
		if err := requests.Put(&early); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, run(), codeSeatBindingMismatch, 2)
		if err := os.Remove(filepath.Join(awconfig.IdentityRequestsDir(seat), early.RequestID+".json")); err != nil {
			t.Fatal(err)
		}
		if out := run(); out.exit != 0 {
			t.Fatalf("import: %s", out.stdout)
		}
		kept := keptOutgoing(t, seat, requestID)
		refusesThenAnswers(t, run, func(s *awid.IDEffectStamp) func() {
			stray := *kept
			stray.RequestID = "aaaaaaaa-0004-4000-8000-000000000004"
			stray.Effects = &awconfig.IDRequestEffects{Import: s}
			if err := requests.Put(&stray); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := os.Remove(filepath.Join(awconfig.IdentityRequestsDir(seat), stray.RequestID+".json")); err != nil {
					t.Fatal(err)
				}
			}
		}, *kept.Effects.Import)
	})
}
