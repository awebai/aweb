package main

import (
	"context"
	"encoding/json"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded receive (seat-binding r4 §4, the receive row): the bound
// machine keeps this binding's seat request once, against the invitation
// this binding's guarded invite fixed. The attempt is stamped on the
// invitation (effects.receive) by the existing receive owner, in the same
// write that keeps the request, under the issuer's lock, where the kept
// invitation is read and decided on once. The same attempt answers the kept
// request again from the record; another attempt, a
// request received without the guard, or an invitation this binding did not
// fix refuses.

// afterGuardedReceiveChecks, when set by a test, runs after a new receipt's
// checks and before the request is kept.
var afterGuardedReceiveChecks func()

type guardedReceiveOutput struct {
	idChildRequestOutput
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
	Status       string `json:"status"`
}

// runGuardedReceive is `id child receive Q --expected-binding-file F`.
func runGuardedReceive(cmd *cobra.Command, file, q string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"as-root", "human", "human-domain", "root-domain", "root-registry"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded receive is the machine's, of its seat's request", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "receive")
	if err != nil {
		return err
	}
	if q != effect.prior.File.Path {
		return seatBindingMismatch("%s is not the effect's request file %s", q, effect.prior.File.Path)
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	result, err := executeGuardedReceive(cmd.Context(), home, effect, teamServiceResolver)
	if err != nil {
		return guardedLockRefusal(err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

func executeGuardedReceive(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedReceiveOutput, error) {
	b := effect.binding
	bound, err := standinghome.Resolve("", &b.Issuer.IdentityHome)
	if err != nil || bound.Root != home.Root {
		return guardedReceiveOutput{}, seatBindingMismatch("the receipt is the bound machine's, in %s, not %s's", b.Issuer.IdentityHome, home.Root)
	}
	// The machine signs only for a helper whose starting agent is still its person's seat here.
	if _, err := checkSeatStarter(ctx, b, resolver); err != nil {
		return guardedReceiveOutput{}, err
	}
	if _, err := bindingSeat(b, effect.seat); err != nil {
		return guardedReceiveOutput{}, err
	}
	raw, err := readRefBytes(effect.prior.File, awid.IDCertificateRequestMaxBytes, "request file")
	if err != nil {
		return guardedReceiveOutput{}, err
	}
	request, err := awid.DecodeIDCertificateRequest(raw)
	if err != nil {
		return guardedReceiveOutput{}, seatBindingInputRefusal("the request file is not a signed request: %v", err)
	}
	if request.RequestID() != effect.prior.RequestID || request.ID() != effect.seat.DIDKey || request.SubjectKey() != effect.seat.DIDKey {
		return guardedReceiveOutput{}, seatBindingMismatch("the request file is request %s for %s, not the seat %s's request %s", request.RequestID(), request.ID(), effect.seat.DIDKey, effect.prior.RequestID)
	}
	answer := func(inv *awid.IDInvitation, status string) (guardedReceiveOutput, error) {
		out, err := requestOutput(inv)
		if err != nil {
			return guardedReceiveOutput{}, err
		}
		return guardedReceiveOutput{idChildRequestOutput: out, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent, Status: status}, nil
	}
	// receivable is the invitation the request names, checked as this
	// binding's: nil with no refusal when this attempt already kept it.
	receivable := func(store awid.IDInvitationStore) (*awid.IDInvitation, bool, error) {
		inv, err := store.Invitation(request.InvitationID())
		if err != nil {
			return nil, false, seatBindingMismatch("the machine's invitation %s cannot be read: %v", request.InvitationID(), err)
		}
		if inv == nil || inv.Effects == nil {
			return nil, false, seatBindingMismatch("invitation %s is not one this binding's guarded invite fixed", request.InvitationID())
		}
		if invited, err := stampedFor(inv.Effects.Invite, b.BindingID, "invitation "+inv.InvitationID); err != nil || !invited {
			if err != nil {
				return nil, false, err
			}
			return nil, false, seatBindingMismatch("invitation %s is not one this binding's guarded invite fixed", request.InvitationID())
		}
		elsewhere, err := keptInvitationFor(effect, store, func(e *awid.IDInvitationEffects) *awid.IDEffectStamp { return e.Receive })
		if err != nil {
			return nil, false, err
		}
		if elsewhere != nil && elsewhere.InvitationID != inv.InvitationID {
			return nil, false, seatBindingMismatch("invitation %s holds binding %s's receive attempt, not the request's invitation %s", elsewhere.InvitationID, b.BindingID, inv.InvitationID)
		}
		same, err := effect.sameAttempt(inv.Effects.Receive, "invitation "+inv.InvitationID)
		if err != nil {
			return nil, false, err
		}
		if same {
			return inv, true, nil
		}
		if inv.Request != nil {
			return nil, false, seatBindingMismatch("invitation %s already holds request %s, kept without this binding's attempt", inv.InvitationID, inv.Request.RequestID)
		}
		return inv, false, nil
	}
	if afterGuardedReceiveChecks != nil {
		afterGuardedReceiveChecks()
	}
	issuer, err := selectChildIssuer(ctx, issuerSelection{Home: home}, resolver)
	if err != nil {
		return guardedReceiveOutput{}, err
	}
	defer issuer.close()
	status := "done"
	var inv *awid.IDInvitation
	if err := issuer.lock(func() error {
		if err := issuer.unchanged(); err != nil {
			return err
		}
		current, kept, err := receivable(issuer.invitations)
		if err != nil {
			return err
		}
		if kept {
			inv, status = current, "replayed"
			return nil
		}
		inv, err = awid.ReceiveIDChildRequest(issuer.invitations, issuer.parent, raw, awid.WithEffectStamp(effect.stamp()))
		return err
	}); err != nil {
		return guardedReceiveOutput{}, err
	}
	return answer(inv, status)
}
