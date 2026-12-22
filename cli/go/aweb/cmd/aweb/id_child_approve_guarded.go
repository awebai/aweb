package main

import (
	"context"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded approve (seat-binding r4 §4, the approve row): the bound
// machine signs this binding's seat certificate once. The attempt is
// stamped on the invitation (effects.approve) by the existing approval
// owner in the write that first keeps the response, before the issuance
// log, under the issuer's lock. The same attempt answers those exact bytes
// again through the owner's issued path, which completes a missing issuance
// log and signs nothing; it is recognised from the record before any new
// approval's checks, so it answers once the seat has moved on. A new
// approval needs the seat unissued, the machine, same-registry and membership
// checks of readSeatCreatable, the request this binding's guarded receive
// kept, and the machine and the person current by the live read it signs on.
// The answer is the canonical response and one LF.

// afterGuardedApproveChecks, when set by a test, runs after a new
// approval's checks and before the issuer's lock.
var afterGuardedApproveChecks func()

func approveEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "request_id", "out")
	requestID := f.text("request_id", seatBindingMaxIDBytes)
	f.oneOf("out", "-")
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"request_id": requestID, "out": "-"}, nil
}

// runGuardedApprove is `id child approve REQUEST --out - --expected-binding-file F`.
func runGuardedApprove(cmd *cobra.Command, file, requestID, out string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"as-root", "human", "human-domain", "root-domain", "root-registry"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded approve is the machine's, for its seat", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "approve")
	if err != nil {
		return err
	}
	if effect.arguments["request_id"] != effect.prior.RequestID {
		return seatBindingInputRefusal("input.call.arguments.request_id is not input.prior.request_id")
	}
	if requestID != effect.prior.RequestID || out != "-" {
		return seatBindingMismatch("the request ID and --out are not the effect's: approve %s --out -", effect.prior.RequestID)
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	response, err := executeGuardedApprove(cmd.Context(), home, effect, teamServiceResolver)
	if err != nil {
		return guardedLockRefusal(err)
	}
	_, err = cmd.OutOrStdout().Write(append(response, '\n'))
	return err
}

func executeGuardedApprove(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) ([]byte, error) {
	b := effect.binding
	bound, err := standinghome.Resolve("", &b.Issuer.IdentityHome)
	if err != nil || bound.Root != home.Root {
		return nil, seatBindingMismatch("the approval is the bound machine's, in %s, not %s's", b.Issuer.IdentityHome, home.Root)
	}
	// The machine signs only for a helper whose starting agent is still its person's seat here.
	if _, err := checkSeatStarter(ctx, b, resolver); err != nil {
		return nil, err
	}
	if _, err := bindingSeat(b, effect.seat); err != nil {
		return nil, err
	}
	raw, err := readRefBytes(effect.prior.File, awid.IDCertificateRequestMaxBytes, "request file")
	if err != nil {
		return nil, err
	}
	// approvable checks the invitation holding the request as this
	// binding's, and reports whether this attempt already approved it.
	approvable := func(store awid.IDInvitationStore) (bool, error) {
		inv, err := awid.FindIDInvitationForRequest(store, effect.prior.RequestID)
		if err != nil {
			return false, seatBindingMismatch("the machine's invitations cannot all be read: %v", err)
		}
		if inv == nil || inv.Request == nil || inv.Request.Request != string(raw) {
			return false, seatBindingMismatch("the machine holds no received request %s with the effect's bytes", effect.prior.RequestID)
		}
		if inv.Effects == nil {
			return false, seatBindingMismatch("request %s was not invited and received for binding %s", effect.prior.RequestID, b.BindingID)
		}
		for _, stamp := range []*awid.IDEffectStamp{inv.Effects.Invite, inv.Effects.Receive} {
			bound, err := stampedFor(stamp, b.BindingID, "invitation "+inv.InvitationID)
			if err != nil {
				return false, err
			}
			if !bound {
				return false, seatBindingMismatch("request %s was not invited and received for binding %s", effect.prior.RequestID, b.BindingID)
			}
		}
		elsewhere, err := keptInvitationFor(effect, store, func(e *awid.IDInvitationEffects) *awid.IDEffectStamp { return e.Approve })
		if err != nil {
			return false, err
		}
		if elsewhere != nil && elsewhere.InvitationID != inv.InvitationID {
			return false, seatBindingMismatch("invitation %s holds binding %s's approve attempt, not the request's invitation %s", elsewhere.InvitationID, b.BindingID, inv.InvitationID)
		}
		same, err := effect.sameAttempt(inv.Effects.Approve, "invitation "+inv.InvitationID)
		if err != nil {
			return false, err
		}
		if !same && inv.Request.State != awid.IDRequestPending {
			return false, seatBindingMismatch("request %s is %s without this binding's attempt", effect.prior.RequestID, inv.Request.State)
		}
		return same, nil
	}
	kept, err := approvable(issuerInvitations(home))
	if err != nil {
		return nil, err
	}
	var check func(*awid.IDChainEvidence) error
	var readAt time.Time
	if !kept {
		if err := checkSeatCreated(b, effect.seat); err != nil {
			return nil, err
		}
		machine, member, err := readSeatCreatable(b, *effect.membership)
		if err != nil {
			return nil, err
		}
		if _, err := registrysel.CheckPin(ctx, resolver, b.Team.Namespace, b.Team.RegistryURL); err != nil {
			return nil, seatBindingUnavailable("check team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
		}
		teams, err := registrysel.Client(resolver, b.Team.RegistryURL)
		if err != nil {
			return nil, seatBindingUnavailable("team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
		}
		check = func(status *awid.IDChainEvidence) error {
			readAt = statusReadAt(status)
			if _, err := machine.check(b.Issuer, b.Person, status); err != nil {
				return err
			}
			// G5 on this live read: the person's membership names their current key and is
			// current now, whenever the proof was read (a helper's is its starter's).
			read := seatEvidence{status: status, readAt: readAt}
			read.membership, read.membershipErr = teams.GetTeamCertificateStatus(ctx, b.Team.RegistryURL, b.Team.Namespace, b.Team.Name, member.cert.CertificateID)
			if _, _, err := member.check(b, read); err != nil {
				return err
			}
			if afterGuardedApproveChecks != nil {
				afterGuardedApproveChecks()
			}
			return nil
		}
	}
	return executeIDChildApproveWith(ctx, issuerSelection{Home: home}, effect.prior.RequestID, resolver, &idChildApproveGuard{
		Check: check,
		Decide: func(store awid.IDInvitationStore) error {
			kept, err := approvable(store)
			if err != nil || kept {
				return err
			}
			return requireLiveEvidence(readAt)
		},
		Options: []awid.IDExchangeOption{awid.WithEffectStamp(effect.stamp())},
	})
}
