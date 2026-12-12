package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// permanentRunWakeTarget comes from the kernel's protected capability receipt.
// The receiver registration only locates that receipt.
type permanentRunWakeTarget struct {
	permanentRunRequest
	GrantHome string
	GrantID   string
}

// checkWakeTarget verifies the committed run and returns the checked worker
// seat. The broker must open scoped SSE with this snapshot so a subsequent
// disk read cannot substitute a different session between check and use.
func (o permanentRunOwner) checkWakeTarget(ctx context.Context, target permanentRunWakeTarget) (standinghome.GrantSeat, error) {
	if err := target.validate(); err != nil {
		return standinghome.GrantSeat{}, err
	}
	if target.GrantHome != target.grantHome() || !permanentRunUUID.MatchString(target.GrantID) {
		return standinghome.GrantSeat{}, refuse("permanent_wake_target_mismatch", "Permanent wake requires the run's fixed grant home and exact canonical grant ID.")
	}
	binding := target.Binding
	selection, err := o.selected(binding)
	if err != nil {
		return standinghome.GrantSeat{}, err
	}
	intent, err := lockPermanentRun(selection.Home, target.permanentRunRequest, false)
	if err != nil {
		return standinghome.GrantSeat{}, err
	}
	defer intent.close()
	if intent.Phase != runMinted {
		return standinghome.GrantSeat{}, refuse("permanent_wake_run_unavailable", "The exact permanent run has no live committed grant intent.")
	}
	if intent.GrantID != target.GrantID {
		return standinghome.GrantSeat{}, wrongPermanentGrant()
	}

	var seat standinghome.GrantSeat
	home, err := standinghome.Resolve("", &target.GrantHome)
	if err == nil {
		seat, err = standinghome.LoadGrantSeat(home, binding.TeamID)
	}
	if err != nil {
		return standinghome.GrantSeat{}, fmt.Errorf("%w: %w", refuse("permanent_wake_seat_unavailable", "The fixed worker seat has no complete grant evidence."), err)
	}
	grant := seat.Grant
	if grant.GrantID != target.GrantID || grant.TeamID != binding.TeamID ||
		grant.Subject.DIDAW != binding.ResidentDID || grant.Subject.Address != binding.Address ||
		seat.Service.Base != binding.ServiceURL || seat.Service.Registry != binding.RegistryURL ||
		awid.ComputeDIDKey(seat.SessionKey.Public().(ed25519.PublicKey)) != intent.SessionDID ||
		!slices.Equal(grant.Scopes, permanentWorkerScopes) || grant.ExpiresAt != "never" {
		return standinghome.GrantSeat{}, wrongPermanentGrant()
	}

	client, signed, teamKey, err := o.currentResident(ctx, selection, binding)
	if err != nil {
		return standinghome.GrantSeat{}, err
	}
	if grant.Subject.DIDKey != signed.Certificate.MemberDIDKey || grant.TeamDIDKey != teamKey ||
		intent.IssuerCertificateID != signed.Certificate.CertificateID {
		return standinghome.GrantSeat{}, wrongPermanentGrant()
	}
	checked, err := client.IdentityGrantStatus(ctx, target.GrantID)
	if err != nil {
		return standinghome.GrantSeat{}, fmt.Errorf("%w: %w", refuse("permanent_wake_status_unavailable", "The exact grant's live status could not be verified."), err)
	}
	if err := intent.checkGrant(checked); err != nil || checked.Label != intent.RunID {
		return standinghome.GrantSeat{}, wrongPermanentGrant()
	}
	if checked.EffectiveStatus != "active" {
		return standinghome.GrantSeat{}, refuse("permanent_grant_inactive", "Grant %s is %s.", checked.GrantID, checked.EffectiveStatus)
	}
	if err := withHomeLock(selection.Home, func() error {
		return requireSelectedResident(selection.Home, signed, "the wake receiver was not authorized")
	}); err != nil {
		return standinghome.GrantSeat{}, err
	}
	return seat, nil
}
