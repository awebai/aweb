package main

import (
	"context"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type permanentWakeMintResolution struct {
	Status  string `json:"status"`
	RunID   string `json:"run_id"`
	GrantID string `json:"grant_id,omitempty"`
}

// reconcileWakeMint supplies owner evidence to the tagged broker before it
// fences admission. It never dispatches mint or release, opens a worker seat,
// or decides whether the broker admitted a receiver.
func (o permanentRunOwner) reconcileWakeMint(ctx context.Context, req permanentRunMint) (permanentWakeMintResolution, error) {
	result := permanentWakeMintResolution{Status: "pending", RunID: req.RunID}
	if err := req.validate(); err != nil {
		return result, err
	}
	if req.GrantHome != req.grantHome() {
		return result, refuse("permanent_wake_target_mismatch", "Permanent wake requires the run's fixed grant home.")
	}
	selection, err := o.selected(req.Binding)
	if err != nil {
		return result, err
	}
	intent, err := lockPermanentRun(selection.Home, req.permanentRunRequest, false)
	if err != nil {
		return result, err
	}
	defer intent.close()

	switch intent.Phase {
	case runStaged, runAbsent:
		signed, err := standinghome.LoadSignedService(selection.Home, intent.Binding.TeamID)
		if err != nil {
			return result, err
		}
		if err := checkPermanentResident(signed, intent.Binding); err != nil {
			return result, err
		}
		if err := withHomeLock(selection.Home, func() error {
			if err := requireSelectedResident(selection.Home, signed, "the pre-dispatch run was not confirmed sealed"); err != nil {
				return err
			}
			if intent.Phase == runStaged {
				// Mint must commit pending under this same run lock
				// before it can dispatch a POST.
				return intent.save(runAbsent, "")
			}
			// A previous writer could have reached rename without
			// confirming the directory sync before interruption.
			return atomicfile.SyncDir(filepath.Dir(intent.path))
		}); err != nil {
			return result, err
		}
		result.Status = "sealed_pre_dispatch"
	case runPending, runMinted, runRevoked:
		client, _, err := signedTeamClient(ctx, selection.Home, intent.Binding.TeamID, func(signed standinghome.SignedService) error {
			if err := checkPermanentResident(signed, intent.Binding); err != nil {
				return err
			}
			if signed.Certificate.CertificateID != intent.IssuerCertificateID {
				return refuse("permanent_mint_certificate_changed", "The resident certificate differs from the attempted mint.")
			}
			return nil
		})
		if err != nil {
			return result, err
		}
		view, err := intent.findGrant(ctx, client)
		if err != nil {
			return result, err
		}
		if intent.Phase == runRevoked && view.RevokedAt == "" {
			return result, permanentRunPending(wrongPermanentGrant())
		}
		// Leave a pending journal pending. There may be no ready seat
		// and the confirmed grant is solely for reconciliation.
		result.Status, result.GrantID = "committed", view.GrantID
	default:
		return result, missingPermanentRun()
	}
	return result, nil
}
