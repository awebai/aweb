package main

import "github.com/awebai/aw/aweb/internal/standinghome"

// checkWakeOutcomeReplay authorizes the broker to replay its independently
// verified terminal result for the exact retained grant. It cannot establish
// whether a receiver was admitted or joined.
func (o permanentRunOwner) checkWakeOutcomeReplay(target permanentRunWakeTarget) error {
	if err := target.validate(); err != nil {
		return err
	}
	if target.GrantHome != target.grantHome() || !permanentRunUUID.MatchString(target.GrantID) {
		return refuse("permanent_wake_target_mismatch", "Permanent wake requires the run's fixed grant home and exact canonical grant ID.")
	}
	selection, err := o.selected(target.Binding)
	if err != nil {
		return err
	}
	intent, err := lockPermanentRun(selection.Home, target.permanentRunRequest, false)
	if err != nil {
		return err
	}
	defer intent.close()
	if intent.Phase != runMinted && intent.Phase != runRevoked {
		return refuse("permanent_wake_run_unavailable", "The exact permanent run has no retained committed grant.")
	}
	if intent.GrantID != target.GrantID {
		return wrongPermanentGrant()
	}
	signed, err := standinghome.LoadSignedService(selection.Home, intent.Binding.TeamID)
	if err != nil {
		return err
	}
	return checkPermanentResident(signed, intent.Binding)
}
