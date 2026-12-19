package wake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
)

const permanentSealedNotAdmitted = "sealed_not_admitted"

// PermanentRecoveryTarget locates an original receipt before its grant
// acknowledgement. The broker's separately supplied owner proves the run.
type PermanentRecoveryTarget struct {
	Home  string `json:"home"`
	RunID string `json:"run_id"`
}

func (r PermanentRecoveryTarget) Validate() error {
	canonical, err := CanonicalHome(r.Home)
	if err != nil || canonical != r.Home || r.Home == string(filepath.Separator) || !permanentReceiverID.MatchString(r.RunID) {
		return errors.New("permanent wake recovery requires the exact canonical runtime home and original run UUID")
	}
	return nil
}

type PermanentMintRecovery struct {
	GrantID string
	TeamID  string
	Sealed  bool
	Target  json.RawMessage
}

type permanentRecoveryFence struct {
	PermanentRecoveryTarget
	GrantID string          `json:"grant_id,omitempty"`
	TeamID  string          `json:"team_id"`
	Status  string          `json:"status"`
	Target  json.RawMessage `json:"target"`
}

func (f permanentRecoveryFence) validate(stateDir string, target PermanentRecoveryTarget) error {
	if f.PermanentRecoveryTarget != target ||
		!(f.Status == permanentSealedNotAdmitted && f.GrantID == "" || f.Status == permanentNotAdmitted && permanentReceiverID.MatchString(f.GrantID)) {
		return errors.New("permanent wake has no valid admission fence for this exact run")
	}
	return CheckPermanentOutcomeTarget(f.Target, stateDir, f.Home, f.RunID, f.GrantID, f.TeamID)
}

func permanentRecoveryKey(target PermanentRecoveryTarget) string {
	return HomeKey(target.Home) + "-" + target.RunID
}

func (s *Store) saveRecoveryFence(fence permanentRecoveryFence) error {
	if err := fence.validate(s.Dir(), fence.PermanentRecoveryTarget); err != nil {
		return err
	}
	history, err := s.readPermanentHistory()
	if err != nil {
		return err
	}
	history.Fences[permanentRecoveryKey(fence.PermanentRecoveryTarget)] = fence
	return s.writePermanentHistory(history)
}

func (b *Broker) permanentMintRecovery(ctx context.Context, target PermanentRecoveryTarget) (PermanentMintRecovery, error) {
	if b.cfg.RecoverPermanentMint == nil {
		return PermanentMintRecovery{}, errors.New("permanent wake recovery has no verified owner in this broker")
	}
	proof, err := b.cfg.RecoverPermanentMint(ctx, target)
	if err != nil {
		return PermanentMintRecovery{}, err
	}
	if proof.TeamID == "" || len(proof.Target) == 0 ||
		!(proof.Sealed && proof.GrantID == "" || !proof.Sealed && permanentReceiverID.MatchString(proof.GrantID)) {
		return PermanentMintRecovery{}, errors.New("native mint recovery did not confirm the original grant or pre-dispatch seal")
	}
	return proof, nil
}

// A lost grant acknowledgement can name only the original run. This method
// can close future admission or inspect an accepted receiver under the exact
// native owner proof, and never registers, restores or opens a stream.
func (b *Broker) RecoverPermanentReceiver(ctx context.Context, target PermanentRecoveryTarget) (PermanentReceiverResult, error) {
	result := PermanentReceiverResult{Status: "pending", RunID: target.RunID}
	if err := target.Validate(); err != nil {
		return result, err
	}
	b.reconcileMu.Lock()
	defer b.reconcileMu.Unlock()
	history, err := b.cfg.Store.readPermanentHistory()
	if err != nil {
		return result, err
	}
	proof, err := b.permanentMintRecovery(ctx, target)
	if err != nil {
		b.cfg.Log("permanent wake mint recovery pending home=%s run=%s err=%v", target.Home, target.RunID, err)
		return result, nil
	}
	status := permanentNotAdmitted
	if proof.Sealed {
		status = permanentSealedNotAdmitted
	}
	if err := CheckPermanentOutcomeTarget(proof.Target, b.cfg.Store.Dir(), target.Home, target.RunID, proof.GrantID, proof.TeamID); err != nil {
		return result, err
	}
	for _, record := range history.Records {
		reg := record.Registration
		if reg.Home == target.Home && reg.Permanent.RunID == target.RunID &&
			(proof.Sealed || reg.Permanent.GrantID != proof.GrantID) {
			return result, errors.New("the recovered permanent run conflicts with a recorded receiver")
		}
	}
	fence, fenced := history.Fences[permanentRecoveryKey(target)]
	stored, exists, err := b.cfg.Store.LoadRegistration(target.Home)
	if err != nil {
		return result, err
	}
	runner, running := b.instanceRunner(target.Home)
	if fenced {
		if fence.Status != status || fence.GrantID != proof.GrantID || fence.TeamID != proof.TeamID || !sameJSONValue(fence.Target, proof.Target) {
			return result, errors.New("the permanent wake admission fence differs from the recovered run")
		}
		if (exists && stored.Permanent != nil && stored.Permanent.RunID == target.RunID) ||
			(running && runner.hasPermanentRun(target.RunID)) {
			return result, errors.New("a receiver exists for a fenced permanent run")
		}
		if err := b.cfg.Store.syncPermanentOutcome(); err != nil {
			return result, err
		}
	} else {
		if !proof.Sealed {
			record, err := b.recoveredPermanentRecord(target, proof)
			if err != nil {
				return result, err
			}
			if record != nil {
				return b.recoveredPermanentReceiver(result, *record, stored, exists, runner, running)
			}
		}
		if exists || running {
			return result, nil
		}
		if err := b.cfg.Store.permanentPredecessorPending(Registration{Home: target.Home}); err != nil {
			return result, err
		}
		fence := permanentRecoveryFence{
			PermanentRecoveryTarget: target, GrantID: proof.GrantID, TeamID: proof.TeamID, Status: status, Target: proof.Target,
		}
		if err := b.cfg.Store.saveRecoveryFence(fence); err != nil {
			return result, fmt.Errorf("save permanent wake admission fence: %w", err)
		}
	}
	result.Status, result.GrantID = status, proof.GrantID
	return result, nil
}

func (r *instanceRunner) hasPermanentRun(runID string) bool {
	reg := r.registrationSnapshot()
	return reg.Permanent != nil && reg.Permanent.RunID == runID
}

func (b *Broker) recoveredPermanentRecord(target PermanentRecoveryTarget, proof PermanentMintRecovery) (*permanentStopRecord, error) {
	home := filepath.Join(target.Home, permanentGrantHome)
	locator := Registration{
		Home: target.Home, Delivery: DeliverySession, RuntimeDelivery: RuntimeDeliveryExternalSession, PrimaryIdentityHome: home,
		Permanent: &PermanentReceiverKey{RunID: target.RunID, GrantID: proof.GrantID},
		ReceiveIdentities: []ReceiveIdentity{{
			IdentityHome: home, TeamID: proof.TeamID, DeliveryOwner: ReceiveOwnerSessionHints, EventClasses: []string{EventClassMail},
		}},
	}
	record, err := b.cfg.Store.loadPermanentStop(locator)
	if err != nil || record == nil {
		return nil, err
	}
	if record.Registration.ValidatePermanentReceiver() != nil || record.Registration.ReceiveIdentities[0].TeamID != proof.TeamID ||
		!sameJSONValue(record.Target, proof.Target) {
		return nil, errors.New("the captured permanent receiver differs from the recovered owner binding")
	}
	return record, nil
}

func (b *Broker) recoveredPermanentReceiver(result PermanentReceiverResult, record permanentStopRecord, stored Registration, exists bool, runner *instanceRunner, running bool) (PermanentReceiverResult, error) {
	switch record.Phase {
	case permanentJoined, permanentNotAdmitted:
		if err := b.cfg.Store.syncPermanentOutcome(); err != nil {
			return result, err
		}
		result.Status, result.GrantID, result.Joined = record.Phase, record.Registration.Permanent.GrantID, record.Joined
	case permanentAdmitting:
		var err error
		result, err = b.permanentReceiverReadiness(record.Registration, result, stored, exists, runner, running)
		if result.Status == "ready" {
			result.GrantID = record.Registration.Permanent.GrantID
		}
		return result, err
	}
	return result, nil
}

// A previously accepted receiver can be compared and joined even if only
// the original grantless kernel receipt survived. The durable admission
// record must agree with the independently recovered grant and binding.
func (b *Broker) checkRecoveredPermanentTarget(ctx context.Context, reg Registration, record permanentStopRecord) error {
	target := PermanentRecoveryTarget{Home: reg.Home, RunID: reg.Permanent.RunID}
	proof, err := b.permanentMintRecovery(ctx, target)
	if err != nil {
		return err
	}
	if proof.Sealed || proof.GrantID != reg.Permanent.GrantID || proof.TeamID != reg.ReceiveIdentities[0].TeamID ||
		!sameJSONValue(record.Target, proof.Target) {
		return errors.New("the recovered permanent grant differs from the captured receiver")
	}
	return nil
}
