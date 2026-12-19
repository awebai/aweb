package wake

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/run"
)

// PermanentReceiverKey correlates a disposable registration with the
// protected run that registered it. It conveys no authority.
type PermanentReceiverKey struct {
	RunID   string `json:"run_id"`
	GrantID string `json:"grant_id"`
}

// PermanentReceive is the validated broker-only attachment. The child can
// compare its read with the checked seat without receiving any owner secret.
type PermanentReceive struct {
	SubjectID  string                `json:"subject_id"`
	SubjectKey string                `json:"subject_key"`
	Address    string                `json:"address"`
	SessionKey string                `json:"session_did_key"`
	Service    string                `json:"service"`
	TXTZone    string                `json:"fixture_txt_zone"`
	GrantID    string                `json:"grant_id"`
	Open       run.EventStreamOpener `json:"-"`
	Target     json.RawMessage       `json:"-"`
}

const permanentGrantHome = ".aweb-permanent-grant"

var permanentReceiverID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// IsPermanentReceiver also recognizes an unpinned attempt at the reserved
// fixed home, so the generic broker cannot turn it into a standing receiver.
func (r Registration) IsPermanentReceiver() bool {
	if r.Permanent != nil || filepath.Base(r.IdentityHome) == permanentGrantHome || filepath.Base(r.PrimaryIdentityHome) == permanentGrantHome {
		return true
	}
	for _, b := range r.ReceiveIdentities {
		if filepath.Base(b.IdentityHome) == permanentGrantHome {
			return true
		}
	}
	return false
}

func (r Registration) ValidatePermanentReceiver() error {
	canonical, err := CanonicalHome(r.Home)
	fixed := filepath.Join(r.Home, permanentGrantHome)
	if err != nil || canonical != r.Home || r.Home == string(filepath.Separator) ||
		r.Permanent == nil || !permanentReceiverID.MatchString(r.Permanent.RunID) || !permanentReceiverID.MatchString(r.Permanent.GrantID) ||
		r.Delivery != DeliverySession || r.RuntimeDelivery != RuntimeDeliveryExternalSession || r.PrimaryIdentityHome != fixed ||
		(r.IdentityHome != "" && r.IdentityHome != fixed) || len(r.ReceiveIdentities) != 1 || len(r.PresenceIdentities) != 0 ||
		(r.Backend != "" && r.Backend != "tmux" && r.Backend != "herdr") {
		return errors.New("permanent wake requires the exact run and grant and one external-session receiver at the fixed grant home")
	}
	b := r.ReceiveIdentities[0]
	if b.IdentityHome != fixed || b.TeamID == "" || strings.TrimSpace(b.TeamID) != b.TeamID || b.DeliveryOwner != ReceiveOwnerSessionHints ||
		b.Controls || !slices.Equal(b.EventClasses, []string{EventClassMail}) {
		return errors.New("permanent wake requires one exact-team, mail-only session receiver")
	}
	return nil
}

func (b *Broker) authorizePermanent(ctx context.Context, reg *Registration, retiring bool) error {
	if !reg.IsPermanentReceiver() {
		return nil
	}
	if err := reg.ValidatePermanentReceiver(); err != nil {
		return err
	}
	if b.cfg.AuthorizePermanentReceive == nil {
		return errors.New("permanent wake has no verified resident owner in this broker")
	}
	checked, err := b.cfg.AuthorizePermanentReceive(ctx, *reg, retiring)
	if err != nil {
		return err
	}
	if checked.SubjectID == "" || len(checked.Target) == 0 || checked.Open == nil || checked.GrantID != reg.Permanent.GrantID {
		return errors.New("permanent wake owner did not confirm the exact grant and stream")
	}
	reg.permanentReceive = &checked
	return nil
}

func (b *Broker) stopUnverifiedPermanent(home string) {
	if runner, ok := b.instanceRunner(home); ok && runner.registrationSnapshot().IsPermanentReceiver() {
		b.mu.Lock()
		delete(b.instances, HomeKey(home))
		b.mu.Unlock()
		runner.stop()
		b.pruneStreamsLocked()
	}
}

func (b *Broker) brokerContext() context.Context {
	if ctx := b.runningContext(); ctx != nil {
		return ctx
	}
	return context.Background()
}

func sameDocumentRegistration(a, b Registration) bool {
	raw, err := json.Marshal(a)
	return err == nil && sameDocument(raw, b)
}

func validPermanentStoredRecord(raw []byte, expected Registration) bool {
	var stored Registration
	if err := json.Unmarshal(raw, &stored); err != nil {
		return false
	}
	expected.RegisteredAt = stored.RegisteredAt
	return sameDocument(raw, expected)
}

func (b *Broker) permanentMailboxHeld(reg Registration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, runner := range b.instances {
		other := runner.registrationSnapshot()
		if other.Home != reg.Home && other.permanentReceive != nil &&
			other.permanentReceive.SubjectID == reg.permanentReceive.SubjectID &&
			other.ReceiveBindings()[0].TeamID == reg.ReceiveBindings()[0].TeamID {
			return true
		}
	}
	return false
}

type PermanentReceiverResult struct {
	Status   string              `json:"status"`
	RunID    string              `json:"run_id"`
	GrantID  string              `json:"grant_id,omitempty"`
	Receiver *ManagedReceiver    `json:"managed_receiver,omitempty"`
	Joined   *ManagedStopReceipt `json:"managed_stop,omitempty"`
}

// LookupPermanentReceiver is a live broker decision for the queried run.
// Missing runner/registry entries are only absence when no stop is pending.
func (b *Broker) LookupPermanentReceiver(ctx context.Context, reg Registration, retire bool) (PermanentReceiverResult, error) {
	if err := reg.ValidatePermanentReceiver(); err != nil {
		return PermanentReceiverResult{}, err
	}
	b.reconcileMu.Lock()
	defer b.reconcileMu.Unlock()
	result := PermanentReceiverResult{Status: "pending", RunID: reg.Permanent.RunID, GrantID: reg.Permanent.GrantID}
	record, err := b.cfg.Store.loadPermanentStop(reg)
	if err != nil {
		return result, err
	}
	if record != nil {
		if record.Phase == permanentStopping {
			return result, nil
		}
		if record.Phase == permanentJoined || record.Phase == permanentNotAdmitted {
			if err := b.authorizePermanentOutcome(ctx, reg, *record); err != nil {
				return result, err
			}
			result.Status, result.Joined = record.Phase, record.Joined
			return result, nil
		}
	}
	if err := b.cfg.Store.permanentPredecessorPending(reg); err != nil {
		return result, err
	}
	if err := b.authorizePermanent(ctx, &reg, retire); err != nil {
		return result, err
	}
	stored, exists, err := b.cfg.Store.LoadRegistration(reg.Home)
	if err != nil {
		return result, err
	}
	runner, running := b.instanceRunner(reg.Home)
	if record != nil && !sameJSONValue(record.Target, reg.permanentReceive.Target) {
		return result, errors.New("permanent wake kernel receipt changed after admission")
	}
	if retire && !exists && !running && record == nil {
		if err := b.cfg.Store.savePermanentStop(permanentStopRecord{Phase: permanentNotAdmitted, Registration: reg, Target: reg.permanentReceive.Target}); err != nil {
			return result, err
		}
		result.Status = permanentNotAdmitted
		return result, nil
	}
	return b.permanentReceiverReadiness(reg, result, stored, exists, runner, running)
}

func (b *Broker) permanentReceiverReadiness(reg Registration, result PermanentReceiverResult, stored Registration, exists bool, runner *instanceRunner, running bool) (PermanentReceiverResult, error) {
	reg, err := reg.Normalized()
	if err != nil {
		return result, err
	}
	reg.RegisteredAt = stored.RegisteredAt
	if !exists || !running || !sameDocumentRegistration(stored, reg) {
		return result, nil
	}
	captured := runner.snapshot()
	if captured.ManagedReceiver == nil || captured.ConflictHome != "" ||
		!sameDocumentRegistration(captured.ManagedReceiver.Registration, stored) {
		return result, nil
	}
	receive := reg.ReceiveBindings()[0]
	key, err := bindingKey(receive.IdentityHome, receive.TeamID)
	if err != nil {
		return result, err
	}
	b.mu.Lock()
	stream := b.streams[key]
	b.mu.Unlock()
	if stream != nil && stream.snapshot().Phase == string(StreamLive) {
		result.Status = "ready"
		result.Receiver = captured.ManagedReceiver
	}
	return result, nil
}

func (b *Broker) authorizePermanentOutcome(ctx context.Context, reg Registration, record permanentStopRecord) error {
	if b.cfg.AuthorizePermanentOutcome == nil {
		return errors.New("permanent wake has no verified historical owner in this broker")
	}
	reg.RegisteredAt = record.Registration.RegisteredAt
	normalized, err := reg.Normalized()
	if err != nil {
		return err
	}
	stored, err := record.Registration.Normalized()
	if err != nil {
		return err
	}
	if !sameDocumentRegistration(normalized, stored) {
		return errors.New("permanent wake result belongs to a different registration")
	}
	if err := b.cfg.AuthorizePermanentOutcome(ctx, reg, record.Target); err != nil {
		return err
	}
	return b.cfg.Store.syncPermanentOutcome()
}

func sameJSONValue(a, b json.RawMessage) bool {
	var value any
	return json.Unmarshal(b, &value) == nil && sameDocument(a, value)
}
