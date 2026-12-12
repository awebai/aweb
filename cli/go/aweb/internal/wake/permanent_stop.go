package wake

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/standingwake"
)

const (
	permanentAdmitting   = "admitting"
	permanentStopping    = "stopping"
	permanentJoined      = "joined"
	permanentNotAdmitted = "not_admitted"
)

// The tagged broker alone records admission and completion. The owner
// evidence locates the original run for independent historical verification.
type permanentStopRecord struct {
	Phase        string              `json:"phase"`
	Registration Registration        `json:"registration"`
	Target       json.RawMessage     `json:"target"`
	Receiver     *ManagedReceiver    `json:"receiver,omitempty"`
	Joined       *ManagedStopReceipt `json:"joined,omitempty"`
}

func permanentStopKey(reg Registration) string {
	return HomeKey(reg.Home) + "-" + reg.Permanent.RunID + "-" + reg.Permanent.GrantID
}

func (s *Store) syncPermanentOutcome() error {
	if err := atomicfile.SyncDir(filepath.Join(s.Dir(), permanentReceiverDir)); err != nil {
		return err
	}
	return atomicfile.SyncDir(s.Dir())
}

func (s *Store) loadPermanentStop(reg Registration) (*permanentStopRecord, error) {
	if err := reg.ValidatePermanentReceiver(); err != nil {
		return nil, err
	}
	history, err := s.readPermanentHistory()
	if err != nil {
		return nil, err
	}
	record, ok := history.Records[permanentStopKey(reg)]
	if !ok {
		return nil, nil
	}
	return &record, nil
}

func (r permanentStopRecord) validate() error {
	if r.Registration.Permanent == nil {
		return errors.New("permanent wake lifecycle record has no run and grant")
	}
	if err := validatePermanentOutcomeTarget(r.Target, r.Registration.Permanent.RunID, r.Registration.Permanent.GrantID); err != nil {
		return err
	}
	switch r.Phase {
	case permanentAdmitting, permanentNotAdmitted:
		if r.Receiver == nil && r.Joined == nil {
			return nil
		}
	case permanentStopping, permanentJoined:
		if r.Receiver == nil || r.Receiver.OwnerID == "" || r.Receiver.Generation < 0 ||
			r.Registration.RegisteredAt.IsZero() || !sameDocumentRegistration(r.Receiver.Registration, r.Registration) {
			return errors.New("permanent wake stop record describes a different captured receiver")
		}
		if r.Phase == permanentStopping && r.Joined == nil {
			return nil
		}
		result := r.Joined
		if r.Phase == permanentJoined && result != nil && result.Version == 1 &&
			result.Scope == "captured-managed-worker" && result.ManagedJoined && !result.CompletedAt.IsZero() &&
			result.AcceptedInputDisposition == "not_certified" && sameManagedReceiver(result.Receiver, *r.Receiver) {
			return nil
		}
	}
	return errors.New("permanent wake lifecycle record has no recognized outcome")
}

func validatePermanentOutcomeTarget(raw json.RawMessage, runID, grantID string) error {
	target, err := awid.DecodeJSONObject(raw)
	if err != nil || target["run_id"] != runID || target["grant_id"] != grantID || !canonicalPermanentTargetMembers(target) {
		return errors.New("the retained permanent wake target has ambiguous or mismatched authority")
	}
	return nil
}

func canonicalPermanentTargetMembers(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key != strings.ToLower(key) || !canonicalPermanentTargetMembers(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !canonicalPermanentTargetMembers(child) {
				return false
			}
		}
	}
	return true
}

func (s *Store) savePermanentStop(record permanentStopRecord) error {
	if err := record.Registration.ValidatePermanentReceiver(); err != nil {
		return err
	}
	if err := record.validate(); err != nil {
		return err
	}
	history, err := s.readPermanentHistory()
	if err != nil {
		return err
	}
	history.Records[permanentStopKey(record.Registration)] = record
	return s.writePermanentHistory(history)
}

// A later run may reuse the home only once all earlier operations have a
// positive terminal outcome in the original complete history.
func (s *Store) permanentPredecessorPending(reg Registration) error {
	if !reg.IsPermanentReceiver() {
		if _, err := os.Lstat(filepath.Join(s.Dir(), permanentReceiverDir)); errors.Is(err, os.ErrNotExist) {
			required, err := standingwake.PermanentHistoryRequired(s.Dir())
			if err != nil || !required {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	history, err := s.readPermanentHistory()
	if err != nil {
		return err
	}
	hasPredecessor := false
	for _, record := range history.Records {
		previous := record.Registration
		if previous.Home != reg.Home {
			continue
		}
		if reg.Permanent != nil && previous.Permanent.RunID == reg.Permanent.RunID {
			if previous.Permanent.GrantID != reg.Permanent.GrantID {
				return errors.New("the same permanent run is already bound to a different grant")
			}
			continue
		}
		if record.Phase != permanentJoined && record.Phase != permanentNotAdmitted {
			return errors.New("a previous permanent wake receiver at this home has an unconfirmed outcome")
		}
		hasPredecessor = true
	}
	if hasPredecessor {
		return s.syncPermanentOutcome()
	}
	return nil
}

// CheckStandingMutation protects a tagged receiver from ordinary offline
// registration and deregistration, which cannot join it or certify absence.
func (s *Store) CheckStandingMutation(home string) error {
	canonical, err := CanonicalHome(home)
	if err != nil {
		return err
	}
	return s.permanentPredecessorPending(Registration{Home: canonical})
}
