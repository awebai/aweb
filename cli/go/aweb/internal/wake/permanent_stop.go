package wake

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/pathpreflight"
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

func (s *Store) permanentStopPath(reg Registration) (string, error) {
	if err := reg.ValidatePermanentReceiver(); err != nil {
		return "", err
	}
	name := HomeKey(reg.Home) + "-" + reg.Permanent.RunID + "-" + reg.Permanent.GrantID
	path := filepath.Join(s.Dir(), "permanent-receiver.d", name+".json")
	if err := pathpreflight.RejectSymlinkedExistingComponents(path, "permanent wake lifecycle", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Store) loadPermanentStop(reg Registration) (*permanentStopRecord, error) {
	path, err := s.permanentStopPath(reg)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var record permanentStopRecord
	if ok, err := readJSON(path, &record); err != nil || !ok {
		return nil, fmt.Errorf("read permanent wake lifecycle record: %v", err)
	}
	stored := record.Registration
	if stored.Permanent == nil || *stored.Permanent != *reg.Permanent || stored.Home != reg.Home || len(record.Target) == 0 {
		return nil, errors.New("permanent wake lifecycle record describes a different receiver")
	}
	if err := record.validate(); err != nil {
		return nil, err
	}
	return &record, nil
}

func (r permanentStopRecord) validate() error {
	switch r.Phase {
	case permanentAdmitting, permanentNotAdmitted:
		if r.Receiver == nil && r.Joined == nil {
			return nil
		}
	case permanentStopping, permanentJoined:
		if r.Receiver == nil || r.Receiver.OwnerID == "" || !sameDocumentRegistration(r.Receiver.Registration, r.Registration) {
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

func (s *Store) savePermanentStop(record permanentStopRecord) error {
	path, err := s.permanentStopPath(record.Registration)
	if err != nil {
		return err
	}
	return writeJSONAtomic(path, record)
}

// A later run may reuse the home only once all earlier operations have a
// positive terminal outcome.
func (s *Store) permanentPredecessorPending(reg Registration) error {
	path, err := s.permanentStopPath(reg)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prefix := HomeKey(reg.Home) + "-"
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) || entry.Name() == filepath.Base(path) {
			continue
		}
		name := filepath.Join(dir, entry.Name())
		key := strings.TrimSuffix(strings.TrimPrefix(entry.Name(), prefix), ".json")
		if len(key) != 73 || key[36] != '-' || !strings.HasSuffix(entry.Name(), ".json") {
			return errors.New("permanent wake has an unreadable lifecycle record for this home")
		}
		if err := pathpreflight.RejectSymlinkedExistingComponents(name, "permanent wake lifecycle", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
			return err
		}
		previous := reg
		previous.Permanent = &PermanentReceiverKey{RunID: key[:36], GrantID: key[37:]}
		record, err := s.loadPermanentStop(previous)
		if err != nil {
			return err
		}
		if record == nil || (record.Phase != permanentJoined && record.Phase != permanentNotAdmitted) {
			return errors.New("a previous permanent wake receiver at this home has an unconfirmed outcome")
		}
	}
	return nil
}
