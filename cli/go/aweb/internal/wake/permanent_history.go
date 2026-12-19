package wake

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standingwake"
)

const (
	permanentReceiverDir = "permanent-receiver.d"
	permanentHistoryName = "history.json"
	permanentHistoryMax  = 4 * 1024 * 1024
)

// This snapshot is private to the tagged disposable broker. Keeping all
// entries together lets a missing or invalid history withhold every
// affirmative result, instead of interpreting a lost file as no admission.
type permanentHistory struct {
	Version int                               `json:"version"`
	Records map[string]permanentStopRecord    `json:"records"`
	Fences  map[string]permanentRecoveryFence `json:"fences"`
}

// InitializePermanentHistory atomically provisions a NEW disposable store,
// including its standing marker. It refuses existing or used directories.
// Only the original fixture launcher calls it, before running a broker.
func InitializePermanentHistory(dir string) error {
	return standingwake.InitializeFixture(dir, func(stage string) error {
		initial := permanentHistory{Version: 1, Records: map[string]permanentStopRecord{}, Fences: map[string]permanentRecoveryFence{}}
		return (&Store{dir: stage}).writePermanentHistory(initial)
	})
}

// CheckPermanentHistory verifies the original journal before tagged startup or
// an owner-qualified positive operation. It never initializes or repairs.
func CheckPermanentHistory(dir string) error {
	_, err := (&Store{dir: dir}).readPermanentHistory()
	return err
}

func (s *Store) permanentHistoryPath() string {
	return filepath.Join(s.Dir(), permanentReceiverDir, permanentHistoryName)
}

func (s *Store) readPermanentHistory() (permanentHistory, error) {
	var history permanentHistory
	required, err := standingwake.PermanentHistoryRequired(s.Dir())
	if err != nil {
		return history, err
	}
	if !required {
		return history, errors.New("the selected store has no tagged permanent history marker")
	}
	path := s.permanentHistoryPath()
	if err := pathpreflight.PreflightFile(path, "permanent wake history", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return history, err
	}
	f, err := os.Open(path)
	if err != nil {
		return history, fmt.Errorf("the original permanent wake history is unavailable: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return history, errors.New("the original permanent wake history must be a private regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, permanentHistoryMax+1))
	if err != nil || len(raw) > permanentHistoryMax ||
		json.Unmarshal(raw, &history) != nil || history.Version != 1 || history.Records == nil || history.Fences == nil {
		return history, errors.New("the original permanent wake history is invalid or incomplete")
	}
	// The sole writer emits one canonical snapshot. Exact round-trip comparison
	// also catches duplicate or case-aliased members at any typed level that
	// Go's JSON decoder would otherwise accept and collapse.
	canonical, err := json.Marshal(history)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return history, errors.New("the original permanent wake history has ambiguous or noncanonical contents")
	}
	for key, record := range history.Records {
		reg := record.Registration
		if reg.ValidatePermanentReceiver() != nil || permanentStopKey(reg) != key || record.validate(s.Dir()) != nil {
			return history, errors.New("the original permanent wake history has a mismatched receiver")
		}
		if _, fenced := history.Fences[permanentRecoveryKey(PermanentRecoveryTarget{Home: reg.Home, RunID: reg.Permanent.RunID})]; fenced {
			return history, errors.New("the original permanent wake history has both a receiver record and a run-only fence")
		}
	}
	for key, fence := range history.Fences {
		target := fence.PermanentRecoveryTarget
		if target.Validate() != nil || permanentRecoveryKey(target) != key || fence.validate(s.Dir(), target) != nil {
			return history, errors.New("the original permanent wake history has a mismatched admission fence")
		}
	}
	return history, nil
}

func (s *Store) writePermanentHistory(history permanentHistory) error {
	raw, err := json.Marshal(history)
	if err != nil {
		return err
	}
	if len(raw)+1 > permanentHistoryMax {
		return errors.New("the original permanent wake history is full")
	}
	// Use the same synced, atomic writer for startup history and all lifecycle
	// transitions. The original marker is published only after this succeeds.
	writer := atomicfile.Options{Mode: 0o600, ParentMode: 0o700}
	if err := writer.Write(s.permanentHistoryPath(), append(raw, '\n')); err != nil {
		return err
	}
	return s.syncPermanentOutcome()
}
