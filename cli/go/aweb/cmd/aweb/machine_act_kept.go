package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// keptStart is the machine's record of a home the framework kept when a
// start of the machine's own failed: the act that asked for the start, the
// agent's name and the seat the home was made with. A later start of that
// name clears a kept home only against this record (startMembersAgent).
type keptStart struct {
	V         int    `json:"v"`
	RequestID string `json:"request_id"`
	Name      string `json:"name"`
	BindingID string `json:"binding_id"`
	KeptAt    string `json:"kept_at"`
}

// keptDir is where the machine keeps those records, beside the acts it has
// seen.
func (m *machineActs) keptDir() string { return m.seen + "-kept" }

func (m *machineActs) keptPath(name string) string {
	return filepath.Join(m.keptDir(), name+".json")
}

// keepHome records that home is what the start asked by requestID left.
func (m *machineActs) keepHome(requestID string, home *agentHere) error {
	if err := os.MkdirAll(m.keptDir(), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(keptStart{V: 1, RequestID: requestID, Name: home.Instance,
		BindingID: home.Kept.Cleanup.CapabilityMeta.Messaging.Binding.ID, KeptAt: m.now().UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	return atomicfile.Write(m.keptPath(home.Instance), data, 0o600)
}

// ownFailedStart reports whether home is one the machine recorded as left by
// a start of its own that did not complete: a home that never ran, made with
// this machine's seat and the very seat the record names.
func (m *machineActs) ownFailedStart(home *agentHere, machine string) bool {
	data, err := readSeatBindingPrivateFileBytes(m.keptPath(home.Instance), 4096)
	var record keptStart
	if err != nil || json.Unmarshal(data, &record) != nil {
		return false
	}
	seat, launched := home.Kept.Cleanup.CapabilityMeta.Messaging.Binding, home.Kept.Cleanup.Launched
	return record.V == 1 && record.Name == home.Instance && record.BindingID != "" && record.BindingID == seat.ID &&
		seat.Issuer.ID == machine && launched != nil && !*launched
}

// heldBy is the code of what holds the name of a home the framework kept.
func heldBy(home *agentHere) string {
	switch home.Kept.Said["aweb.messaging"].Reason {
	case "seat_member":
		return machineActSeatNotReleased
	case machineActSeatUnsettled:
		return machineActSeatUnsettled
	}
	return machineActStartHomeKept
}
