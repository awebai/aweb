package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// keepHome records that the home of name the framework kept, by its marker
// home, is what the start asked by requestID left.
func (m *machineActs) keepHome(requestID, name string, home *keptHome) error {
	if err := os.MkdirAll(m.keptDir(), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(keptStart{V: 1, RequestID: requestID, Name: name,
		BindingID: home.Cleanup.CapabilityMeta.Messaging.Binding.ID, KeptAt: m.now().UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	return atomicfile.Write(m.keptPath(name), data, 0o600)
}

// ownFailedStart reports whether the home of name, by its marker home, is
// one the machine recorded as left by a start of its own that did not
// complete: the framework's marker says the start the record names left it
// and sent no launch, and it was made with this machine's seat, the very
// seat the record names.
func (m *machineActs) ownFailedStart(name string, home *keptHome, machine string) bool {
	data, err := readSeatBindingPrivateFileBytes(m.keptPath(name), 4096)
	var record keptStart
	if err != nil || json.Unmarshal(data, &record) != nil {
		return false
	}
	seat := home.Cleanup.CapabilityMeta.Messaging.Binding
	return record.V == 1 && record.Name == name && home.Instance == name && home.leftBy(record.RequestID) &&
		home.Spawn.LaunchDispatched != nil && !*home.Spawn.LaunchDispatched &&
		record.BindingID != "" && record.BindingID == seat.ID && seat.Issuer.ID == machine
}

// heldBy is the code of what holds the name of a home the framework kept.
func heldBy(home *keptHome) string {
	switch home.Said["aweb.messaging"].Reason {
	case "seat_member":
		return machineActSeatNotReleased
	case machineActSeatUnsettled:
		return machineActSeatUnsettled
	}
	return machineActStartHomeKept
}

// retirePlan is the framework's plan of a retire of name: its revision and
// the marker of the home it is a plan for, nil for a home the framework did
// not keep. It changes nothing.
func (m *machineActs) retirePlan(ctx context.Context, name string) (revision string, home *keptHome, ok bool) {
	var plan struct {
		Revision string `json:"planRevision"`
		Facts    struct {
			Kept *keptHome `json:"rollbackIncomplete"`
		} `json:"facts"`
	}
	planned := m.runFramework(ctx, "retire", name, "--plan", "--json")
	if !planned.OK || json.Unmarshal(planned.Result, &plan) != nil || plan.Revision == "" {
		return "", nil, false
	}
	return plan.Revision, plan.Facts.Kept, true
}

// retireKept applies the framework's retire of name under the plan of
// revision, with key as its idempotency key, and reports whether the
// framework's receipt says that retire, of that plan and under that key,
// removed the home. A plan that is no longer the home's, a retire that did
// not complete and an answer that is not that receipt are all false: the
// home is then as it was, as far as the machine knows.
func (m *machineActs) retireKept(ctx context.Context, name, revision, key string) bool {
	ctx, cancel := context.WithTimeout(ctx, machineActRunLimit)
	defer cancel()
	stdout, stderr, exit, err := captureFramework(ctx, m.framework, m.directory, nil, "retire", name, "--plan-revision", revision, "--idempotency-key", key, "--json")
	// The framework prints the receipt of a retire it ran as it is, and
	// that of one it ran before, under the same key, as a result.
	type receipt struct {
		Retired    string   `json:"retired"`
		Removed    *bool    `json:"removedDir"`
		Incomplete []string `json:"rollbackIncomplete"`
		Retained   string   `json:"retainedHome"`
		Deferred   bool     `json:"deferred"`
		Revision   string   `json:"planRevision"`
		Key        string   `json:"idempotencyKey"`
	}
	var answer struct {
		receipt
		OK     *bool    `json:"ok"`
		Result *receipt `json:"result"`
		Error  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err != nil || json.Unmarshal(stdout, &answer) != nil {
		m.logf("machine act: the framework's retire of %s gave no answer (exit %d): %v %s", name, exit, err, strings.TrimSpace(string(stderr)))
		return false
	}
	if answer.Error != nil {
		m.logf("machine act: the framework's retire of %s refused %s: %s", name, answer.Error.Code, answer.Error.Message)
		return false
	}
	got := answer.receipt
	if answer.Result != nil {
		got = *answer.Result
	}
	return exit == 0 && got.Retired == name && got.Removed != nil && *got.Removed && len(got.Incomplete) == 0 && got.Retained == "" && !got.Deferred &&
		got.Revision == revision && got.Key == key
}
