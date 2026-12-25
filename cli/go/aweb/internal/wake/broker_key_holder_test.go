package wake

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The key holder's report is in the live status and in status.json, so that a
// running holder can be asked, read-only, what it holds.
func TestBrokerKeepsTheKeyHoldersReport(t *testing.T) {
	store := tempStore(t)
	broker := newBrokerForUnit(t, store, newClock().now)
	if broker.Status().KeyHolder != nil {
		t.Fatal("a holder that never reported has a state")
	}
	failed := time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC)
	broker.SetKeyHolder(KeyHolderStatus{Teams: []KeyHolderTeam{{TeamID: "main:example.org", Registry: "https://registry.example.org"}}, LastError: "main:example.org: refused", LastErrorAt: failed})
	live := broker.Status().KeyHolder
	if live == nil || len(live.Teams) != 1 || live.Teams[0].TeamID != "main:example.org" || live.LastErrorAt != failed {
		t.Fatalf("live status: %+v", live)
	}
	raw, err := os.ReadFile(store.StatusPath())
	if err != nil {
		t.Fatal(err)
	}
	var written struct {
		KeyHolder *KeyHolderStatus `json:"key_holder"`
	}
	if err := json.Unmarshal(raw, &written); err != nil || written.KeyHolder == nil || written.KeyHolder.Teams[0].Registry != "https://registry.example.org" || written.KeyHolder.LastError != "main:example.org: refused" {
		t.Fatalf("status.json: %s, %v", raw, err)
	}
	broker.SetKeyHolder(KeyHolderStatus{None: "no founding"})
	if now := broker.Status().KeyHolder; now.None != "no founding" || len(now.Teams) != 0 {
		t.Fatalf("after holding none: %+v", now)
	}
}

// The machine act loop's report is kept the same way.
func TestBrokerKeepsTheMachineActsReport(t *testing.T) {
	store := tempStore(t)
	broker := newBrokerForUnit(t, store, newClock().now)
	if broker.Status().MachineActs != nil {
		t.Fatal("a loop that never reported has a state")
	}
	broker.SetMachineActs(MachineActsStatus{Service: "https://app.example.org", Directory: "/srv/org"})
	raw, err := os.ReadFile(store.StatusPath())
	if err != nil {
		t.Fatal(err)
	}
	var written struct {
		MachineActs *MachineActsStatus `json:"machine_acts"`
	}
	if err := json.Unmarshal(raw, &written); err != nil || written.MachineActs == nil || *written.MachineActs != *broker.Status().MachineActs || written.MachineActs.Service != "https://app.example.org" {
		t.Fatalf("status.json: %s, %v", raw, err)
	}
	broker.SetMachineActs(MachineActsStatus{None: "no service is set"})
	if now := broker.Status().MachineActs; now.None != "no service is set" || now.Service != "" {
		t.Fatalf("after asking none: %+v", now)
	}
}
