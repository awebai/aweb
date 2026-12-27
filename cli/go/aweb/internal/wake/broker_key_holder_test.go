package wake

import (
	"testing"
	"time"
)

// The key holder's report is in the live status, so that a running holder can
// be asked, read-only, what it holds.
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
	if live := broker.Status().MachineActs; live == nil || live.Service != "https://app.example.org" || live.Directory != "/srv/org" {
		t.Fatalf("live status: %+v", live)
	}
	broker.SetMachineActs(MachineActsStatus{None: "no service is set"})
	if now := broker.Status().MachineActs; now.None != "no service is set" || now.Service != "" {
		t.Fatalf("after asking none: %+v", now)
	}
}
