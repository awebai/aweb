package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/wake"
)

func readinessEvidence(t *testing.T) readinessInput {
	t.Helper()
	home := t.TempDir()
	identityHome := filepath.Join(home, ".aw")
	if err := os.Mkdir(identityHome, 0o700); err != nil {
		t.Fatal(err)
	}
	registration, err := (wake.Registration{Home: home, IdentityHome: identityHome, Delivery: wake.DeliverySession}).Normalized()
	if err != nil {
		t.Fatal(err)
	}
	row := wake.InstanceStatus{Home: registration.Home, IdentityHome: registration.IdentityHome, Delivery: registration.Delivery, RuntimeDelivery: registration.RuntimeDelivery, Phase: wake.PhaseActive, ChannelCore: wake.ChannelCoreStatus{Running: true, ReadinessState: "unknown", ReadinessWaiting: "inspect_done"}}
	now := time.Now().UTC()
	row.LastInspectAt = now
	for _, binding := range registration.ReceiveBindings() {
		row.ReceiveIdentities = append(row.ReceiveIdentities, wake.ReceiveIdentityStatus{IdentityHome: binding.IdentityHome, TeamID: binding.TeamID, Label: binding.Label, Controls: binding.Controls, DeliveryOwner: binding.DeliveryOwner, EventClasses: binding.EventClasses, StreamAdmitted: true, StreamPhase: string(wake.StreamLive)})
	}
	return readinessInput{Home: registration.Home, Registration: &registration, Status: wake.Status{UpdatedAt: now, DaemonRunning: true, DaemonVersion: "1.36.59", Instances: []wake.InstanceStatus{row}}, MinimumDaemonVersion: "1.36.13", Now: now}
}

func TestReadinessRequiresIndependentDaemonRegistrationStreamAndWorkerEvidence(t *testing.T) {
	for _, test := range []struct {
		name   string
		code   wake.ReadinessCode
		change func(*readinessInput)
	}{
		{"unavailable control is not absence", wake.ReadinessDaemonUnavailable, func(in *readinessInput) { in.ControlError = errors.New("control response lost") }},
		{"stopped daemon", wake.ReadinessDaemonNotRunning, func(in *readinessInput) { in.Status.DaemonRunning = false }},
		{"missing listener and no daemon lock", wake.ReadinessDaemonNotRunning, func(in *readinessInput) {
			in.Status.DaemonRunning = false
			in.ControlError = wake.ErrDaemonDown
		}},
		{"missing listener with daemon lock held", wake.ReadinessDaemonUnavailable, func(in *readinessInput) { in.ControlError = wake.ErrDaemonDown }},
		{"failed exchange without daemon lock", wake.ReadinessDaemonUnavailable, func(in *readinessInput) {
			in.Status.DaemonRunning = false
			in.ControlError = errors.New("control response lost")
		}},
		{"unreported daemon version", wake.ReadinessVersionUnknown, func(in *readinessInput) { in.Status.DaemonVersion = "" }},
		{"old daemon", wake.ReadinessDaemonOutdated, func(in *readinessInput) { in.Status.DaemonVersion = "1.36.12" }},
		{"missing registration", wake.ReadinessHomeNotRegistered, func(in *readinessInput) { in.Registration = nil }},
		{"different identity target", wake.ReadinessRegistrationMismatch, func(in *readinessInput) { in.Status.Instances[0].IdentityHome = t.TempDir() }},
		{"different receive controls", wake.ReadinessRegistrationMismatch, func(in *readinessInput) { in.Status.Instances[0].ReceiveIdentities[0].Controls = false }},
		{"different delivery owner", wake.ReadinessRegistrationMismatch, func(in *readinessInput) { in.Status.Instances[0].ReceiveIdentities[0].DeliveryOwner = "other" }},
		{"different receive labels", wake.ReadinessRegistrationMismatch, func(in *readinessInput) { in.Status.Instances[0].ReceiveIdentities[0].Label = "other" }},
		{"identity home no longer standing", wake.ReadinessRegistrationMismatch, func(in *readinessInput) {
			in.Rejected = "identity_home_not_standing: identity_home: mixed"
		}},
		{"rejected registration with the daemon down", wake.ReadinessRegistrationMismatch, func(in *readinessInput) {
			in.Rejected = "identity_home_not_standing: identity_home: mixed"
			in.Status.DaemonRunning = false
		}},
		{"disconnected stream", wake.ReadinessStreamDisconnected, func(in *readinessInput) {
			in.Status.Instances[0].ReceiveIdentities[0].StreamPhase = string(wake.StreamRetrying)
		}},
		{"stopped worker", wake.ReadinessWorkerNotRunning, func(in *readinessInput) { in.Status.Instances[0].ChannelCore.Running = false }},
		{"worker error", wake.ReadinessWorkerError, func(in *readinessInput) { in.Status.Instances[0].ChannelCore.LastError = "failed" }},
		{"binding error", wake.ReadinessBindingError, func(in *readinessInput) {
			in.Status.Instances[0].ChannelCore.BindingErrors = map[string]string{"binding": "failed"}
		}},
		{"paused receiver", wake.ReadinessPaused, func(in *readinessInput) { in.Status.Instances[0].Paused = true }},
		{"failed inspection", wake.ReadinessInspectionError, func(in *readinessInput) { in.Status.Instances[0].ChannelCore.ReadinessWaiting = "inspect_error" }},
		{"shell endpoint", wake.ReadinessEndpointUnusable, func(in *readinessInput) { in.Status.Instances[0].ChannelCore.ReadinessState = "shell" }},
		{"permission modal", wake.ReadinessSessionWaiting, func(in *readinessInput) { in.Status.Instances[0].ChannelCore.ReadinessState = "blocked" }},
		{"missing status timestamp", wake.ReadinessTimestampUnknown, func(in *readinessInput) { in.Status.UpdatedAt = time.Time{} }},
		{"future snapshot", wake.ReadinessObservationInvalid, func(in *readinessInput) { in.Status.UpdatedAt = in.Now.Add(time.Second) }},
		{"inspect after snapshot", wake.ReadinessObservationInvalid, func(in *readinessInput) { in.Status.UpdatedAt = in.Now.Add(-time.Second) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := readinessEvidence(t)
			if got := evaluateReadiness(input); !got.Ready || got.Code != wake.Ready {
				t.Fatalf("valid neighbor: %#v", got)
			}
			test.change(&input)
			got := evaluateReadiness(input)
			if got.Ready || got.Code != test.code || got.Reason == "" {
				t.Fatalf("readiness=%#v want %s", got, test.code)
			}
		})
	}
}

func TestReadinessOldOrPendingObservationIsAdvisoryWithoutForcedInspection(t *testing.T) {
	input := readinessEvidence(t)
	input.Status.UpdatedAt = input.Now.Add(-time.Hour)
	input.Status.Instances[0].LastInspectAt = input.Status.UpdatedAt
	input.Status.Instances[0].ChannelCore.ReadinessWaiting = "inspect_start"
	got := evaluateReadiness(input)
	if !got.Ready || !slices.Contains(got.Advisories, wake.ReadinessObservationAged) || !slices.Contains(got.Advisories, wake.ReadinessInspectionPending) {
		t.Fatalf("idle observation wrongly refused: %#v", got)
	}
	input.Status.Instances[0].LastInspectAt = time.Time{}
	input.Status.Instances[0].ChannelCore.ReadinessWaiting = ""
	got = evaluateReadiness(input)
	if !got.Ready || !slices.Contains(got.Advisories, wake.ReadinessObservationUnproven) {
		t.Fatalf("unproven observation wrongly refused: %#v", got)
	}
}

// A rejected registration keeps its row for the verdict but contributes no
// accepted receiver and no stream; a stream an accepted neighbour also names
// is kept.
func TestWithoutRejectedDropsOnlyWhatTheRejectedRegistrationContributes(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := func(name string) string {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	onlyRejected, shared := dir("only-rejected"), dir("shared")
	registration := func(home, identityHome string) wake.Registration {
		r, err := (wake.Registration{Home: dir(home), IdentityHome: identityHome, Delivery: wake.DeliverySession}).Normalized()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	rejectedAlone, rejectedShared, neighbour := registration("a", onlyRejected), registration("b", shared), registration("c", shared)
	registrations := standingRegistrations{Accepted: []wake.Registration{neighbour}, Rejected: map[string]rejectedRegistration{
		rejectedAlone.Home:  {Diagnosis: "identity_home_not_standing: x", IdentityHomes: []string{onlyRejected}},
		rejectedShared.Home: {Diagnosis: "identity_home_not_standing: y", IdentityHomes: []string{shared}},
	}}
	receiver := &wake.ManagedReceiver{OwnerID: "owner", Generation: 1}
	status := wake.Status{
		Streams: []wake.StreamStatus{{IdentityHome: onlyRejected}, {IdentityHome: shared}},
		Instances: []wake.InstanceStatus{
			{Home: rejectedAlone.Home, ManagedReceiver: receiver},
			{Home: rejectedShared.Home, ManagedReceiver: receiver},
			{Home: neighbour.Home, ManagedReceiver: receiver},
		},
	}
	withoutRejected(&status, registrations)
	if len(status.Instances) != 3 || status.Instances[0].ManagedReceiver != nil || status.Instances[1].ManagedReceiver != nil || status.Instances[2].ManagedReceiver == nil {
		t.Fatalf("instances after rejection: %+v", status.Instances)
	}
	if len(status.Streams) != 1 || status.Streams[0].IdentityHome != shared {
		t.Fatalf("streams after rejection: %+v", status.Streams)
	}
}

func TestJudgedHomesKeepsARejectedHomeTheBrokerSkipped(t *testing.T) {
	status := wake.Status{Instances: []wake.InstanceStatus{{Home: "/instances/listed"}}}
	rejected := map[string]rejectedRegistration{"/instances/skipped": {Diagnosis: "identity_home_not_standing: x"}, "/instances/listed": {Diagnosis: "identity_home_not_standing: y"}}
	if got := judgedHomes(status, rejected, ""); !slices.Equal(got, []string{"/instances/listed", "/instances/skipped"}) {
		t.Fatalf("judged homes %v", got)
	}
	if got := judgedHomes(status, rejected, "/instances/asked"); !slices.Equal(got, []string{"/instances/asked"}) {
		t.Fatalf("judged homes for --home %v", got)
	}
}
