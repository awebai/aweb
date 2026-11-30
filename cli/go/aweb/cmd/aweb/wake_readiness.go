package main

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/releaseversion"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/awebai/aw/aweb/internal/wake/session"
)

// The broker's session-inspection stages that readiness reads.
const (
	readinessInspectStart = "inspect_start"
	readinessInspectError = "inspect_error"
)

// readinessInput is the evidence for one home's verdict. Rejected is the
// resolver's diagnosis when the home's stored registration names an identity
// home that is no longer standing.
type readinessInput struct {
	Home                 string
	Status               wake.Status
	Registration         *wake.Registration
	Rejected             string
	MinimumDaemonVersion string
	ControlError         error
	Now                  time.Time
}

// evaluateReadiness projects the delivery evidence for one home without
// inspecting or changing a session. Unknown terminal readiness and old
// observations stay advisory; neither disables an idle receiver. A control
// transport failure is not proof that the daemon is absent.
func evaluateReadiness(input readinessInput) wake.ReadinessVerdict {
	out := wake.ReadinessVerdict{Home: input.Home, DaemonVersion: input.Status.DaemonVersion, UpdatedAt: input.Status.UpdatedAt, Advisories: []wake.ReadinessAdvisoryCode{}}
	fail := func(code wake.ReadinessCode, reason string) wake.ReadinessVerdict {
		out.Code, out.Reason = code, reason
		return out
	}
	// A saved registration the standing client cannot accept never becomes
	// ready by starting the broker, so it is reported first.
	if input.Rejected != "" {
		out.Detail = input.Rejected
		return fail(wake.ReadinessRegistrationMismatch, "The saved registration names an identity home that is not standing; register this home again with standing identity homes.")
	}
	// A missing listener establishes absence only if the store's lock probe
	// also found no owner. An interrupted exchange is still unavailable.
	if input.ControlError != nil && (!errors.Is(input.ControlError, wake.ErrDaemonDown) || input.Status.DaemonRunning) {
		return fail(wake.ReadinessDaemonUnavailable, "Wake control is unavailable; inspect the control error and restore the wake service before retrying.")
	}
	if !input.Status.DaemonRunning {
		return fail(wake.ReadinessDaemonNotRunning, "Start the wake service, then rerun aweb wake status.")
	}
	if input.Status.DaemonVersion == "" {
		return fail(wake.ReadinessVersionUnknown, "Restart the wake service with a supported release so it can report its version.")
	}
	if input.MinimumDaemonVersion != "" {
		order, valid := releaseversion.Compare(input.Status.DaemonVersion, input.MinimumDaemonVersion)
		if !valid {
			return fail(wake.ReadinessVersionUnknown, "The daemon or required version is not a supported release spelling; check the versions before retrying.")
		}
		if order < 0 {
			return fail(wake.ReadinessDaemonOutdated, "Upgrade and restart the wake service to the required version, then retry.")
		}
	}
	var row *wake.InstanceStatus
	for index := range input.Status.Instances {
		candidate := &input.Status.Instances[index]
		if candidate.Home == input.Home {
			if row != nil {
				return fail(wake.ReadinessRegistrationMismatch, "Multiple live rows name this home; register its current binding again and retry.")
			}
			row = candidate
		}
	}
	if input.Registration == nil || row == nil {
		return fail(wake.ReadinessHomeNotRegistered, "Register this home with aweb wake register, then retry.")
	}
	out.LastInspectAt = row.LastInspectAt
	if row.RegistrationPending || row.ConflictHome != "" {
		return fail(wake.ReadinessRegistrationMismatch, "The live receiver has not accepted this registration; resolve its conflict or register the current binding again.")
	}
	if err := compareReadinessRegistration(*input.Registration, *row); err != nil {
		out.Detail = err.Error()
		return fail(wake.ReadinessRegistrationMismatch, "The live receiver differs from its saved registration; register its current binding again and retry.")
	}
	if input.Status.UpdatedAt.IsZero() {
		return fail(wake.ReadinessTimestampUnknown, "Wake status has no observation timestamp; restart the wake service and retry.")
	}
	if input.Status.UpdatedAt.After(input.Now) || row.LastInspectAt.After(input.Now) || row.LastInspectAt.After(input.Status.UpdatedAt) {
		return fail(wake.ReadinessObservationInvalid, "The wake observation time is in the future or after its snapshot; check the host clock and retry.")
	}
	if row.Paused || row.ChannelCore.Paused || row.ChannelCore.ReadinessPaused {
		return fail(wake.ReadinessPaused, "Resume this home with aweb wake resume before expecting delivery.")
	}
	if !row.ChannelCore.Running {
		return fail(wake.ReadinessWorkerNotRunning, "The delivery worker is not running; inspect its status and restore the wake service.")
	}
	if row.LastError != "" || row.ChannelCore.LastError != "" {
		return fail(wake.ReadinessWorkerError, "The wake worker reports an error; repair the error shown in its status and retry.")
	}
	if len(row.ChannelCore.BindingErrors) != 0 {
		return fail(wake.ReadinessBindingError, "A receive binding reports an error; repair that binding and register it again.")
	}
	if row.ChannelCore.ReadinessError != "" || row.ChannelCore.ReadinessWaiting == readinessInspectError {
		return fail(wake.ReadinessInspectionError, "Session inspection failed; repair the reported inspection error and retry.")
	}
	for _, state := range []string{row.ChannelCore.ReadinessState, row.LastState} {
		switch session.NormalizeState(state) {
		case session.StateStopped, session.StateShell:
			return fail(wake.ReadinessEndpointUnusable, "Launch the intended agent session; wake input cannot be sent to a stopped harness or shell.")
		case session.StateBlocked:
			return fail(wake.ReadinessSessionWaiting, "The session is waiting on a person or modal; resolve it before expecting wake input.")
		}
	}
	if row.Phase == wake.PhaseInactive {
		return fail(wake.ReadinessEndpointUnusable, "Launch the agent session and register its current home before expecting delivery.")
	}
	for _, binding := range row.ReceiveIdentities {
		if !binding.StreamAdmitted || binding.StreamPhase != string(wake.StreamLive) {
			return fail(wake.ReadinessStreamDisconnected, "A registered receive stream is not connected; inspect its cause and restore the connection.")
		}
	}
	if input.Now.Sub(input.Status.UpdatedAt) > 30*time.Second || (!row.LastInspectAt.IsZero() && input.Now.Sub(row.LastInspectAt) > 30*time.Second) {
		out.Advisories = append(out.Advisories, wake.ReadinessObservationAged)
	}
	if row.LastInspectAt.IsZero() || row.ChannelCore.ReadinessState == "" || row.ChannelCore.ReadinessWaiting == "" {
		out.Advisories = append(out.Advisories, wake.ReadinessObservationUnproven)
	}
	if row.ChannelCore.ReadinessWaiting == readinessInspectStart {
		out.Advisories = append(out.Advisories, wake.ReadinessInspectionPending)
	}
	out.Ready, out.Code, out.Reason = true, wake.Ready, "The registered receiver is ready; this is not a delivery or consumption receipt."
	return out
}

// compareReadinessRegistration checks that the saved registration and the
// live row describe the same complete receiver.
func compareReadinessRegistration(expected wake.Registration, row wake.InstanceStatus) error {
	live := wake.Registration{Home: row.Home, IdentityHome: row.IdentityHome, Delivery: row.Delivery, RuntimeDelivery: row.RuntimeDelivery, PrimaryIdentityHome: row.PrimaryIdentityHome, Backend: row.Backend, PresenceIdentities: row.PresenceIdentities}
	for _, binding := range row.ReceiveIdentities {
		if binding.DeliveryOwner != wake.ReceiveOwnerSessionHints {
			return fmt.Errorf("receive owner differs")
		}
		live.ReceiveIdentities = append(live.ReceiveIdentities, wake.ReceiveIdentity{IdentityHome: binding.IdentityHome, TeamID: binding.TeamID, Label: binding.Label, DeliveryOwner: binding.DeliveryOwner, EventClasses: binding.EventClasses, Controls: binding.Controls})
	}
	canonicalExpected, err := expected.Normalized()
	if err != nil {
		return err
	}
	canonicalLive, err := live.Normalized()
	if err != nil {
		return err
	}
	canonicalExpected.RegisteredAt, canonicalLive.RegisteredAt = time.Time{}, time.Time{}
	for _, registration := range []*wake.Registration{&canonicalExpected, &canonicalLive} {
		slices.SortFunc(registration.ReceiveIdentities, func(left, right wake.ReceiveIdentity) int {
			return strings.Compare(left.IdentityHome+"\x00"+left.TeamID, right.IdentityHome+"\x00"+right.TeamID)
		})
	}
	if !reflect.DeepEqual(canonicalExpected, canonicalLive) {
		return fmt.Errorf("registration differs")
	}
	return nil
}
