package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/releaseversion"
	"github.com/awebai/aw/aweb/internal/wake"
)

// wakeStatusAnswer is wake_status's answer: the broker's status and one
// readiness verdict per home.
type wakeStatusAnswer struct {
	wake.Status
	Readiness    []wake.ReadinessVerdict `json:"readiness"`
	ControlError string                  `json:"control_error,omitempty"`
}

// wakeHomeStatusAnswer is wake_status_home's answer: one home's verdict.
type wakeHomeStatusAnswer struct {
	wake.Status
	Readiness    wake.ReadinessVerdict `json:"readiness"`
	ControlError string                `json:"control_error,omitempty"`
}

// errNoStandingStore stands in for the control exchange when no store
// exists: nothing is registered and no broker serves it, so no socket is
// touched.
var errNoStandingStore = fmt.Errorf("no standing wake store: %w", wake.ErrDaemonDown)

// wakeStatus reads the broker's status, falling back to the store's files
// when control fails. A missing store reports nothing registered. home, when
// set, is the one canonical home to judge; otherwise every home the status
// or the store names is judged.
func wakeStatus(stateDir, home, minimumVersion string, clock func() time.Time) (wake.Status, []wake.ReadinessVerdict, error, error) {
	if minimumVersion != "" {
		if _, valid := releaseversion.Compare(minimumVersion, minimumVersion); !valid {
			return wake.Status{}, nil, nil, usage("invalid --min-daemon-version %q; pass a release version such as 1.36.13", minimumVersion)
		}
	}
	store, err := wakeStore(stateDir, false)
	if err != nil {
		return wake.Status{}, nil, nil, err
	}
	var (
		status        wake.Status
		controlErr    error
		registrations = standingRegistrations{Rejected: map[string]rejectedRegistration{}}
	)
	if store == nil {
		status = wake.Status{UpdatedAt: clock(), MaxStreams: wake.DefaultMaxStreams, Streams: []wake.StreamStatus{}, Instances: []wake.InstanceStatus{}}
		controlErr = errNoStandingStore
	} else {
		// The registry is judged before anything normalizes a stored field.
		registrations, err = loadStandingRegistrations(store)
		if err != nil {
			return wake.Status{}, nil, nil, err
		}
		response, callErr := wake.Call(store.SocketPath(), wake.ControlRequest{Op: wake.OpStatus})
		switch {
		case callErr == nil && response.Status != nil:
			status = *response.Status
		case callErr != nil:
			// A stored snapshot is diagnostic evidence, never permission for a
			// mutation fallback; the control failure stays in the verdicts.
			controlErr = callErr
			status, err = statusFromStandingStore(store, registrations, wake.DefaultMaxStreams)
			if err != nil {
				return wake.Status{}, nil, nil, fmt.Errorf("read the wake snapshot after a control failure: %w; restore wake control or repair its stored status before retrying", errors.Join(callErr, err))
			}
		default:
			return wake.Status{}, nil, nil, fmt.Errorf("wake control returned no status; restart the wake service and retry")
		}
	}
	status.ClassifyDaemonVersion()
	withoutRejected(&status, registrations)

	accepted := map[string]wake.Registration{}
	for _, registration := range registrations.Accepted {
		accepted[registration.Home] = registration
	}
	// The broker stamps a live snapshot during the call, so readiness reads
	// the clock only once the answer is in.
	now := clock()
	homes := judgedHomes(status, registrations.Rejected, home)
	verdicts := make([]wake.ReadinessVerdict, 0, len(homes))
	for _, h := range homes {
		input := readinessInput{Home: h, Status: status, MinimumDaemonVersion: minimumVersion, ControlError: controlErr, Rejected: registrations.Rejected[h].Diagnosis, Now: now}
		if registration, ok := accepted[h]; ok {
			input.Registration = &registration
		}
		verdicts = append(verdicts, evaluateReadiness(input))
	}
	return status, verdicts, controlErr, nil
}

// judgedHomes is the one home asked for, or every home the status names
// plus every rejected registration's home, which a broker that skipped it
// does not list.
func judgedHomes(status wake.Status, rejected map[string]rejectedRegistration, home string) []string {
	if home != "" {
		return []string{home}
	}
	homes := []string{}
	seen := map[string]bool{}
	for _, row := range status.Instances {
		if !seen[row.Home] {
			seen[row.Home] = true
			homes = append(homes, row.Home)
		}
	}
	extra := []string{}
	for registered := range rejected {
		if !seen[registered] {
			extra = append(extra, registered)
		}
	}
	slices.Sort(extra)
	return append(homes, extra...)
}

func refusalMessage(err error) string {
	var typed *refusal
	if errors.As(err, &typed) {
		return typed.message
	}
	return err.Error()
}

// withoutRejected removes what a rejected registration would contribute to
// delivery: its accepted receiver, its stream admission on the instance and
// its receive rows, and the streams only it names. Its row stays, so the
// verdict can name it, and a stream an accepted neighbour names is kept.
func withoutRejected(status *wake.Status, registrations standingRegistrations) {
	if len(registrations.Rejected) == 0 {
		return
	}
	accepted := map[string]bool{}
	for _, registration := range registrations.Accepted {
		for _, binding := range registration.ReceiveBindings() {
			accepted[bindingKey(binding.IdentityHome, binding.TeamID)] = true
		}
	}
	// A rejected registration's streams are named by the bindings its live
	// row reports, and by the identity homes its saved file spells, never
	// by resolving those.
	excluded := map[string]bool{}
	exclude := func(key string) {
		if !accepted[key] {
			excluded[key] = true
		}
	}
	for _, rejected := range registrations.Rejected {
		for _, identityHome := range rejected.IdentityHomes {
			exclude(bindingKey(identityHome, ""))
		}
	}
	for index := range status.Instances {
		row := &status.Instances[index]
		if _, bad := registrations.Rejected[row.Home]; !bad {
			continue
		}
		row.ManagedReceiver = nil
		row.StreamAdmitted = false
		for binding := range row.ReceiveIdentities {
			receive := &row.ReceiveIdentities[binding]
			receive.StreamAdmitted = false
			exclude(bindingKey(receive.IdentityHome, receive.TeamID))
		}
	}
	streams := status.Streams[:0]
	for _, stream := range status.Streams {
		if !excluded[bindingKey(stream.IdentityHome, stream.TeamID)] {
			streams = append(streams, stream)
		}
	}
	status.Streams = streams
}

// managedStopCode is the typed code of a guarded deregister failure: the
// broker's own E_WAKE_ code when it named one, else unknown, because a lost
// or malformed answer never confirms a stop.
var managedStopCodes = regexp.MustCompile(`E_WAKE_(RECEIVER_MISMATCH|NO_MANAGED_WORKER|STOP_UNSUPPORTED|STOP_INCOMPLETE|STOP_UNKNOWN)\b`)

func managedStopCode(err error) string {
	if code := managedStopCodes.FindString(err.Error()); code != "" {
		return code
	}
	return "E_WAKE_STOP_UNKNOWN"
}

// guardedDeregister asks the broker to stop and join home's captured managed
// worker, and returns its receipt. It never falls back to the ordinary
// deregister.
func guardedDeregister(stateDir, home, expectedSource string) (*wake.ManagedStopReceipt, error) {
	data, err := readJSONSource(expectedSource)
	if err != nil {
		return nil, usage("read --expect-registration: %v", err)
	}
	// The expected registration passes the standing checks as given, before
	// the released normalization can trim, resolve or read through it.
	var raw struct {
		Registration json.RawMessage `json:"registration"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Registration) == 0 {
		return nil, usage("--expect-registration needs a managed_receiver with a registration")
	}
	if permanentWakeFixtureEnabled && hasPermanentWakeMarker(raw.Registration) {
		if stateDir == "" {
			return nil, usage("permanent wake managed stop requires explicit --state-dir")
		}
		if _, err := readTaggedWakeRegistration(raw.Registration); err != nil {
			return nil, refuse("E_WAKE_RECEIVER_MISMATCH", "the expected permanent receiver is invalid: %v", err)
		}
	} else if err := checkRegistrationDocument(raw.Registration); err != nil {
		return nil, refuse("E_WAKE_RECEIVER_MISMATCH", "the expected receiver is not a standing registration: %s: %s", refusalCode(err), refusalMessage(err))
	}
	var expected wake.ManagedReceiver
	if err := json.Unmarshal(data, &expected); err != nil {
		return nil, usage("invalid --expect-registration: %v", err)
	}
	expected, err = wake.NormalizeManagedReceiver(expected)
	if err != nil {
		return nil, refuse(managedStopCode(err), "%v", err)
	}
	canonical, err := wake.CanonicalHome(home)
	if err != nil {
		return nil, usage("invalid --home: %v", err)
	}
	if canonical != expected.Registration.Home {
		return nil, refuse("E_WAKE_RECEIVER_MISMATCH", "--home %s differs from the expected receiver's home %s", canonical, expected.Registration.Home)
	}
	store, err := wakeStore(stateDir, false)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, refuse("E_WAKE_NO_MANAGED_WORKER", "no standing wake store, so no managed worker serves %s", canonical)
	}
	receipt, err := wake.CallManagedStop(store.SocketPath(), expected)
	if err != nil {
		return nil, refuse(managedStopCode(err), "%v", err)
	}
	return receipt, nil
}

// formatWakeStatus is the plain form of wake status, copied from aw's
// without the presence lines, which the standing client refuses.
func formatWakeStatus(v any) string {
	status, ok := v.(wake.Status)
	if !ok {
		return ""
	}
	var b strings.Builder
	daemon := "not running"
	if status.DaemonRunning {
		daemonVersion := "version unreported: compatibility unproven; restart the wake service on a supported release"
		if status.DaemonVersion != "" {
			daemonVersion = status.DaemonVersion
			if status.DaemonCommit != "" {
				daemonVersion += " @ " + status.DaemonCommit
			}
		}
		daemon = fmt.Sprintf("running (pid %d, %s)", status.DaemonPID, daemonVersion)
	}
	fmt.Fprintf(&b, "wake broker: %s\n", daemon)
	fmt.Fprintf(&b, "  state dir:   %s\n", status.StateDir)
	fmt.Fprintf(&b, "  max streams: %d\n", status.MaxStreams)

	if len(status.Streams) == 0 {
		b.WriteString("\nStreams: none\n")
	} else {
		b.WriteString("\nStreams:\n")
		for _, stream := range status.Streams {
			line := fmt.Sprintf("  %s  %s", stream.Phase, stream.IdentityHome)
			switch {
			case stream.Phase == string(wake.StreamRefused):
				line += "  [refused by the server: " + dashIfEmpty(stream.Cause) + "; next try " + stampOrDash(stream.NextAttemptAt) + "]"
			case !stream.Admitted:
				line += "  [over the stream bound; registration kept]"
			case stream.Phase == string(wake.StreamRetrying) && !stream.NextAttemptAt.IsZero():
				line += "  [next try " + stampOrDash(stream.NextAttemptAt) + "]"
			}
			if stream.UnreadCount > 0 {
				line += fmt.Sprintf("  unread=%d", stream.UnreadCount)
			}
			if strings.TrimSpace(stream.LastError) != "" {
				line += "  error=" + stream.LastError
			}
			b.WriteString(line + "\n")
		}
	}

	if len(status.RegistrationFaults) > 0 {
		b.WriteString("\nUnreadable registrations (skipped):\n")
		for _, fault := range status.RegistrationFaults {
			fmt.Fprintf(&b, "  %s  error=%s\n", fault.Path, fault.Error)
		}
	}

	if len(status.Instances) == 0 {
		b.WriteString("\nInstances: none registered\n")
		return b.String()
	}
	b.WriteString("\nInstances:\n")
	for _, inst := range status.Instances {
		fmt.Fprintf(&b, "  %s\n", inst.Home)
		fmt.Fprintf(&b, "    phase=%s evicted=%d paused=%t\n", inst.Phase, inst.Evicted, inst.Paused)
		fmt.Fprintf(&b, "    identity_home=%s backend=%s runtime_delivery=%s primary_identity_home=%s\n",
			dashIfEmpty(inst.IdentityHome), dashIfEmpty(inst.Backend), dashIfEmpty(inst.RuntimeDelivery), dashIfEmpty(inst.PrimaryIdentityHome))
		for _, recv := range inst.ReceiveIdentities {
			line := fmt.Sprintf("    receive identity_home=%s owner=%s controls=%t stream_admitted=%t",
				recv.IdentityHome, dashIfEmpty(recv.DeliveryOwner), recv.Controls, recv.StreamAdmitted)
			if strings.TrimSpace(recv.StreamPhase) != "" {
				line += " stream_phase=" + recv.StreamPhase
			}
			if strings.TrimSpace(recv.StreamCause) != "" {
				line += " stream_cause=" + recv.StreamCause
			}
			if !recv.StreamNextAttemptAt.IsZero() {
				line += " stream_next_try=" + stampOrDash(recv.StreamNextAttemptAt)
			}
			if strings.TrimSpace(recv.StreamError) != "" {
				line += " stream_error=" + recv.StreamError
			}
			if strings.TrimSpace(recv.TeamID) != "" {
				line += " team=" + recv.TeamID
			}
			if strings.TrimSpace(recv.Label) != "" {
				line += " label=" + recv.Label
			}
			if len(recv.EventClasses) > 0 {
				line += " events=" + strings.Join(recv.EventClasses, ",")
			}
			b.WriteString(line + "\n")
		}
		fmt.Fprintf(&b, "    last_state=%s last_inspect=%s\n",
			dashIfEmpty(inst.LastState), stampOrDash(inst.LastInspectAt))
		if strings.TrimSpace(inst.ConflictHome) != "" {
			fmt.Fprintf(&b, "    conflict=%s\n", inst.ConflictHome)
		}
		if inst.UnreadCount > 0 {
			fmt.Fprintf(&b, "    unread=%d\n", inst.UnreadCount)
		}
		if strings.TrimSpace(inst.ChannelCore.NodePath) != "" || strings.TrimSpace(inst.ChannelCore.LastError) != "" || inst.ChannelCore.RestartCount > 0 {
			fmt.Fprintf(&b, "    channel_core node=%s bundle=%s last_success=%s\n",
				dashIfEmpty(inst.ChannelCore.NodePath), dashIfEmpty(inst.ChannelCore.BundlePath), stampOrDash(inst.ChannelCore.LastSuccessAt))
			if inst.ChannelCore.RestartCount > 0 || strings.TrimSpace(inst.ChannelCore.LastExit) != "" {
				fmt.Fprintf(&b, "    channel_core_restarts=%d next_retry=%s last_exit=%s\n", inst.ChannelCore.RestartCount, stampOrDash(inst.ChannelCore.NextRetryAt), dashIfEmpty(inst.ChannelCore.LastExit))
			}
			if strings.TrimSpace(inst.ChannelCore.LastError) != "" {
				fmt.Fprintf(&b, "    channel_core_error=%s\n", inst.ChannelCore.LastError)
			}
		}
		if strings.TrimSpace(inst.LastError) != "" {
			fmt.Fprintf(&b, "    last_error=%s\n", inst.LastError)
		}
	}
	return b.String()
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func stampOrDash(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// writeWakeStatus prints the plain status and one line per verdict, with the
// verdict's detail so the plain form shows the same cause as the JSON.
func writeWakeStatus(w io.Writer, status wake.Status, verdicts []wake.ReadinessVerdict) error {
	var result strings.Builder
	result.WriteString(formatWakeStatus(status))
	for _, verdict := range verdicts {
		fmt.Fprintf(&result, "\n%s: %s — %s\n", verdict.Home, verdict.Code, verdict.Reason)
		if verdict.Detail != "" {
			fmt.Fprintf(&result, "  %s\n", verdict.Detail)
		}
	}
	_, err := io.WriteString(w, result.String())
	return err
}
