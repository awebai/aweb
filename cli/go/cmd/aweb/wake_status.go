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

	"github.com/awebai/aw/internal/releaseversion"
	"github.com/awebai/aw/internal/wake"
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
func wakeStatus(stateDir, home, minimumVersion string, now time.Time) (wake.Status, []wake.ReadinessVerdict, error, error) {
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
		registrations = map[string]wake.Registration{}
	)
	if store == nil {
		status = wake.Status{UpdatedAt: now, MaxStreams: wake.DefaultMaxStreams, Streams: []wake.StreamStatus{}, Instances: []wake.InstanceStatus{}}
		controlErr = errNoStandingStore
	} else {
		response, callErr := wake.Call(store.SocketPath(), wake.ControlRequest{Op: wake.OpStatus})
		switch {
		case callErr == nil && response.Status != nil:
			status = *response.Status
		case callErr != nil:
			// A stored snapshot is diagnostic evidence, never permission for a
			// mutation fallback; the control failure stays in the verdicts.
			controlErr = callErr
			status, err = wake.StatusFromStore(store, wake.DefaultMaxStreams)
			if err != nil {
				return wake.Status{}, nil, nil, fmt.Errorf("read the wake snapshot after a control failure: %w; restore wake control or repair its stored status before retrying", errors.Join(callErr, err))
			}
		default:
			return wake.Status{}, nil, nil, fmt.Errorf("wake control returned no status; restart the wake service and retry")
		}
		stored, _, err := store.ListRegistrationsWithFaults()
		if err != nil {
			return wake.Status{}, nil, nil, err
		}
		for _, registration := range stored {
			registrations[registration.Home] = registration
		}
	}
	status.ClassifyDaemonVersion()

	rejected := map[string]string{}
	for home, registration := range registrations {
		if diagnosis := rejectedRegistration(registration); diagnosis != "" {
			rejected[home] = diagnosis
		}
	}
	withoutRejected(&status, registrations, rejected)

	homes := judgedHomes(status, rejected, home)
	verdicts := make([]wake.ReadinessVerdict, 0, len(homes))
	for _, h := range homes {
		input := readinessInput{Home: h, Status: status, MinimumDaemonVersion: minimumVersion, ControlError: controlErr, Rejected: rejected[h], Now: now}
		if registration, ok := registrations[h]; ok {
			input.Registration = &registration
		}
		verdicts = append(verdicts, evaluateReadiness(input))
	}
	return status, verdicts, controlErr, nil
}

// judgedHomes is the one home asked for, or every home the status names
// plus every rejected registration's home, which a broker that skipped it
// does not list.
func judgedHomes(status wake.Status, rejected map[string]string, home string) []string {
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

// rejectedRegistration resolves a stored registration's identity homes
// again. It returns the diagnosis for the first one that is not standing, or
// "" when every one is.
func rejectedRegistration(registration wake.Registration) string {
	fields := [][2]string{{"identity_home", registration.IdentityHome}, {"primary_identity_home", registration.PrimaryIdentityHome}}
	for index, binding := range registration.ReceiveIdentities {
		fields = append(fields, [2]string{fmt.Sprintf("receive_identities[%d].identity_home", index), binding.IdentityHome})
	}
	for _, field := range fields {
		if field[1] == "" {
			continue
		}
		if err := resolveStandingIdentityHome(field[0], field[1]); err != nil {
			var typed *refusal
			message := err.Error()
			if errors.As(err, &typed) {
				message = typed.message
			}
			return codeIdentityHomeNotStanding + ": " + message
		}
	}
	return ""
}

// withoutRejected removes what a rejected registration would contribute to
// delivery: its accepted receiver, and the streams only it names. Its row
// stays, so the verdict can name it.
func withoutRejected(status *wake.Status, registrations map[string]wake.Registration, rejected map[string]string) {
	if len(rejected) == 0 {
		return
	}
	accepted := map[string]bool{}
	for home, registration := range registrations {
		if _, bad := rejected[home]; bad {
			continue
		}
		for _, binding := range registration.ReceiveBindings() {
			accepted[binding.IdentityHome] = true
		}
	}
	excluded := map[string]bool{}
	for home := range rejected {
		for _, binding := range registrations[home].ReceiveBindings() {
			if !accepted[binding.IdentityHome] {
				excluded[binding.IdentityHome] = true
			}
		}
	}
	for index := range status.Instances {
		if _, bad := rejected[status.Instances[index].Home]; bad {
			status.Instances[index].ManagedReceiver = nil
		}
	}
	streams := status.Streams[:0]
	for _, stream := range status.Streams {
		if !excluded[stream.IdentityHome] {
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

// formatWakeStatus is the plain form of wake status: the broker, its
// streams, unreadable registrations, the instances and one line per verdict.
func formatWakeStatus(w io.Writer, status wake.Status, verdicts []wake.ReadinessVerdict) error {
	var b strings.Builder
	daemon := "not running"
	if status.DaemonRunning {
		version := "version unreported: compatibility unproven"
		if status.DaemonVersion != "" {
			version = status.DaemonVersion
			if status.DaemonCommit != "" {
				version += " @ " + status.DaemonCommit
			}
		}
		daemon = fmt.Sprintf("running (pid %d, %s)", status.DaemonPID, version)
	}
	fmt.Fprintf(&b, "wake broker: %s\n", daemon)
	fmt.Fprintf(&b, "  state dir:   %s\n", dashIfEmpty(status.StateDir))
	fmt.Fprintf(&b, "  max streams: %d\n", status.MaxStreams)
	if len(status.Streams) == 0 {
		b.WriteString("\nStreams: none\n")
	} else {
		b.WriteString("\nStreams:\n")
		for _, stream := range status.Streams {
			line := fmt.Sprintf("  %s  %s", stream.Phase, stream.IdentityHome)
			if !stream.Admitted {
				line += "  [over the stream bound; registration kept]"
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
	} else {
		b.WriteString("\nInstances:\n")
		for _, inst := range status.Instances {
			fmt.Fprintf(&b, "  %s\n", inst.Home)
			fmt.Fprintf(&b, "    phase=%s paused=%t identity_home=%s runtime_delivery=%s\n", inst.Phase, inst.Paused, dashIfEmpty(inst.IdentityHome), dashIfEmpty(inst.RuntimeDelivery))
			for _, recv := range inst.ReceiveIdentities {
				fmt.Fprintf(&b, "    receive identity_home=%s controls=%t stream_admitted=%t stream_phase=%s\n", recv.IdentityHome, recv.Controls, recv.StreamAdmitted, dashIfEmpty(recv.StreamPhase))
			}
			if strings.TrimSpace(inst.LastError) != "" {
				fmt.Fprintf(&b, "    last_error=%s\n", inst.LastError)
			}
		}
	}
	for _, verdict := range verdicts {
		fmt.Fprintf(&b, "\n%s: %s — %s\n", verdict.Home, verdict.Code, verdict.Reason)
		if verdict.Detail != "" {
			fmt.Fprintf(&b, "  %s\n", verdict.Detail)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
