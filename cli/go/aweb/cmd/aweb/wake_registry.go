package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/wake"
)

// rejectedRegistration is a stored registration the standing client does
// not accept: why, and the identity homes it names as stored.
type rejectedRegistration struct {
	Diagnosis     string
	IdentityHomes []string
}

// standingRegistrations is the store's registry, judged file by file before
// any field is normalized.
type standingRegistrations struct {
	Accepted []wake.Registration
	Rejected map[string]rejectedRegistration
	Faults   []wake.RegistrationFault
}

// loadStandingRegistrations reads every registry file raw and applies the
// checks register applies, to the stored values, before the released
// normalization can trim, resolve or read through them. Only then is an
// accepted file normalized, and its identity records and claims checked
// again. A file that cannot be read or names no home is a fault.
func loadStandingRegistrations(store *wake.Store) (standingRegistrations, error) {
	out := standingRegistrations{Accepted: []wake.Registration{}, Rejected: map[string]rejectedRegistration{}}
	dir := filepath.Join(store.Dir(), "registry.d")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return out, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			out.Faults = append(out.Faults, wake.RegistrationFault{Path: path, Error: err.Error()})
			continue
		}
		var fields struct {
			Home string `json:"home"`
		}
		if err := json.Unmarshal(data, &fields); err != nil || fields.Home == "" {
			out.Faults = append(out.Faults, wake.RegistrationFault{Path: path, Error: "the registration names no home"})
			continue
		}
		key := fields.Home
		if canonical, err := wake.CanonicalHome(fields.Home); err == nil {
			key = canonical
		}
		registration, err := standingRegistration(data)
		if err != nil {
			var rejected *refusal
			if errors.As(err, &rejected) {
				out.Rejected[key] = rejectedRegistration{Diagnosis: refusalCode(err) + ": " + refusalMessage(err), IdentityHomes: storedIdentityHomes(data)}
			} else {
				out.Faults = append(out.Faults, wake.RegistrationFault{Path: path, Error: err.Error()})
			}
			continue
		}
		out.Accepted = append(out.Accepted, registration)
	}
	sort.SliceStable(out.Accepted, func(i, j int) bool {
		if !out.Accepted[i].RegisteredAt.Equal(out.Accepted[j].RegisteredAt) {
			return out.Accepted[i].RegisteredAt.Before(out.Accepted[j].RegisteredAt)
		}
		return out.Accepted[i].Home < out.Accepted[j].Home
	})
	return out, nil
}

// standingRegistration judges one stored registration document as the
// standing client does: its raw members first, with the checks register
// applies, then the released decoding and normalization, its identity records
// and its team claims. A refusal rejects the document; any other error is a
// fault.
func standingRegistration(data []byte) (wake.Registration, error) {
	if err := checkRegistrationDocument(data); err != nil {
		return wake.Registration{}, refuse(refusalCode(err), "%s", refusalMessage(err))
	}
	var stored wake.Registration
	if err := json.Unmarshal(data, &stored); err != nil {
		return wake.Registration{}, err
	}
	registration, err := stored.Normalized()
	if err != nil {
		// The released rules refuse its bindings: it names a home, so it is
		// reported and excluded like any rejected registration.
		return wake.Registration{}, refuse(codeWakeBindingUnverified, "%s", err.Error())
	}
	if err := verifyIdentityRecords(registration); err != nil {
		return wake.Registration{}, refuse(codeWakeBindingUnverified, "%s", refusalMessage(err))
	}
	if err := verifyBindingTeams(registration); err != nil {
		return wake.Registration{}, refuse(refusalCode(err), "%s", refusalMessage(err))
	}
	return registration, nil
}

// acceptStandingRegistration is the standing acceptance the exclusive
// register owners apply to a stored document before answering it as held.
func acceptStandingRegistration(data []byte) error {
	_, err := standingRegistration(data)
	return err
}

// storedIdentityHomes lists the identity homes a stored registration names,
// as stored.
func storedIdentityHomes(data []byte) []string {
	var fields struct {
		IdentityHome        string `json:"identity_home"`
		PrimaryIdentityHome string `json:"primary_identity_home"`
		ReceiveIdentities   []struct {
			IdentityHome string `json:"identity_home"`
		} `json:"receive_identities"`
	}
	_ = json.Unmarshal(data, &fields)
	homes := []string{}
	for _, home := range []string{fields.IdentityHome, fields.PrimaryIdentityHome} {
		if home != "" {
			homes = append(homes, home)
		}
	}
	for _, binding := range fields.ReceiveIdentities {
		if binding.IdentityHome != "" {
			homes = append(homes, binding.IdentityHome)
		}
	}
	return homes
}

// statusFromStandingStore builds a status answer with the daemon down, from
// the accepted registrations and their instance state files, as aw's
// wake.StatusFromStore does from every registration.
func statusFromStandingStore(store *wake.Store, registrations standingRegistrations, maxStreams int) (wake.Status, error) {
	status := wake.Status{
		UpdatedAt:          time.Now().UTC(),
		StateDir:           store.Dir(),
		MaxStreams:         maxStreams,
		Streams:            []wake.StreamStatus{},
		Instances:          []wake.InstanceStatus{},
		RegistrationFaults: registrations.Faults,
	}
	pid, alive, err := wake.LockOwner(store.LockPath())
	if err != nil {
		return wake.Status{}, err
	}
	if alive {
		status.DaemonRunning = true
		status.DaemonPID = pid
	}
	for _, reg := range registrations.Accepted {
		state, err := store.LoadInstance(reg.Home)
		if err != nil {
			continue
		}
		phase := wake.PhasePending
		switch {
		case state.Inactive:
			phase = wake.PhaseInactive
		case state.ConfirmedLive():
			phase = wake.PhaseActive
		}
		receive := []wake.ReceiveIdentityStatus{}
		for _, binding := range reg.ReceiveBindings() {
			receive = append(receive, wake.ReceiveIdentityStatus{
				IdentityHome:   binding.IdentityHome,
				TeamID:         binding.TeamID,
				Label:          binding.Label,
				DeliveryOwner:  binding.DeliveryOwner,
				EventClasses:   append([]string(nil), binding.EventClasses...),
				Controls:       binding.Controls,
				StreamAdmitted: false,
				StreamPhase:    "daemon-down",
			})
		}
		status.Instances = append(status.Instances, wake.InstanceStatus{
			Home:                reg.Home,
			IdentityHome:        reg.IdentityHome,
			RuntimeDelivery:     reg.RuntimeDelivery,
			PrimaryIdentityHome: reg.PrimaryIdentityHome,
			ReceiveIdentities:   receive,
			Backend:             reg.Backend,
			Delivery:            reg.Delivery,
			RegisteredAt:        reg.RegisteredAt,
			Phase:               phase,
			Paused:              state.Paused,
			Evicted:             state.Evicted,
			LastInspectAt:       state.LastInspectAt,
			LastState:           state.LastState,
			LastError:           state.LastError,
			UnreadCount:         state.UnreadCount,
		})
	}
	return status, nil
}

func refusalCode(err error) string {
	var typed *refusal
	if errors.As(err, &typed) {
		return typed.code
	}
	return "error"
}

// registerInStandingStore saves a registration with the daemon stopped, as
// aw's wake.RegisterInStore does, judging the saved neighbours with the
// standing loader: only an accepted registration owns a binding, and a
// rejected one is never normalized.
func registerInStandingStore(store *wake.Store, reg wake.Registration) error {
	if err := store.CheckStandingMutation(reg.Home); err != nil {
		return err
	}
	saved, err := loadStandingRegistrations(store)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, binding := range reg.ReceiveBindings() {
		want[bindingKey(binding.IdentityHome, binding.TeamID)] = true
	}
	for _, other := range saved.Accepted {
		if other.Home == reg.Home {
			reg.RegisteredAt = other.RegisteredAt
			continue
		}
		for _, binding := range other.ReceiveBindings() {
			if want[bindingKey(binding.IdentityHome, binding.TeamID)] {
				return fmt.Errorf("receive binding identity_home=%s team=%s is already owned by registration %s", binding.IdentityHome, strings.TrimSpace(binding.TeamID), other.Home)
			}
		}
	}
	if err := store.SaveRegistration(reg); err != nil {
		return err
	}
	return store.ResetInstanceLifecycle(reg.Home)
}

// registerExclusiveInStandingStore registers, with the daemon stopped, a home
// that has no registration. A home the store already holds exactly so, by a
// document the standing loader accepts, is answered held, with nothing
// written; one registered otherwise is refused with wake.ErrHomeRegistered
// and kept.
func registerExclusiveInStandingStore(store *wake.Store, reg wake.Registration) (bool, error) {
	if err := store.CheckStandingMutation(reg.Home); err != nil {
		return false, err
	}
	held, err := store.HoldsRegistration(reg, acceptStandingRegistration)
	if err != nil || held {
		return held, err
	}
	return false, registerInStandingStore(store, reg)
}

// bindingKey names one receive stream: its identity home and team.
func bindingKey(identityHome, teamID string) string {
	return identityHome + "\x00" + strings.TrimSpace(teamID)
}
