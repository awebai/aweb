package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

// The guarded wake registration (seat-binding r4 §4, the wake row): a seat's
// start registers its connected seat with the standing wake broker, through
// the existing register and its store, only as its binding names it. The
// registration file W, given by --registration-json, is the effect's one
// argument at its digest; the Admission is its prior. Its instance home,
// delivery and runtime owner, and its one receiving identity, the seat in the
// bound team, are the binding's. The seat must hold the Admission's
// certificate and be connected to the bound team at its exact API base and
// registry. A home already registered as W names it answers
// already_registered and registers nothing again; one registered otherwise is
// never replaced.

const (
	wakeRegistered        = "registered"
	wakeAlreadyRegistered = "already_registered"
)

type guardedWakeOutput struct {
	Status          string `json:"status"`
	Home            string `json:"home"`
	IdentityHome    string `json:"identity_home"`
	TeamID          string `json:"team_id"`
	Delivery        string `json:"delivery"`
	RuntimeDelivery string `json:"runtime_delivery"`
	BindingID       string `json:"binding_id"`
	AttemptKey      string `json:"attempt_key"`
	IntentSHA256    string `json:"intent_sha256"`
}

func wakeEffectArguments(value any) (map[string]any, error) {
	if err := closedMembers(value, "input.call.arguments", "registration_file"); err != nil {
		return nil, err
	}
	file, err := seatBindingRefFrom(value.(map[string]any)["registration_file"], "input.call.arguments.registration_file")
	if err != nil {
		return nil, err
	}
	return map[string]any{"registration_file": file}, nil
}

// registrationFlags are register's flag form: the registration file names
// everything they would.
var registrationFlags = []string{"home", "identity-home", "delivery", "runtime-delivery", "primary-identity-home", "receive-identity-json", "backend"}

// runGuardedWakeRegister is `wake register --registration-json W
// --expected-binding-file F`.
func runGuardedWakeRegister(cmd *cobra.Command, file, registrationPath, stateDir string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range registrationFlags {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the registration file names the homes and delivery", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "wake")
	if err != nil {
		return err
	}
	ref := effect.arguments["registration_file"].(seatBindingRef)
	if registrationPath != ref.Path {
		return seatBindingMismatch("--registration-json %s is not the effect's registration file %s", registrationPath, ref.Path)
	}
	out, err := executeGuardedWakeRegister(effect, ref, stateDir)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

func executeGuardedWakeRegister(effect seatBindingEffect, ref seatBindingRef, stateDir string) (guardedWakeOutput, error) {
	b, admission := effect.binding, *effect.admission
	raw, err := readRefBytes(ref, seatBindingInputMaxBytes, "wake registration")
	if err != nil {
		return guardedWakeOutput{}, err
	}
	if err := checkRegistrationDocument(raw); err != nil {
		return guardedWakeOutput{}, err
	}
	var reg wake.Registration
	if err := json.Unmarshal(raw, &reg); err != nil {
		return guardedWakeOutput{}, usage("invalid wake registration JSON: %v", err)
	}
	if err := verifyIdentityRecords(reg); err != nil {
		return guardedWakeOutput{}, err
	}
	if reg.RegisteredAt.IsZero() {
		reg.RegisteredAt = time.Now().UTC()
	}
	reg, err = reg.Normalized()
	if err != nil {
		return guardedWakeOutput{}, usage("%s", err.Error())
	}
	if err := checkRegistrationBinding(b, reg); err != nil {
		return guardedWakeOutput{}, err
	}
	if err := checkConnectedSeat(effect, admission); err != nil {
		return guardedWakeOutput{}, err
	}
	if err := verifyBindingTeams(reg); err != nil {
		return guardedWakeOutput{}, err
	}

	store, err := wakeStore(stateDir, true)
	if err != nil {
		return guardedWakeOutput{}, err
	}
	saved, err := loadStandingRegistrations(store)
	if err != nil {
		return guardedWakeOutput{}, seatBindingUnavailable("read the wake store's registrations: %v", err)
	}
	out := guardedWakeOutput{
		Status: wakeRegistered, Home: reg.Home, IdentityHome: b.SeatHome, TeamID: b.Team.ID,
		Delivery: reg.Delivery, RuntimeDelivery: reg.RuntimeDelivery,
		BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent,
	}
	for _, other := range saved.Accepted {
		if other.Home != reg.Home {
			continue
		}
		if !sameRegistration(other, reg) {
			return guardedWakeOutput{}, seatBindingMismatch("instance home %s is registered otherwise; the guarded registration never replaces it", reg.Home)
		}
		out.Status = wakeAlreadyRegistered
		return out, nil
	}
	if _, err := wakeCallOrFallback(store, wake.ControlRequest{Op: wake.OpRegister, Registration: &reg}, func() error {
		return registerInStandingStore(store, reg)
	}); err != nil {
		return guardedWakeOutput{}, err
	}
	return out, nil
}

// checkRegistrationBinding requires the normalized registration to be the
// binding's: its instance home, its delivery and runtime owner, the seat as
// primary identity, and exactly one receiving identity, the seat in the bound
// team.
func checkRegistrationBinding(b seatBinding, reg wake.Registration) error {
	instance, err := wake.CanonicalHome(b.InstanceHome)
	if err != nil {
		return seatBindingMismatch("the binding's instance home %s: %v", b.InstanceHome, err)
	}
	receive := reg.ReceiveBindings()
	if reg.Home != instance || reg.Delivery != b.Team.Delivery.Mode || reg.RuntimeDelivery != b.Team.Delivery.RuntimeOwner ||
		reg.PrimaryIdentityHome != b.SeatHome || len(reg.PresenceIdentities) != 0 ||
		len(receive) != 1 || receive[0].IdentityHome != b.SeatHome || strings.TrimSpace(receive[0].TeamID) != b.Team.ID {
		return seatBindingMismatch("the registration is not binding %s's: instance %s, seat %s receiving in team %s, delivery %s by %s",
			b.BindingID, b.InstanceHome, b.SeatHome, b.Team.ID, b.Team.Delivery.Mode, b.Team.Delivery.RuntimeOwner)
	}
	return nil
}

// checkConnectedSeat is the seat as its existing owners read it: this
// binding's issued seat, admitted by the Admission's owner receipt, holding
// the Admission's certificate and connected to the bound team at the bound
// API base and registry.
func checkConnectedSeat(effect seatBindingEffect, admission seatBindingAdmission) error {
	b := effect.binding
	if _, err := readIssuedSeat(b, effect.seat); err != nil {
		return err
	}
	if err := readActivation(b, effect.seat, admission); err != nil {
		return err
	}
	home, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil {
		return seatBindingMismatch("the bound seat home %s: %v", b.SeatHome, err)
	}
	service, err := standinghome.LoadSignedService(home, b.Team.ID)
	if err != nil {
		if errors.Is(err, awconfig.ErrLockUnavailable) {
			return seatBindingUnavailable("read seat %s's connection: %v", b.SeatHome, err)
		}
		return seatBindingMismatch("seat %s is not connected to team %s: %v", b.SeatHome, b.Team.ID, err)
	}
	if service.Base != b.Team.APIBase || !awid.SameRegistryOrigin(service.Registry, b.Team.RegistryURL) {
		return seatBindingMismatch("seat %s is connected to %s at %s, not the bound %s at %s", b.SeatHome, b.Team.ID, service.Base, b.Team.APIBase, b.Team.RegistryURL)
	}
	encoded, err := awid.EncodeTeamCertificateFile(service.Certificate)
	if err != nil {
		return seatBindingMismatch("seat %s's certificate for %s cannot be encoded: %v", b.SeatHome, b.Team.ID, err)
	}
	sum := sha256.Sum256(encoded)
	if service.Certificate.CertificateID != admission.CertificateID || hex.EncodeToString(sum[:]) != admission.CertificateSHA256 {
		return seatBindingMismatch("seat %s holds certificate %s for %s, not the admission's %s", b.SeatHome, service.Certificate.CertificateID, b.Team.ID, admission.CertificateID)
	}
	return nil
}

// sameRegistration compares two normalized registrations apart from when
// each was made.
func sameRegistration(a, b wake.Registration) bool {
	a.RegisteredAt, b.RegisteredAt = time.Time{}, time.Time{}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && reflect.DeepEqual(ja, jb)
}
