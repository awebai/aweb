package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded fetch (seat-binding r4 §4, the fetch row, and §6.1 step 5):
// the bound seat takes its one admitted team certificate. Its prior is the
// Admission; the activation's local checks are made, then the seat's own
// exact fetch of that certificate, whose file bytes must be the
// Admission's, goes in through the existing locked install, which compares
// those bytes once more under its lock. A rerun answers already_installed.

// afterGuardedFetchChecks, when set by a test, runs after the guarded
// fetch's checks and exact fetch, before the locked install.
var afterGuardedFetchChecks func()

type guardedFetchOutput struct {
	teamFetchCertOutput
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
}

func fetchEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "team", "namespace", "certificate_id")
	team := f.text("team", seatBindingMaxNameBytes)
	namespace := f.domain("namespace")
	certificateID := f.text("certificate_id", seatBindingMaxIDBytes)
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"team": team, "namespace": namespace, "certificate_id": certificateID}, nil
}

// runGuardedFetch is `id team fetch-cert --expected-binding-file F`.
func runGuardedFetch(cmd *cobra.Command, file, team, namespace, certificateID string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	if flag := cmd.Flag("force"); flag != nil && flag.Changed {
		return usage("--force does not take --expected-binding-file: the guarded fetch installs the seat's one admission")
	}
	effect, err := readSeatBindingEffect(file, "fetch")
	if err != nil {
		return err
	}
	a := effect.arguments
	if team != a["team"] || namespace != a["namespace"] || certificateID != a["certificate_id"] {
		return seatBindingMismatch("--team, --namespace and --cert-id are not the effect's arguments")
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	out, err := executeGuardedFetch(cmd.Context(), home, effect, teamServiceResolver)
	if err != nil {
		return guardedLockRefusal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

func executeGuardedFetch(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedFetchOutput, error) {
	b, a, admission := effect.binding, effect.arguments, *effect.admission
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || bound.Root != home.Root {
		return guardedFetchOutput{}, seatBindingMismatch("the fetch is the bound seat's, in %s, not %s's", b.SeatHome, home.Root)
	}
	if a["team"] != b.Team.Name || a["namespace"] != b.Team.Namespace || a["certificate_id"] != admission.CertificateID {
		return guardedFetchOutput{}, seatBindingMismatch("the fetch is of the Admission's certificate %s of the bound team %s", admission.CertificateID, b.Team.ID)
	}
	issued, err := readIssuedSeat(b, effect.seat)
	if err != nil {
		return guardedFetchOutput{}, err
	}
	if err := readActivation(b, effect.seat, admission); err != nil {
		return guardedFetchOutput{}, err
	}
	// The seat's first certificate of the team is at the Admission's
	// registry, which readActivation held to the binding's; its chain stays
	// pinned at its issuer's, which may be another (aweb-adyx.43.3).
	// The identity's own pin, its issuer's registry, is read again under the
	// lock with the team's: neither may change before the install.
	identityPin, err := standinghome.IdentityRegistry(home)
	if err != nil {
		return guardedFetchOutput{}, seatBindingMismatch("the seat's identity pin: %v", err)
	}
	admissionAt := func() (string, error) {
		if now, err := standinghome.IdentityRegistry(home); err != nil || now != identityPin {
			return "", seatBindingMismatch("the identity pin of %s changed while installing; nothing was installed", home.Root)
		}
		return standinghome.AdmissionRegistryFor(home, admission.TeamID, admission.RegistryURL)
	}
	pin, err := admissionAt()
	if err != nil {
		if standinghome.CrossedRegistry(err) {
			return guardedFetchOutput{}, seatBindingMismatch("the seat's own records disagree on %s's registry: %v", admission.TeamID, err)
		}
		return guardedFetchOutput{}, seatBindingUnavailable("select the seat's admission registry for %s: %v", admission.TeamID, err)
	}
	if !awid.SameRegistryOrigin(pin, admission.RegistryURL) {
		return guardedFetchOutput{}, seatBindingMismatch("the seat admits %s at %s, not the admission's %s", admission.TeamID, pin, admission.RegistryURL)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, b.Team.Namespace, pin); err != nil {
		return guardedFetchOutput{}, seatBindingUnavailable("check team %s's registry %s: %v", admission.TeamID, pin, err)
	}
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(pin); err != nil {
		return guardedFetchOutput{}, seatBindingUnavailable("team %s's registry %s: %v", admission.TeamID, pin, err)
	}
	cert, err := registry.FetchTeamCertificate(ctx, pin, b.Team.Namespace, b.Team.Name, admission.CertificateID, issued.self.key)
	if err != nil {
		if registryUnavailable(err) {
			return guardedFetchOutput{}, seatBindingUnavailable("fetch certificate %s of %s: %v", admission.CertificateID, admission.TeamID, err)
		}
		return guardedFetchOutput{}, seatBindingMismatch("certificate %s of %s is not current for the seat: %v", admission.CertificateID, admission.TeamID, err)
	}
	// expect is the Admission's exact bytes, compared before the install
	// and again inside its lock.
	expect := func(encoded []byte) error {
		sum := sha256.Sum256(encoded)
		if hex.EncodeToString(sum[:]) != admission.CertificateSHA256 {
			return seatBindingMismatch("the certificate being installed is not the admission's bytes %s", admission.CertificateSHA256)
		}
		return nil
	}
	if refused := checkAdmittedCertificate(cert, admission, awid.ComputeDIDKey(issued.self.key.Public().(ed25519.PublicKey))); refused != nil {
		return guardedFetchOutput{}, refused
	}
	member, err := checkCertificateMember(home, cert)
	if err != nil {
		return guardedFetchOutput{}, err
	}
	if afterGuardedFetchChecks != nil {
		afterGuardedFetchChecks()
	}
	status, target, err := commitExpectedTeamCertificate(home, cert, "fetch-cert", refuseReplacement, member, pin, admissionAt, expect)
	if err != nil {
		return guardedFetchOutput{}, err
	}
	return guardedFetchOutput{
		teamFetchCertOutput: teamFetchCertOutput{
			Status: string(status), TeamID: admission.TeamID, Alias: strings.TrimSpace(cert.Alias),
			CertificateID: admission.CertificateID, CertPath: target.recorded,
		},
		BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent,
	}, nil
}
