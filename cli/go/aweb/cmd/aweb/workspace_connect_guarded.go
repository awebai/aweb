package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded connect (seat-binding r4 §4, the connect row): the activated
// seat connects to its bound team's service. Its prior is the Admission;
// the seat must hold exactly that admitted certificate, installed by the
// certificate step, and admit its team at the bound registry, before the
// existing connect owner checks the exact API base against the team's
// signed server record and sends the certificate-signed connect.

// afterGuardedConnectChecks, when set by a test, runs after the guarded
// connect's checks and before the connect owner's locked selection.
var afterGuardedConnectChecks func()

type guardedConnectOutput struct {
	connectOutput
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
}

func connectEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "team_id", "api_base")
	teamID := f.text("team_id", seatBindingMaxIDBytes)
	apiBase := f.text("api_base", seatBindingMaxURLBytes)
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"team_id": teamID, "api_base": apiBase}, nil
}

// runGuardedConnect is `team connect --expected-binding-file F`.
// With ownerAct, a connect the service refuses because the seat's name is
// held leaves that code beside the act, when the act is the one whose start
// made this seat (leaveConnectRefusal).
func runGuardedConnect(cmd *cobra.Command, file, team, service, ownerAct string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"human", "human-domain"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded connect is the bound seat's", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "connect")
	if err != nil {
		return err
	}
	if team != effect.arguments["team_id"] || service != effect.arguments["api_base"] {
		return seatBindingMismatch("--team and --service are not the effect's arguments")
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	out, err := executeGuardedConnect(cmd.Context(), home, effect, teamServiceResolver)
	if err != nil {
		if ownerAct != "" {
			leaveConnectRefusal(ownerAct, seatStartRequest(effect.binding, effect.seat), err, teamServiceResolver)
		}
		return guardedLockRefusal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

func executeGuardedConnect(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedConnectOutput, error) {
	b, a, admission := effect.binding, effect.arguments, *effect.admission
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || bound.Root != home.Root {
		return guardedConnectOutput{}, seatBindingMismatch("the connect is the bound seat's, in %s, not %s's", b.SeatHome, home.Root)
	}
	if a["team_id"] != b.Team.ID || a["api_base"] != b.Team.APIBase || admission.TeamID != b.Team.ID || admission.MemberDIDKey != effect.seat.DIDKey {
		return guardedConnectOutput{}, seatBindingMismatch("the connect is of the seat %s to the bound team %s at %s", effect.seat.DIDKey, b.Team.ID, b.Team.APIBase)
	}
	if _, err := bindingSeat(b, effect.seat); err != nil {
		return guardedConnectOutput{}, err
	}
	// The Admission is this binding's original current admission: its
	// receipt and the team-key home's kept record, read without the team's
	// key.
	if err := readActivation(b, effect.seat, admission); err != nil {
		return guardedConnectOutput{}, err
	}
	if err := checkActivatedCertificate(home, admission); err != nil {
		return guardedConnectOutput{}, err
	}
	pin, err := standinghome.AdmissionRegistry(home, b.Team.ID)
	if err != nil {
		if standinghome.CrossedRegistry(err) {
			return guardedConnectOutput{}, seatBindingMismatch("the seat's own records disagree on %s's registry: %v", b.Team.ID, err)
		}
		return guardedConnectOutput{}, seatBindingUnavailable("select the seat's admission registry for %s: %v", b.Team.ID, err)
	}
	if !awid.SameRegistryOrigin(pin, b.Team.RegistryURL) {
		return guardedConnectOutput{}, seatBindingMismatch("the seat admits %s at %s, not the bound %s", b.Team.ID, pin, b.Team.RegistryURL)
	}
	// The selection connect captures, and reselects before recording, must
	// be the Admission's certificate at the bound registry.
	expect := func(selection connectSelection) error {
		sum := sha256.Sum256(selection.certBytes)
		if hex.EncodeToString(sum[:]) != admission.CertificateSHA256 || selection.cert.CertificateID != admission.CertificateID ||
			selection.cert.MemberDIDKey != admission.MemberDIDKey || !awid.SameRegistryOrigin(selection.registry, b.Team.RegistryURL) {
			return seatBindingMismatch("%s's selected certificate of %s is not the admission's %s at %s", home.Root, b.Team.ID, admission.CertificateID, b.Team.RegistryURL)
		}
		return nil
	}
	if afterGuardedConnectChecks != nil {
		afterGuardedConnectChecks()
	}
	out, err := executeWorkspaceConnectWith(ctx, home, b.Team.APIBase, b.Team.ID, resolver, expect)
	if err != nil {
		return guardedConnectOutput{}, err
	}
	return guardedConnectOutput{connectOutput: out, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent}, nil
}

// checkActivatedCertificate requires home to hold, for the Admission's team,
// exactly the admitted certificate: the bytes the certificate step installed,
// at the Admission's digest and ID.
func checkActivatedCertificate(home standinghome.Home, admission seatBindingAdmission) error {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return seatBindingUnavailable("read the teams of %s: %v", home.Root, err)
	}
	var membership *awconfig.TeamMembership
	if state != nil {
		membership = state.Membership(admission.TeamID)
	}
	if membership == nil {
		return seatBindingMismatch("%s holds no certificate of %s: the certificate step has not run", home.Root, admission.TeamID)
	}
	path, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: home.Root}, membership.CertPath)
	if err != nil {
		return seatBindingMismatch("%s's certificate path for %s is not one this home holds: %v", home.Root, admission.TeamID, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return seatBindingMismatch("%s's certificate of %s cannot be read: %v", home.Root, admission.TeamID, err)
	}
	sum := sha256.Sum256(raw)
	var cert awid.TeamCertificate
	if hex.EncodeToString(sum[:]) != admission.CertificateSHA256 || json.Unmarshal(raw, &cert) != nil || cert.CertificateID != admission.CertificateID {
		return seatBindingMismatch("%s holds a certificate of %s that is not the admission's %s", home.Root, admission.TeamID, admission.CertificateID)
	}
	return nil
}
