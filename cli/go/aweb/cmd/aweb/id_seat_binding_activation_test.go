package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// admittedByGuard is issuedByGuard with the seat's guarded admission: the
// binding, the seat's key, and the admission's answer kept as its owner's
// receipt.
func (w seatBindingMembershipWorld) admittedByGuard(t *testing.T, bindingID string) (map[string]any, string, string, map[string]any) {
	t.Helper()
	binding, key := w.issuedByGuard(t, bindingID)
	run := w.guardedAdmit(t, w.op.stack.TXTResolver(), binding["team"].(map[string]any)["admission_home"].(string), key, w.admitEffect(t, binding, key, admitAttempt))
	answer := admitAnswer(t, run)
	if answer["status"] != admissionStatusAdmitted {
		t.Fatalf("admit %v", answer)
	}
	receipt := filepath.Join(canonicalDir(t), "admit-result.json")
	if err := os.WriteFile(receipt, run.stdout, 0o600); err != nil {
		t.Fatal(err)
	}
	return binding, key, receipt, answer
}

// activationCheck is before_activation's input naming the admission answer
// and the receipt that holds it.
func activationCheck(t *testing.T, binding map[string]any, key, receipt string, answer map[string]any) string {
	t.Helper()
	admission := map[string]any{}
	for k, v := range answer["admission"].(map[string]any) {
		admission[k] = v
	}
	admission["owner_receipt"] = map[string]any{"path": receipt, "sha256": fileSHA256(t, receipt)}
	return writeSeatBindingJSON(t, map[string]any{
		"surface": seatBindingTestSurface(), "mode": "check", "stage": "before_activation", "binding": binding,
		"seat": map[string]any{"did_key": key}, "admission": admission,
	})
}

// rewriteReceipt keeps the receipt's answer with change applied, as a
// file whose digest is its own: a valid Ref to other contents.
func rewriteReceipt(t *testing.T, receipt string, change func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var answer map[string]any
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	change(answer)
	out, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(canonicalDir(t), "admit-result.json")
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestSeatBindingBeforeActivation reads, before the seat installs its team
// certificate, that the receipt is the seat's one current admission, that
// the team-key home's kept record is that original admission, and that the
// seat's own exact fetch of the registered certificate is those bytes.
func TestSeatBindingBeforeActivation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var w seatBindingMembershipWorld
	fresh := func(t *testing.T) {
		w = newSeatBindingMembershipWorld(t, ctx)
	}

	t.Run("answers the seat's verified admission and leaves every home as it was", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := w.admittedByGuard(t, "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d")
		seat := binding["seat_home"].(string)
		team := binding["team"].(map[string]any)["admission_home"].(string)
		seatBefore, teamBefore := treeOf(t, seat), treeOf(t, team)
		out := w.preflight(t, activationCheck(t, binding, key, receipt, answer)).answer(t, "surface", "mode", "stage", "binding_id", "machine", "team", "seat", "admission")
		admission := answer["admission"].(map[string]any)
		if out["stage"] != "before_activation" || out["binding_id"] != binding["binding_id"] ||
			!reflect.DeepEqual(out["admission"], map[string]any{"certificate_id": admission["certificate_id"], "certificate_sha256": admission["certificate_sha256"], "verified": true}) ||
			out["seat"].(map[string]any)["did_key"] != key {
			t.Fatalf("answer %v", out)
		}
		if !reflect.DeepEqual(treeOf(t, seat), seatBefore) || !reflect.DeepEqual(treeOf(t, team), teamBefore) {
			t.Fatal("the read changed a home")
		}
	})

	t.Run("refuses an admission that is not this seat's original current one", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := w.admittedByGuard(t, "8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e")
		cases := map[string]func(t *testing.T) string{
			"a receipt that is pending": func(t *testing.T) string {
				return activationCheck(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) {
					a["status"], a["registration"] = admissionStatusPending, registrationUnknown
				}), answer)
			},
			"a receipt of another attempt": func(t *testing.T) string {
				return activationCheck(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) {
					a["attempt_key"] = "9c0d1e2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f"
				}), answer)
			},
			"a receipt with another intent": func(t *testing.T) string {
				return activationCheck(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) {
					a["intent_sha256"] = sha256Hex([]byte("another intent"))
				}), answer)
			},
			"an admission naming another digest": func(t *testing.T) string {
				other := map[string]any{"admission": map[string]any{}}
				for k, v := range answer["admission"].(map[string]any) {
					other["admission"].(map[string]any)[k] = v
				}
				other["admission"].(map[string]any)["certificate_sha256"] = sha256Hex([]byte("other bytes"))
				changed := rewriteReceipt(t, receipt, func(a map[string]any) { a["admission"] = other["admission"] })
				return activationCheck(t, binding, key, changed, other)
			},
			"an admission naming an admit intent, which only a hand-off carries": func(t *testing.T) string {
				raw, err := os.ReadFile(activationCheck(t, binding, key, receipt, answer))
				if err != nil {
					t.Fatal(err)
				}
				var input map[string]any
				if err := json.Unmarshal(raw, &input); err != nil {
					t.Fatal(err)
				}
				input["admission"].(map[string]any)["intent"] = map[string]any{"path": receipt, "sha256": fileSHA256(t, receipt)}
				return writeSeatBindingJSON(t, input)
			},
			"a team-key home that keeps no such admission": func(t *testing.T) string {
				moved := map[string]any{}
				for k, v := range binding {
					moved[k] = v
				}
				team := map[string]any{}
				for k, v := range binding["team"].(map[string]any) {
					team[k] = v
				}
				team["admission_home"] = copiedEmptyAdmissions(t, team["admission_home"].(string))
				moved["team"] = team
				return activationCheck(t, moved, key, receipt, answer)
			},
		}
		for name, file := range cases {
			t.Run(name, func(t *testing.T) {
				input := file(t)
				requireGuardRefusal(t, w.preflight(t, input), codeSeatBindingMismatch, 2)
				// Decided before any network read.
				requireGuardRefusal(t, w.preflightWith(t, failingTXTResolver{}, input), codeSeatBindingMismatch, 2)
			})
		}
	})

	t.Run("refuses a certificate the team has revoked", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := w.admittedByGuard(t, "9c0d1e2f-3a4b-4c5d-8e6f-7a8b9c0d1e30")
		team := binding["team"].(map[string]any)["admission_home"].(string)
		teamKey, err := standinghome.LoadTeamKey(team, w.binding.Team.Namespace, w.binding.Team.Name)
		if err != nil {
			t.Fatal(err)
		}
		admission := answer["admission"].(map[string]any)
		if err := w.op.registry(t).RevokeCertificate(ctx, w.binding.Team.RegistryURL, w.binding.Team.Namespace, w.binding.Team.Name, admission["certificate_id"].(string), teamKey); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, w.preflight(t, activationCheck(t, binding, key, receipt, answer)), codeSeatBindingMismatch, 2)
	})
}

// copiedEmptyAdmissions is a copy of the team-key home root holding no kept
// admissions.
func copiedEmptyAdmissions(t *testing.T, root string) string {
	t.Helper()
	copy := copiedHome(t, root).Root
	if err := os.RemoveAll(filepath.Join(copy, standinghome.AdmissionsDir)); err != nil {
		t.Fatal(err)
	}
	return copy
}

// crossSeatPin publishes, through the credential owner, a team membership
// pinning teamID at another registry, keeping any installed certificate,
// while the seat's identity stays at its issuer's: a crossed local
// selection.
func crossSeatPin(t *testing.T, seat, teamID string) {
	t.Helper()
	op := awconfig.CredentialOperation{Command: "test-cross-pin", Intent: awconfig.CredentialIntent(map[string]any{"team_id": teamID})}
	if err := awconfig.UpdateCredentials(seat, op, func(begin func() error) error {
		if err := begin(); err != nil {
			return err
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(seat)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if state == nil {
			state = &awconfig.TeamState{}
		}
		membership := awconfig.TeamMembership{TeamID: teamID, CertPath: "team-certs/crossed.pem"}
		if existing := state.Membership(teamID); existing != nil {
			membership = *existing
		}
		membership.RegistryURL = "https://registry.elsewhere.test"
		state.AddMembership(membership)
		return awconfig.SaveTeamStateToIdentityHome(seat, state)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := standinghome.AdmissionRegistry(resolvedHome(t, seat), teamID); !standinghome.CrossedRegistry(err) {
		t.Fatalf("the seat's selection is not crossed: %v", err)
	}
}

// TestActivationCrossedSeatPin is a seat whose own records disagree on its
// team's registry: a known mismatch, never a temporary unavailability.
func TestActivationCrossedSeatPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	binding, key, receipt, answer := w.admittedByGuard(t, "a1b2c3d4-e5f6-4071-8293-a4b5c6d7e8f9")
	seat := binding["seat_home"].(string)
	crossSeatPin(t, seat, w.binding.Team.ID)
	before := treeOf(t, seat)
	requireGuardRefusal(t, w.preflight(t, activationCheck(t, binding, key, receipt, answer)), codeSeatBindingMismatch, 2)
	certificateID := answer["admission"].(map[string]any)["certificate_id"].(string)
	requireGuardRefusal(t, w.guardedFetch(t, seat, certificateID, w.fetchEffect(t, binding, key, receipt, answer)), codeSeatBindingMismatch, 2)
	if !reflect.DeepEqual(treeOf(t, seat), before) {
		t.Fatal("the refusals changed the seat")
	}
}

// TestGuardedFetchContextChangedUnderTheLock is the seat's identity or pin
// changing between the guarded fetch's reads and its locked install: a
// mismatch, with nothing installed.
func TestGuardedFetchContextChangedUnderTheLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	for name, change := range map[string]func(t *testing.T, seat string, identity *awconfig.WorktreeIdentity){
		"the identity's pin": func(t *testing.T, seat string, identity *awconfig.WorktreeIdentity) {
			identity.RegistryURL = "https://registry.elsewhere.test"
		},
		"the identity's scope": func(t *testing.T, seat string, identity *awconfig.WorktreeIdentity) {
			identity.IdentityScope = awid.IdentityModeGlobal
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSeatBindingMembershipWorld(t, ctx)
			binding, key, receipt, answer := w.admittedByGuard(t, map[string]string{"the identity's pin": "b2c3d4e5-f6a7-4182-93a4-b5c6d7e8f90a", "the identity's scope": "c3d4e5f6-a7b8-4293-a4b5-c6d7e8f90a1b"}[name])
			seat := binding["seat_home"].(string)
			path := filepath.Join(seat, standinghome.IdentityFile)
			afterGuardedFetchChecks = func() {
				identity, err := awconfig.LoadWorktreeIdentityFrom(path)
				if err != nil {
					t.Fatal(err)
				}
				change(t, seat, identity)
				op := awconfig.CredentialOperation{Command: "test-change-identity", Intent: awconfig.CredentialIntent(map[string]any{"did": identity.DID, "registry_url": identity.RegistryURL})}
				if err := awconfig.UpdateCredentials(seat, op, func(begin func() error) error {
					if err := begin(); err != nil {
						return err
					}
					return awconfig.SaveWorktreeIdentityTo(path, identity)
				}); err != nil {
					t.Fatal(err)
				}
			}
			defer func() { afterGuardedFetchChecks = nil }()
			certificateID := answer["admission"].(map[string]any)["certificate_id"].(string)
			requireGuardRefusal(t, w.guardedFetch(t, seat, certificateID, w.fetchEffect(t, binding, key, receipt, answer)), codeSeatBindingMismatch, 2)
			if state, err := awconfig.LoadTeamStateFromIdentityHome(seat); err == nil && state.Membership(w.binding.Team.ID) != nil {
				t.Fatal("the refused fetch installed the certificate")
			}
		})
	}
}

// TestActivationCertificateIsTheSeatsLocalMembership is the check after the
// seat's own fetch, whichever admitter signed: the registered certificate
// is the Admission's bytes, of the bound team, to the seat's own key, and
// local-scope, so it names no did:aw and no address. The seat's did:aw is
// bound by its verified chain, never by the certificate.
func TestActivationCertificateIsTheSeatsLocalMembership(t *testing.T) {
	_, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	seatPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	seat, other := awid.ComputeDIDKey(seatPub), awid.ComputeDIDKey(otherPub)
	const team = "admin:founder.test"
	signed := func(fields awid.TeamCertificateFields) (*awid.TeamCertificate, seatBindingAdmission) {
		fields.Team, fields.Alias = team, "seat"
		cert, err := awid.SignTeamCertificate(teamKey, fields)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := awid.EncodeTeamCertificateFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		// The Admission names the certificate it is given, so only the property under test differs.
		return cert, seatBindingAdmission{TeamID: team, MemberDIDKey: cert.MemberDIDKey, CertificateID: cert.CertificateID, CertificateSHA256: sha256Hex(encoded)}
	}

	cert, a := signed(awid.TeamCertificateFields{MemberDIDKey: seat, IdentityScope: awid.IdentityModeLocal})
	if err := checkAdmittedCertificate(cert, a, seat); err != nil {
		t.Fatalf("the seat's local-scope membership: %v", err)
	}
	for name, fields := range map[string]awid.TeamCertificateFields{
		"a certificate naming a did:aw":    {MemberDIDKey: seat, MemberDIDAW: "did:aw:seat", IdentityScope: awid.IdentityModeLocal},
		"a certificate naming an address":  {MemberDIDKey: seat, MemberAddress: "founder.test/seat", IdentityScope: awid.IdentityModeLocal},
		"a certificate of global scope":    {MemberDIDKey: seat, MemberDIDAW: "did:aw:seat", MemberAddress: "founder.test/seat", IdentityScope: awid.IdentityModeGlobal},
		"a certificate naming another key": {MemberDIDKey: other, IdentityScope: awid.IdentityModeLocal},
	} {
		t.Run(name, func(t *testing.T) {
			cert, a := signed(fields)
			err := checkAdmittedCertificate(cert, a, seat)
			if err == nil || err.code != codeSeatBindingMismatch || err.exit != 2 {
				t.Fatalf("refusal %v", err)
			}
		})
	}
}
