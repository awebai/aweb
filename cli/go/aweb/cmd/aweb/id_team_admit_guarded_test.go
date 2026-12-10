package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const admitAttempt = "e1f2a3b4-c5d6-4e7f-8091-a2b3c4d5e6f7"

// issuedByGuard is a seat for bindingID that went through the five guarded
// exchange operations, with the binding's admission home the world's
// team-key home.
func (w seatBindingMembershipWorld) issuedByGuard(t *testing.T, bindingID string) (map[string]any, string) {
	t.Helper()
	binding, key, q, requestID, response := w.approvedForSeat(t, bindingID)
	run := w.guardedImport(t, w.op.stack.TXTResolver(), binding["seat_home"].(string), response, w.importEffect(t, binding, key, importAttempt, requestID, q, response))
	if run.exit != 0 {
		t.Fatalf("import: exit %d; %s", run.exit, run.stdout)
	}
	binding["team"].(map[string]any)["admission_home"] = resolvedHome(t, w.op.home).Root
	return binding, key
}

func (w seatBindingMembershipWorld) admitEffect(t *testing.T, binding map[string]any, key, attempt string) string {
	t.Helper()
	arguments := map[string]any{"team": w.binding.Team.Name, "namespace": w.binding.Team.Namespace, "did": key, "name": "seat-agent", "registry_url": w.binding.Team.RegistryURL}
	return writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "admit", attempt, arguments, nil, true))
}

func (w seatBindingMembershipWorld) guardedAdmit(t *testing.T, resolver awid.TXTResolver, home, key, file string) commandRun {
	t.Helper()
	return runCommandLine(t, resolver, home, "id", "team", "add-member", "--team", w.binding.Team.Name, "--namespace", w.binding.Team.Namespace,
		"--did", key, "--name", "seat-agent", "--local", "--registry", w.binding.Team.RegistryURL, "--expected-binding-file", file)
}

func (w seatBindingMembershipWorld) keptAdmission(t *testing.T, bindingID string) *admissionRecord {
	t.Helper()
	record, err := readAdmissionRecord(resolvedHome(t, w.op.home).Root, bindingID)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// registration is the team's record of the kept certificate, as recovery
// reads it.
func (w seatBindingMembershipWorld) registration(t *testing.T, ctx context.Context, record *admissionRecord) string {
	t.Helper()
	cert, err := record.certificate()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := currentCertificateRegistry(ctx, w.op.stack.TXTResolver(), w.binding.Team.Namespace, record.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	return classifyRegistration(registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: record.RegistryURL, Certificate: cert}))
}

func admitAnswer(t *testing.T, run commandRun) map[string]any {
	t.Helper()
	return run.answer(t, "surface", "mode", "operation", "binding_id", "attempt_key", "intent_sha256", "status", "admission", "registration")
}

// TestGuardedAdmit is the seat's one team admission: one certificate, kept
// whole before its only POST, recovered from the team's record after a lost
// answer, and never signed or posted again.
func TestGuardedAdmit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var w seatBindingMembershipWorld
	var resolver awid.TXTResolver
	var team string
	fresh := func(t *testing.T) {
		w = newSeatBindingMembershipWorld(t, ctx)
		resolver = w.op.stack.TXTResolver()
		team = resolvedHome(t, w.op.home).Root
	}

	t.Run("admits once and answers again for the same attempt", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "f2a3b4c5-d6e7-4f80-91a2-b3c4d5e6f708")
		file := w.admitEffect(t, binding, key, admitAttempt)
		first := admitAnswer(t, w.guardedAdmit(t, resolver, team, key, file))
		record := w.keptAdmission(t, binding["binding_id"].(string))
		if record == nil || record.State != admissionRegistered {
			t.Fatalf("kept admission %+v", record)
		}
		want := map[string]any{"team_id": w.binding.Team.ID, "registry_url": w.binding.Team.RegistryURL, "member_did_key": key, "certificate_id": record.CertificateID, "certificate_sha256": record.CertificateSHA256}
		if first["status"] != admissionStatusAdmitted || first["registration"] != registrationCurrent || !reflect.DeepEqual(first["admission"], want) ||
			first["attempt_key"] != admitAttempt || first["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", first)
		}
		again := admitAnswer(t, w.guardedAdmit(t, resolver, team, key, file))
		if again["status"] != admissionStatusAlready || again["registration"] != registrationCurrent || !reflect.DeepEqual(again["admission"], want) {
			t.Fatalf("replay %v", again)
		}
		if kept := w.keptAdmission(t, binding["binding_id"].(string)); !reflect.DeepEqual(kept, record) {
			t.Fatal("the replay changed the kept admission")
		}
		other := w.admitEffect(t, binding, key, "a3b4c5d6-e7f8-4091-a2b3-c4d5e6f70819")
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, other), codeSeatBindingMismatch, 2)

		// Revoked by the team: the same attempt reports it, and nothing
		// replaces it.
		teamKey, err := standinghome.LoadTeamKey(team, w.binding.Team.Namespace, w.binding.Team.Name)
		if err != nil {
			t.Fatal(err)
		}
		registry, err := currentCertificateRegistry(ctx, resolver, w.binding.Team.Namespace, record.RegistryURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.RevokeCertificate(ctx, record.RegistryURL, w.binding.Team.Namespace, w.binding.Team.Name, record.CertificateID, teamKey); err != nil {
			t.Fatal(err)
		}
		revoked := admitAnswer(t, w.guardedAdmit(t, resolver, team, key, file))
		if revoked["status"] != admissionStatusNotCurent || revoked["registration"] != registrationRevoked || !reflect.DeepEqual(revoked["admission"], want) {
			t.Fatalf("after revocation %v", revoked)
		}
		if kept := w.keptAdmission(t, binding["binding_id"].(string)); !reflect.DeepEqual(kept, record) {
			t.Fatal("revocation changed the kept admission")
		}
	})

	t.Run("kept before the POST, interrupted before it was sent: pending, never posted again", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "b4c5d6e7-f809-4a1b-82c3-d4e5f6071829")
		file := w.admitEffect(t, binding, key, admitAttempt)
		afterGuardedAdmitRetained = func() error { return errors.New("interrupted") }
		run := w.guardedAdmit(t, resolver, team, key, file)
		afterGuardedAdmitRetained = nil
		if run.exit == 0 {
			t.Fatalf("the interrupted admission answered %s", run.stdout)
		}
		record := w.keptAdmission(t, binding["binding_id"].(string))
		if record == nil || record.State != admissionSigned {
			t.Fatalf("kept admission %+v", record)
		}
		for i := 0; i < 2; i++ {
			out := admitAnswer(t, w.guardedAdmit(t, resolver, team, key, file))
			if out["status"] != admissionStatusPending || out["registration"] != registrationUnknown || out["admission"].(map[string]any)["certificate_id"] != record.CertificateID {
				t.Fatalf("recovery %d: %v", i, out)
			}
		}
		if got := w.registration(t, ctx, record); got != registrationUnknown {
			t.Fatalf("the registry holds the certificate (%s): recovery posted it", got)
		}
		if kept := w.keptAdmission(t, binding["binding_id"].(string)); !reflect.DeepEqual(kept, record) {
			t.Fatal("recovery changed the kept admission")
		}
		// A kept record whose claims no longer hold together is never
		// repaired or replaced.
		path := filepath.Join(team, standinghome.AdmissionsDir, binding["binding_id"].(string)+".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changed := *record
		changed.Alias = "someone-else"
		if err := writeAdmissionRecord(team, &changed); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, file), codeSeatBindingMismatch, 2)
		if after, _ := os.ReadFile(path); string(after) == string(raw) {
			t.Fatal("the changed record was rewritten")
		}
	})

	t.Run("its answer lost after the POST: recovered from the team's record, without the team key", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "c5d6e7f8-091a-4b2c-93d4-e5f60718293a")
		file := w.admitEffect(t, binding, key, admitAttempt)
		afterGuardedAdmitPosted = func() error { return errors.New("interrupted") }
		run := w.guardedAdmit(t, resolver, team, key, file)
		afterGuardedAdmitPosted = nil
		if run.exit == 0 {
			t.Fatalf("the interrupted admission answered %s", run.stdout)
		}
		record := w.keptAdmission(t, binding["binding_id"].(string))
		if record == nil || record.State != admissionSigned {
			t.Fatalf("kept admission %+v", record)
		}
		// Permission to sign has ended: recovery needs no signing key.
		keyFile := filepath.Join(team, standinghome.TeamKeysDir, w.binding.Team.Namespace, w.binding.Team.Name+".key")
		if err := os.Rename(keyFile, keyFile+".away"); err != nil {
			t.Fatal(err)
		}
		defer os.Rename(keyFile+".away", keyFile)
		out := admitAnswer(t, w.guardedAdmit(t, resolver, team, key, file))
		if out["status"] != admissionStatusRecovered || out["registration"] != registrationCurrent || out["admission"].(map[string]any)["certificate_id"] != record.CertificateID {
			t.Fatalf("recovery %v", out)
		}
		if kept := w.keptAdmission(t, binding["binding_id"].(string)); kept.State != admissionRegistered || kept.CertificateSHA256 != record.CertificateSHA256 {
			t.Fatalf("kept admission after recovery %+v", kept)
		}
	})

	t.Run("one certificate per team and member, decided under the lock", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "d6e7f809-1a2b-4c3d-a4e5-f60718293a4b")
		file := w.admitEffect(t, binding, key, admitAttempt)
		other := "e7f8091a-2b3c-4d4e-b5f6-0718293a4b5c"
		afterGuardedAdmitChecks = func() {
			teamKey, err := standinghome.LoadTeamKey(team, w.binding.Team.Namespace, w.binding.Team.Name)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: w.binding.Team.ID, MemberDIDKey: key, Alias: "seat-agent", IdentityScope: awid.IdentityModeLocal})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateFile(cert)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeAdmissionRecord(team, &admissionRecord{
				Version: admissionRecordVersion, BindingID: other, AttemptKey: admitAttempt, IntentSHA256: fileSHA256(t, file),
				TeamID: w.binding.Team.ID, RegistryURL: w.binding.Team.RegistryURL, MemberDIDKey: key, Alias: "seat-agent",
				TeamDIDKey: cert.TeamDIDKey, CertificateID: cert.CertificateID, Certificate: encodeCertificate(encoded), CertificateSHA256: sha256Hex(encoded),
				State: admissionSigned,
			}); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedAdmitChecks = nil }()
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, file), codeSeatBindingMismatch, 2)
		if w.keptAdmission(t, binding["binding_id"].(string)) != nil {
			t.Fatal("a second admission of the same team and member was kept")
		}
	})

	t.Run("an attempt of this binding kept while this one was checked wins under the lock", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "4d5e6f70-8192-43a4-9bfc-6d7e8f90a1b2")
		file := w.admitEffect(t, binding, key, admitAttempt)
		bindingID := binding["binding_id"].(string)
		var competing *admissionRecord
		afterGuardedAdmitChecks = func() {
			teamKey, err := standinghome.LoadTeamKey(team, w.binding.Team.Namespace, w.binding.Team.Name)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: w.binding.Team.ID, MemberDIDKey: key, Alias: "seat-agent", IdentityScope: awid.IdentityModeLocal})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateFile(cert)
			if err != nil {
				t.Fatal(err)
			}
			competing = &admissionRecord{
				Version: admissionRecordVersion, BindingID: bindingID, AttemptKey: "5e6f7081-92a3-44b5-8c0d-7e8f90a1b2c3", IntentSHA256: sha256Hex([]byte("another intent")),
				TeamID: w.binding.Team.ID, RegistryURL: w.binding.Team.RegistryURL, MemberDIDKey: key, Alias: "seat-agent",
				TeamDIDKey: cert.TeamDIDKey, CertificateID: cert.CertificateID, Certificate: encodeCertificate(encoded), CertificateSHA256: sha256Hex(encoded),
				State: admissionSigned,
			}
			if err := writeAdmissionRecord(team, competing); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedAdmitChecks = nil }()
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, file), codeSeatBindingMismatch, 2)
		if kept := w.keptAdmission(t, bindingID); !reflect.DeepEqual(kept, competing) {
			t.Fatalf("kept admission %+v, want the competing attempt's, untouched", kept)
		}
	})

	t.Run("status no longer live when it would sign: unavailable, nothing kept", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "7f8091a2-b3c4-45d6-8e1f-90a1b2c3d4e5")
		file := w.admitEffect(t, binding, key, admitAttempt)
		afterGuardedAdmitChecks = func() { seatEvidenceNow = func() time.Time { return time.Now().Add(seatEvidenceLive) } }
		defer func() { afterGuardedAdmitChecks, seatEvidenceNow = nil, time.Now }()
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, file), codeSeatBindingUnavailable, 1)
		if w.keptAdmission(t, binding["binding_id"].(string)) != nil {
			t.Fatal("the refusal kept an admission")
		}
	})

	t.Run("another run of the binding's admission holds it: unavailable, nothing kept", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "6f708192-a3b4-45c6-9d1e-8f90a1b2c3d4")
		bindingID := binding["binding_id"].(string)
		if err := os.MkdirAll(filepath.Join(team, standinghome.AdmissionsDir), 0o700); err != nil {
			t.Fatal(err)
		}
		held, err := awconfig.TryLockExclusive(admissionLockPath(team, bindingID))
		if err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, w.admitEffect(t, binding, key, admitAttempt)), codeSeatBindingUnavailable, 1)
		held.Close()
		if w.keptAdmission(t, bindingID) != nil {
			t.Fatal("a held admission kept another record")
		}
	})

	t.Run("a kept record replaced by another member's valid commitment refuses", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "7f8091a2-b3c4-46d7-8e9f-a0b1c2d3e4f5")
		file := w.admitEffect(t, binding, key, admitAttempt)
		admitAnswer(t, w.guardedAdmit(t, resolver, team, key, file))
		record := w.keptAdmission(t, binding["binding_id"].(string))
		teamKey, err := standinghome.LoadTeamKey(team, w.binding.Team.Namespace, w.binding.Team.Name)
		if err != nil {
			t.Fatal(err)
		}
		otherPub, _, err := awid.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		other, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: w.binding.Team.ID, MemberDIDKey: awid.ComputeDIDKey(otherPub), Alias: "someone-else", IdentityScope: awid.IdentityModeLocal})
		if err != nil {
			t.Fatal(err)
		}
		registry, err := currentCertificateRegistry(ctx, resolver, w.binding.Team.Namespace, record.RegistryURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.RegisterCertificate(ctx, record.RegistryURL, w.binding.Team.Namespace, w.binding.Team.Name, other, teamKey); err != nil {
			t.Fatal(err)
		}
		encoded, err := awid.EncodeTeamCertificateFile(other)
		if err != nil {
			t.Fatal(err)
		}
		replaced := *record
		replaced.MemberDIDKey, replaced.Alias, replaced.CertificateID = other.MemberDIDKey, other.Alias, other.CertificateID
		replaced.Certificate, replaced.CertificateSHA256 = encodeCertificate(encoded), sha256Hex(encoded)
		if err := writeAdmissionRecord(team, &replaced); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, file), codeSeatBindingMismatch, 2)
		if kept := w.keptAdmission(t, binding["binding_id"].(string)); !reflect.DeepEqual(kept, &replaced) {
			t.Fatal("the refusal changed the replaced record")
		}
	})

	t.Run("a registry pin changed while this admission was checked refuses before signing", func(t *testing.T) {
		fresh(t)
		binding, key := w.issuedByGuard(t, "8091a2b3-c4d5-47e8-9fa0-b1c2d3e4f506")
		afterGuardedAdmitChecks = func() {
			state, err := awconfig.LoadTeamStateFromIdentityHome(team)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if state == nil {
				state = &awconfig.TeamState{}
			}
			state.AddMembership(awconfig.TeamMembership{TeamID: w.binding.Team.ID, CertPath: "team-certs/crew.pem", RegistryURL: "https://registry.elsewhere.test"})
			if err := awconfig.SaveTeamStateToIdentityHome(team, state); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedAdmitChecks = nil }()
		requireGuardRefusal(t, w.guardedAdmit(t, resolver, team, key, w.admitEffect(t, binding, key, admitAttempt)), codeSeatBindingMismatch, 2)
		if w.keptAdmission(t, binding["binding_id"].(string)) != nil {
			t.Fatal("a changed pin kept an admission")
		}
	})

	t.Run("refuses before signing", func(t *testing.T) {
		fresh(t)
		for name, c := range map[string]struct {
			prepare func(t *testing.T) (home, key, file string)
			code    string
		}{
			"from a home that is not the bound admission home": {func(t *testing.T) (string, string, string) {
				binding, key := w.issuedByGuard(t, "f8091a2b-3c4d-4e5f-86a7-18293a4b5c6d")
				return copiedHome(t, team).Root, key, w.admitEffect(t, binding, key, admitAttempt)
			}, codeSeatBindingMismatch},
			"a seat not issued": {func(t *testing.T) (string, string, string) {
				binding, key := w.createdSeatFor(t, "091a2b3c-4d5e-4f60-97b8-293a4b5c6d7e")
				binding["team"].(map[string]any)["admission_home"] = team
				return team, key, w.admitEffect(t, binding, key, admitAttempt)
			}, codeSeatBindingMismatch},
			"a team-key home whose key is not the team's current key": {func(t *testing.T) (string, string, string) {
				binding, key := w.issuedByGuard(t, "3c4d5e6f-7081-4293-8aeb-5c6d7e8f90a1")
				stale := copiedHome(t, team).Root
				_, other, err := awid.GenerateKeypair()
				if err != nil {
					t.Fatal(err)
				}
				keyFile := filepath.Join(stale, standinghome.TeamKeysDir, w.binding.Team.Namespace, w.binding.Team.Name+".key")
				if err := awid.SaveSigningKey(keyFile, other); err != nil {
					t.Fatal(err)
				}
				binding["team"].(map[string]any)["admission_home"] = stale
				return stale, key, w.admitEffect(t, binding, key, admitAttempt)
			}, codeSeatBindingMismatch},
			"a competing record that cannot be read": {func(t *testing.T) (string, string, string) {
				binding, key := w.issuedByGuard(t, "1a2b3c4d-5e6f-4071-a8c9-3a4b5c6d7e8f")
				dir := filepath.Join(team, standinghome.AdmissionsDir)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "2b3c4d5e-6f70-4182-b9da-4b5c6d7e8f90.json"), []byte("{not a record"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Remove(filepath.Join(dir, "2b3c4d5e-6f70-4182-b9da-4b5c6d7e8f90.json")) })
				return team, key, w.admitEffect(t, binding, key, admitAttempt)
			}, codeSeatBindingMismatch},
		} {
			t.Run(name, func(t *testing.T) {
				home, key, file := c.prepare(t)
				var input map[string]any
				raw, _ := os.ReadFile(file)
				if err := json.Unmarshal(raw, &input); err != nil {
					t.Fatal(err)
				}
				bindingID := input["binding"].(map[string]any)["binding_id"].(string)
				requireGuardRefusal(t, w.guardedAdmit(t, resolver, home, key, file), c.code, 2)
				if record, err := readAdmissionRecord(home, bindingID); err != nil || record != nil {
					t.Fatalf("the refusal kept an admission (%v)", err)
				}
				if w.keptAdmission(t, bindingID) != nil {
					t.Fatal("the refusal kept an admission")
				}
			})
		}
	})
}

// TestClassifyRegistration reads each answer of the team's record of one
// exact certificate as the typed owner reports it.
func TestClassifyRegistration(t *testing.T) {
	_, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	memberKey, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: "backend:acme.com", MemberDIDKey: awid.ComputeDIDKey(memberKey), Alias: "seat", IdentityScope: awid.IdentityModeLocal})
	if err != nil {
		t.Fatal(err)
	}
	otherKey, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	status := func(team, key, state string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"team_id": team, "team_did_key": key, "status": state, "revoked_at": nil})
		}
	}
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"active under the current key": {status(cert.Team, cert.TeamDIDKey, "active"), registrationCurrent},
		"an exact 404":                 {func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, registrationUnknown},
		"a registry that fails":        {func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) }, registrationUnknown},
		"another team":                 {status("other:acme.com", cert.TeamDIDKey, "active"), registrationInvalid},
		"revoked":                      {status(cert.Team, cert.TeamDIDKey, "revoked"), registrationRevoked},
		"another current team key":     {status(cert.Team, awid.ComputeDIDKey(otherKey), "active"), registrationStaleKey},
	} {
		t.Run(name, func(t *testing.T) {
			registry := httptest.NewServer(c.answer)
			defer registry.Close()
			client := awid.NewAWIDRegistryClient(registry.Client(), nil)
			if err := client.TrustRegistryOrigin(registry.URL); err != nil {
				t.Fatal(err)
			}
			got := classifyRegistration(client.CheckCurrentTeamCertificate(context.Background(), awid.CurrentTeamCertificateCheck{RegistryURL: registry.URL, Certificate: cert}))
			if got != c.want {
				t.Fatalf("got %s, want %s", got, c.want)
			}
		})
	}
}

func encodeCertificate(encoded []byte) string { return base64.RawURLEncoding.EncodeToString(encoded) }

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
