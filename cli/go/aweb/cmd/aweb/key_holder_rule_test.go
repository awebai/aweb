//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// askedNames keeps the names its base was asked for.
type askedNames struct {
	base  awid.TXTResolver
	names []string
}

func (r *askedNames) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.names = append(r.names, name)
	return r.base.LookupTXT(ctx, name)
}

// keyHolderWorld is an own-domain organisation whose person's machine asks
// the holder of its ordinary team's key to admit agents.
type keyHolderWorld struct {
	seatBindingMembershipWorld
	founded    foundedWorld
	teamKey    string
	machineKey ed25519.PrivateKey
}

func newKeyHolderWorld(t *testing.T, ctx context.Context, env ...string) keyHolderWorld {
	t.Helper()
	w, f := newFounderSeatWorldIn(t, ctx, orgcreate.MainTeam, env...)
	opened, err := orgcreate.OpenFounderTeamAuthority(f.home, w.binding.Team.ID)
	if err != nil {
		t.Fatal(err)
	}
	teamKey := didOf(opened.Key)
	opened.Close()
	machine, err := awid.LoadSigningKey(filepath.Join(w.machine.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	return keyHolderWorld{seatBindingMembershipWorld: w, founded: f, teamKey: teamKey, machineKey: machine}
}

// agent is the hand-off of a new agent of the person's machine.
func (w keyHolderWorld) agent(t *testing.T, bindingID string) seatBindingEffect {
	t.Helper()
	binding, key := w.handedOff(t, bindingID)
	effect, err := readSeatBindingEffect(w.admitEffect(t, binding, key, admitAttempt), "admit")
	if err != nil {
		t.Fatal(err)
	}
	return effect
}

func (w keyHolderWorld) asks(t *testing.T, effect seatBindingEffect, at time.Time) []byte {
	t.Helper()
	signed, err := signTeamAdmissionRequest(effect, w.teamKey, w.machineKey, at)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (w keyHolderWorld) answer(t *testing.T, ctx context.Context, signed []byte) (teamAdmissionAnswer, error) {
	t.Helper()
	return w.answerAt(t, ctx, signed, w.op.stack.TXTResolver())
}

func (w keyHolderWorld) answerAt(t *testing.T, ctx context.Context, signed []byte, resolver awid.TXTResolver) (teamAdmissionAnswer, error) {
	t.Helper()
	request, err := readTeamAdmissionRequest(signed)
	if err != nil {
		t.Fatal(err)
	}
	return answerTeamAdmission(ctx, w.held(), request, resolver)
}

func (w keyHolderWorld) held() heldTeam {
	return heldTeam{home: w.founded.home, id: w.binding.Team.ID, didKey: w.teamKey, registryURL: w.founded.pin}
}

// refuses requires signed to be refused with code, and nothing kept.
func (w keyHolderWorld) refuses(t *testing.T, ctx context.Context, signed []byte, code string) {
	t.Helper()
	answer, err := w.answer(t, ctx, signed)
	if err != nil || answer.refused == nil || answer.refused.code != code || answer.certificate != nil {
		t.Fatalf("answered %+v, %v; want the refusal %s", answer, err, code)
	}
	w.keptNothing(t, signed)
}

// waits requires signed to be left unanswered by resolver, and nothing kept.
func (w keyHolderWorld) waits(t *testing.T, ctx context.Context, signed []byte, resolver awid.TXTResolver) {
	t.Helper()
	if answer, err := w.answerAt(t, ctx, signed, resolver); err == nil || answer != (teamAdmissionAnswer{}) {
		t.Fatalf("answered %+v, %v; want it left waiting", answer, err)
	}
	w.keptNothing(t, signed)
}

func (w keyHolderWorld) keptNothing(t *testing.T, signed []byte) {
	t.Helper()
	request, err := readTeamAdmissionRequest(signed)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := readAdmissionRecord(w.founded.home, request.effect.binding.BindingID); err != nil || record != nil {
		t.Fatalf("an admission was kept: %+v, %v", record, err)
	}
}

// publish makes the organisation's record one of its admin team and teams.
func (w keyHolderWorld) publish(t *testing.T, ctx context.Context, teams ...any) {
	t.Helper()
	resolver := w.op.stack.TXTResolver()
	client := awid.NewAWIDRegistryClient(w.op.stack.RegistryHTTPClient(t), resolver)
	if err := client.TrustRegistryOrigin(w.founded.pin); err != nil {
		t.Fatal(err)
	}
	record := orgcreate.InitialOrganisationRecord(w.founded.domain, w.founded.pin, false)
	record["teams"] = append(record["teams"].([]any), teams...)
	// With the controller's key itself, as the founder home may be locked.
	key, err := awid.LoadSigningKey(filepath.Join(w.founded.home, "controller.key"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := awid.SignOrganisationRecord(record, w.founded.domain, w.founded.pin, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReplaceOrganisationRecordAt(ctx, w.founded.pin, w.founded.domain, signed, key); err != nil {
		t.Fatalf("publish the organisation's record: %v", err)
	}
}

func (w keyHolderWorld) publishedTeam(operations ...any) map[string]any {
	return map[string]any{"team_id": w.binding.Team.ID, "machine_ids": []any{}, "permanent_agents": []any{}, "operations": append([]any{}, operations...)}
}

// resigned is signed with change applied to its request, signed by key.
func resigned(t *testing.T, signed []byte, key ed25519.PrivateKey, change func(request map[string]any)) []byte {
	t.Helper()
	var envelope map[string]string
	if err := json.Unmarshal(signed, &envelope); err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal([]byte(envelope["request"]), &request); err != nil {
		t.Fatal(err)
	}
	change(request)
	text, err := awid.CanonicalJSONValue(request)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(key, []byte(teamAdmissionRequestType+text))
	out, err := json.Marshal(map[string]string{"request": text, "signature": base64.RawStdEncoding.EncodeToString(signature)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestKeyHolderAdmitsAMachinesAgent: on an own domain, the holder of an
// ordinary team's key admits the agent that a member's machine asks it to,
// once, with nobody asked, and in no case it must not.
func TestKeyHolderAdmitsAMachinesAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	w := newKeyHolderWorld(t, ctx)
	effect := w.agent(t, "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
	resolver := w.op.stack.TXTResolver()
	none := func(map[string]any) {}

	t.Run("a request is its machine's own, for sixty seconds", func(t *testing.T) {
		signed := w.asks(t, effect, time.Now())
		for name, c := range map[string]struct {
			signed []byte
			code   string
		}{
			"signed by another key": {resigned(t, signed, newKey(t), none), codeSeatBindingMismatch},
			"lasting longer": {resigned(t, signed, w.machineKey, func(r map[string]any) {
				r["ends_at"] = time.Now().Add(2 * teamAdmissionRequestLife).UTC().Format(time.RFC3339)
			}), codeSeatBindingInput},
			"ending before it was made": {resigned(t, signed, w.machineKey, func(r map[string]any) {
				r["ends_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
			}), codeSeatBindingInput},
			"naming more": {resigned(t, signed, w.machineKey, func(r map[string]any) { r["path"] = "/home/bob" }), codeSeatBindingInput},
		} {
			_, err := readTeamAdmissionRequest(c.signed)
			if refused, ok := err.(*refusal); !ok || refused.code != c.code {
				t.Errorf("%s: %v, want %s", name, err, c.code)
			}
		}
		if strings.Contains(string(signed), w.binding.Team.ReaderHome) || strings.Contains(string(signed), effect.binding.SeatHome) {
			t.Error("the request names a path of the person's machine")
		}
	})

	t.Run("a request for another team reads nothing", func(t *testing.T) {
		for name, change := range map[string]func(team map[string]any){
			"of another organisation": func(team map[string]any) { team["namespace"] = "stranger.example" },
			"of this organisation":    func(team map[string]any) { team["name"] = "crew" },
			"under another key":       func(team map[string]any) { team["did_key"] = didOf(newKey(t)) },
			"at another registry":     func(team map[string]any) { team["registry_url"] = "https://registry.stranger.example" },
		} {
			asked := &askedNames{base: resolver}
			w.waits(t, ctx, resigned(t, w.asks(t, effect, time.Now()), w.machineKey, func(r map[string]any) { change(r["team"].(map[string]any)) }), asked)
			if len(asked.names) > 0 {
				t.Errorf("%s: asked for %v", name, asked.names)
			}
		}
	})

	t.Run("left waiting", func(t *testing.T) {
		w.waits(t, ctx, w.asks(t, effect, time.Now().Add(-teamAdmissionRequestLife)), resolver)
		w.waits(t, ctx, w.asks(t, effect, time.Now().Add(time.Hour)), resolver)
		w.waits(t, ctx, w.asks(t, effect, time.Now()), failingTXTResolver{})

		opened, err := orgcreate.OpenFounderTeamAuthority(w.founded.home, w.binding.Team.ID)
		if err != nil {
			t.Fatal(err)
		}
		w.waits(t, ctx, w.asks(t, effect, time.Now()), resolver)
		opened.Close()

		// A holder that no longer has the team's key.
		key := standinghome.TeamKeyPath(w.founded.home, w.founded.domain, orgcreate.MainTeam)
		if err := os.Rename(key, key+".away"); err != nil {
			t.Fatal(err)
		}
		w.waits(t, ctx, w.asks(t, effect, time.Now()), resolver)
		if err := os.Rename(key+".away", key); err != nil {
			t.Fatal(err)
		}

		// Another run of the same admission.
		request, err := readTeamAdmissionRequest(w.asks(t, effect, time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		lock, err := awconfig.TryLockExclusive(admissionLockPath(w.founded.home, request.effect.binding.BindingID))
		if err != nil {
			t.Fatal(err)
		}
		w.waits(t, ctx, w.asks(t, effect, time.Now()), resolver)
		lock.Close()

		// It ends while it is being decided.
		signed := w.asks(t, effect, time.Now().Add(20*time.Second-teamAdmissionRequestLife))
		afterGuardedAdmitChecks = func() {
			seatEvidenceNow = func() time.Time { return time.Now().Add(20 * time.Second) }
		}
		defer func() { afterGuardedAdmitChecks, seatEvidenceNow = nil, time.Now }()
		w.waits(t, ctx, signed, resolver)
	})

	t.Run("refused", func(t *testing.T) {
		signed := w.asks(t, effect, time.Now())
		admin, err := readTeamAdmissionRequest(resigned(t, signed, w.machineKey, func(r map[string]any) { r["team"].(map[string]any)["name"] = "admin" }))
		if err != nil {
			t.Fatal(err)
		}
		held := w.held()
		held.id = awid.BuildTeamID(w.founded.domain, "admin")
		answer, err := answerTeamAdmission(ctx, held, admin, resolver)
		if err != nil || answer.refused == nil || answer.refused.code != codePersonMustAdmit {
			t.Fatalf("to the admin team: answered %+v, %v", answer, err)
		}
		stranger := newKey(t)
		w.refuses(t, ctx, resigned(t, signed, stranger, func(r map[string]any) { r["machine"].(map[string]any)["did_key"] = didOf(stranger) }), codeSeatBindingMismatch)
		w.refuses(t, ctx, resigned(t, signed, w.machineKey, func(r map[string]any) { r["person"] = w.binding.Issuer.ID }), codeSeatBindingMismatch)

		w.publish(t, ctx)
		w.refuses(t, ctx, w.asks(t, effect, time.Now()), codeTeamNotPublished)
		w.publish(t, ctx, w.publishedTeam("team.create"))
		w.refuses(t, ctx, w.asks(t, effect, time.Now()), codePersonMustAdmit)

		// Powers given while it is being decided.
		w.publish(t, ctx, w.publishedTeam())
		afterGuardedAdmitChecks = func() { w.publish(t, ctx, w.publishedTeam("team.create")) }
		defer func() { afterGuardedAdmitChecks = nil }()
		w.refuses(t, ctx, w.asks(t, effect, time.Now()), codePersonMustAdmit)
	})
	w.publish(t, ctx, w.publishedTeam())

	first, err := w.answer(t, ctx, w.asks(t, effect, time.Now()))
	if err != nil || first.refused != nil || first.certificate == nil {
		t.Fatalf("answered %+v, %v", first, err)
	}
	if cert := first.certificate; cert.Team != w.binding.Team.ID || cert.TeamDIDKey != w.teamKey || cert.MemberDIDKey != effect.seat.DIDKey || cert.Alias != "seat-agent" || cert.IdentityScope != awid.IdentityModeLocal {
		t.Fatalf("the certificate %+v", cert)
	}
	again, err := w.answer(t, ctx, w.asks(t, effect, time.Now().Add(-time.Second)))
	if err != nil || !reflect.DeepEqual(again.certificate, first.certificate) {
		t.Fatalf("asked again, answered %+v, %v", again, err)
	}
	t.Run("recovery requires the responsible person", func(t *testing.T) {
		signed := resigned(t, w.asks(t, effect, time.Now()), w.machineKey, func(r map[string]any) {
			r["person"] = w.binding.Issuer.ID
		})
		request, err := readTeamAdmissionRequest(signed)
		if err != nil {
			t.Fatal(err)
		}
		requireMismatch := func(t *testing.T, answer teamAdmissionAnswer, err error) {
			t.Helper()
			if err != nil || answer.certificate != nil || answer.refused == nil || answer.refused.code != codeSeatBindingMismatch {
				t.Fatalf("recovery for another person: answered %s, certificate %t, error %v", answer.refused, answer.certificate != nil, err)
			}
		}
		t.Run("legacy holder", func(t *testing.T) {
			answer, err := answerTeamAdmission(ctx, w.held(), request, resolver)
			requireMismatch(t, answer, err)
		})
		t.Run("protected keeper", func(t *testing.T) {
			protected := protectedAdmission{held: w.held()}
			// Both keepers read the same retained certificate. A refused
			// recovery must never reach the protected signer's bridge.
			answer, err := answerTeamAdmissionWith(ctx, protected.held, request, resolver, protected.keeper())
			requireMismatch(t, answer, err)
		})
	})
	// Idle, it leaves the founder's own commands their lock.
	opened, err := orgcreate.OpenFounderTeamAuthority(w.founded.home, w.binding.Team.ID)
	if err != nil {
		t.Fatalf("the founder home is held: %v", err)
	}
	teamKey := append(ed25519.PrivateKey{}, opened.Key...)
	opened.Close()

	namesake := w.agent(t, "2c3d4e5f-6a7b-4c8d-9e8f-1a2b3c4d5e6f")
	w.refuses(t, ctx, w.asks(t, namesake, time.Now()), nameTaken)

	t.Run("an agent whose certificate was revoked is never let back in", func(t *testing.T) {
		registry := w.op.registry(t)
		if err := registry.RevokeCertificate(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, first.certificate.CertificateID, teamKey); err != nil {
			t.Fatal(err)
		}
		answer, err := w.answer(t, ctx, w.asks(t, effect, time.Now()))
		if err != nil || answer.refused == nil || answer.refused.code != codeAdmissionNotCurrent {
			t.Fatalf("answered %+v, %v", answer, err)
		}
		// Even by a holder that no longer has its record of it.
		request, err := readTeamAdmissionRequest(w.asks(t, effect, time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		if err := admissionRecordFile(w.founded.home, request.effect.binding.BindingID).Remove(); err != nil {
			t.Fatal(err)
		}
		w.refuses(t, ctx, w.asks(t, effect, time.Now()), codeAgentAdmittedAlready)
		// Its name is free again.
		if answer, err := w.answer(t, ctx, w.asks(t, namesake, time.Now())); err != nil || answer.certificate == nil {
			t.Fatalf("answered %+v, %v", answer, err)
		}
	})

	t.Run("an agent that this holder did not let in", func(t *testing.T) {
		registry := w.op.registry(t)
		// Certificates of the agent's key that somebody else with the team's key
		// registered.
		registers := func(t *testing.T, fields awid.TeamCertificateFields) string {
			t.Helper()
			fields.Team = w.binding.Team.ID
			cert, err := awid.SignTeamCertificate(teamKey, fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := registry.RegisterCertificate(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, cert, teamKey); err != nil {
				t.Fatal(err)
			}
			return cert.CertificateID
		}
		revokes := func(t *testing.T, id string) {
			t.Helper()
			if err := registry.RevokeCertificate(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, id, teamKey); err != nil {
				t.Fatal(err)
			}
		}
		// asked is a new agent's hand-off, whose name is free, and the
		// certificate another holder of the team's key would make it.
		names := 0
		asked := func(t *testing.T, bindingID string) (func() []byte, awid.TeamCertificateFields) {
			t.Helper()
			names++
			effect := w.agent(t, bindingID)
			effect.arguments["name"] = fmt.Sprintf("let-in-%d", names)
			return func() []byte { return w.asks(t, effect, time.Now()) },
				awid.TeamCertificateFields{MemberDIDKey: effect.seat.DIDKey, Alias: effect.arguments["name"].(string), IdentityScope: awid.IdentityModeLocal}
		}

		t.Run("is left to the holder that did", func(t *testing.T) {
			ask, plain := asked(t, "3d4e5f6a-7b8c-4d9e-8f9a-2b3c4d5e6f7a")
			id := registers(t, plain)
			w.waits(t, ctx, ask(), resolver)
			w.waits(t, ctx, ask(), resolver)

			// Only once the request itself may be admitted.
			w.refuses(t, ctx, resigned(t, ask(), w.machineKey, func(r map[string]any) { r["person"] = w.binding.Issuer.ID }), codeSeatBindingMismatch)
			w.publish(t, ctx, w.publishedTeam("team.create"))
			w.refuses(t, ctx, ask(), codePersonMustAdmit)
			w.publish(t, ctx, w.publishedTeam())

			revokes(t, id)
			w.refuses(t, ctx, ask(), codeAgentAdmittedAlready)
			registers(t, plain)
			w.refuses(t, ctx, ask(), codeAgentAdmittedAlready)
		})
		t.Run("is refused under another name", func(t *testing.T) {
			ask, renamed := asked(t, "4e5f6a7b-8c9d-4e0f-9a0b-3c4d5e6f7a8b")
			renamed.Alias = "another-name"
			registers(t, renamed)
			w.refuses(t, ctx, ask(), codeAgentAdmittedAlready)
		})
		t.Run("is refused as another kind of member", func(t *testing.T) {
			ask, global := asked(t, "5f6a7b8c-9d0e-4f1a-8b1c-4d5e6f7a8b9c")
			global.IdentityScope, global.MemberDIDAW = awid.IdentityModeGlobal, awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey))
			registers(t, global)
			w.refuses(t, ctx, ask(), codeAgentAdmittedAlready)
		})
	})

	other := w.agent(t, "1b2c3d4e-5f6a-4b7c-8d8e-0f1a2b3c4d5e")
	w.revokeMachine(t, ctx)
	w.refuses(t, ctx, w.asks(t, other, time.Now()), codeSeatBindingMismatch)
}

// TestLetInElsewhereIsAPlainMember: only the one active certificate that the
// request asks for reads as another holder's admission of it.
func TestLetInElsewhereIsAPlainMember(t *testing.T) {
	const agent, name = "did:key:agent", "seat-agent"
	member := func(change func(*awid.RegistryCertificate)) awid.RegistryCertificate {
		c := awid.RegistryCertificate{CertificateID: "c", MemberDIDKey: agent, Alias: name, IdentityScope: awid.IdentityModeLocal, IssuedAt: "2026-01-02T03:04:05Z"}
		change(&c)
		return c
	}
	plain := member(func(*awid.RegistryCertificate) {})
	stranger := member(func(c *awid.RegistryCertificate) {
		c.MemberDIDKey, c.RevokedAt = "did:key:stranger", "2026-01-02T03:04:06Z"
	})
	revoked := member(func(c *awid.RegistryCertificate) { c.RevokedAt = "2026-01-02T03:04:06Z" })
	for name, c := range map[string]struct {
		listed []awid.RegistryCertificate
		want   bool
	}{
		"nobody":                         {nil, false},
		"another member":                 {[]awid.RegistryCertificate{stranger}, false},
		"the agent":                      {[]awid.RegistryCertificate{stranger, plain}, true},
		"revoked":                        {[]awid.RegistryCertificate{revoked}, false},
		"revoked before an active one":   {[]awid.RegistryCertificate{revoked, plain}, false},
		"revoked after an active one":    {[]awid.RegistryCertificate{plain, revoked}, false},
		"under another name":             {[]awid.RegistryCertificate{member(func(c *awid.RegistryCertificate) { c.Alias = "another-name" })}, false},
		"of another scope":               {[]awid.RegistryCertificate{member(func(c *awid.RegistryCertificate) { c.IdentityScope = awid.IdentityModeGlobal })}, false},
		"of a scope the list leaves out": {[]awid.RegistryCertificate{member(func(c *awid.RegistryCertificate) { c.IdentityScope = "" })}, false},
		"with an address":                {[]awid.RegistryCertificate{member(func(c *awid.RegistryCertificate) { c.MemberAddress = "acme.com/agent" })}, false},
		"with a permanent ID":            {[]awid.RegistryCertificate{member(func(c *awid.RegistryCertificate) { c.MemberDIDAW = "did:aw:agent" })}, false},
	} {
		if got := letInElsewhere(c.listed, agent, "seat-agent"); got != c.want {
			t.Errorf("%s: %t, want %t", name, got, c.want)
		}
	}
}
