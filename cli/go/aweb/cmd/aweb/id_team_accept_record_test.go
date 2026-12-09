package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A storage/component fixture using the released signed identity vectors. It
// does not stand in for a hosted writer, current registry or installed journey.
func hostedAcceptRecordFixture(t *testing.T) *hostedAcceptRecord {
	t.Helper()
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Certificates map[string]struct {
			Signed map[string]any `json:"signed"`
		} `json:"certificates"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	bundle := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{vectors.Certificates["alice"].Signed, vectors.Certificates["coordinator"].Signed}}
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	meta := hostedAcceptMeta{Version: 1, BindingID: "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10", AttemptKey: admitAttempt, IntentSHA256: strings.Repeat("b", 64), TeamID: "cohort:new.example", TeamDIDKey: didOf(hostedAcceptFixtureTeamKey()), RegistryURL: "https://registry.new.example", APIBase: "https://child.example/api", MemberDIDKey: chain.Leaf().ID(), Alias: "seat-agent", CreatorID: chain.Leaf().Parent().ID(), SubjectDomain: chain.Leaf().Domain(), InvitationFile: "/private/invitation", InviteID: "10000000-0000-4000-8000-000000000001", State: "prepared"}
	body, err := json.Marshal(map[string]any{"token": hostedAcceptToken(t), "subject_id": meta.MemberDIDKey, "subject_did_key": meta.MemberDIDKey, "subject_id_chain": bundle, "identity_scope": "local", "alias": meta.Alias})
	if err != nil {
		t.Fatal(err)
	}
	record := newHostedAcceptRecord(meta, hostedAcceptPrivate{Request: body, RequestSHA256: hostedAcceptDigest(body), TokenSHA256: hostedAcceptDigest([]byte(hostedAcceptToken(t))), PreparationRequestSHA256: strings.Repeat("c", 64), PreparationResponseSHA256: strings.Repeat("d", 64)})
	if err := record.check(meta.BindingID); err != nil {
		t.Fatalf("fixture record: %v", err)
	}
	return record
}

func TestHostedAcceptRetainsOneOriginalPerTeamSeat(t *testing.T) {
	root := t.TempDir()
	first := hostedAcceptRecordFixture(t)
	if err := writeHostedAcceptRecord(root, first); err != nil {
		t.Fatal(err)
	}
	path, err := hostedAcceptFile(root, first.meta.BindingID).Path()
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second := newHostedAcceptRecord(first.meta, first.private())
	second.meta.BindingID = "20000000-0000-4000-8000-000000000002"
	if err := writeHostedAcceptRecord(root, second); err == nil {
		t.Fatal("a new binding allocated a second original admission for the same team and seat")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("refusal changed the original request")
	}
	// A different team's original remains independent.
	second.meta.TeamID = "other:new.example"
	if err := writeHostedAcceptRecord(root, second); err != nil {
		t.Fatal(err)
	}
}

func TestHostedAcceptPrivateRecordRoundTrip(t *testing.T) {
	root := t.TempDir()
	r := hostedAcceptRecordFixture(t)
	if err := writeHostedAcceptRecord(root, r); err != nil {
		t.Fatal(err)
	}
	read, err := readHostedAcceptRecord(root, r.meta.BindingID)
	if err != nil || read == nil || !sameHostedAcceptOriginal(r, read) {
		t.Fatalf("original round trip: %v", err)
	}
	private := read.private()
	private.Request[0] = '!'
	if !bytes.Equal(r.private().Request, read.private().Request) {
		t.Fatal("a caller changed the retained original through a byte slice")
	}
	for _, rendered := range []string{fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r)} {
		if strings.Contains(rendered, hostedAcceptToken(t)) || strings.Contains(rendered, r.private().TokenSHA256) {
			t.Fatal("formatting exposed private invitation material")
		}
	}
	public, err := json.Marshal(r)
	if err != nil || string(public) != "{}" {
		t.Fatal("ordinary JSON exposed the private original")
	}
	path, _ := hostedAcceptFile(root, r.meta.BindingID).Path()
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("original request is not private")
	}
	// Even an unrelated malformed record is not absence or an adoptable slot.
	other := filepath.Join(filepath.Dir(path), "20000000-0000-4000-8000-000000000002.json")
	if err := os.WriteFile(other, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readHostedAcceptRecord(root, r.meta.BindingID); err == nil {
		t.Fatal("whole-index read ignored a malformed original")
	}
}

func TestHostedAcceptRecordRejectsMalformedCoordinates(t *testing.T) {
	for name, mutate := range map[string]func(*hostedAcceptRecord){
		"missing independent team key": func(r *hostedAcceptRecord) { r.meta.TeamDIDKey = "" },
		"invalid independent team key": func(r *hostedAcceptRecord) { r.meta.TeamDIDKey = "not-a-key" },
		"invite id":                    func(r *hostedAcceptRecord) { r.meta.InviteID = "not-an-id" },
		"admission id":                 func(r *hostedAcceptRecord) { r.meta.AdmissionID = "not-an-id" },
		"certificate without slot":     func(r *hostedAcceptRecord) { r.meta.CertificateID = "20000000-0000-4000-8000-000000000002" },
		"registry":                     func(r *hostedAcceptRecord) { r.meta.RegistryURL = "https://registry.new.example/path" },
		"noncanonical service":         func(r *hostedAcceptRecord) { r.meta.APIBase += "/" },
		"unclean file":                 func(r *hostedAcceptRecord) { r.meta.InvitationFile = "/private/../invitation" },
		"unbound hash":                 func(r *hostedAcceptRecord) { r.meta.CertificateSHA256 = strings.Repeat("a", 64) },
		"refused without slot":         func(r *hostedAcceptRecord) { r.meta.State = "refused" },
	} {
		t.Run(name, func(t *testing.T) {
			r := hostedAcceptRecordFixture(t)
			mutate(r)
			if err := writeHostedAcceptRecord(t.TempDir(), r); err == nil {
				t.Fatal("malformed original was written")
			}
		})
	}
}

func TestHostedAcceptPendingHasNoAdmission(t *testing.T) {
	r := hostedAcceptRecordFixture(t)
	e := seatBindingEffect{binding: seatBinding{BindingID: r.meta.BindingID}, attemptKey: r.meta.AttemptKey, intent: r.meta.IntentSHA256}
	for _, known := range []bool{false, true} {
		if known {
			r.meta.AdmissionID = "20000000-0000-4000-8000-000000000002"
			r.meta.CertificateID = "30000000-0000-4000-8000-000000000003"
		}
		out := hostedAcceptPendingAnswer(e, r, "unavailable", nil)
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(b, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["admission"]; ok {
			t.Fatal("pending fabricated an Admission")
		}
		if len(fields) != 11 || fields["status"] != "pending" || fields["registration"] != "unknown" || fields["operation"] != "accept" || (fields["result"] != nil) != known {
			t.Fatalf("incorrect pending shape: %s", b)
		}
	}
}

// This is a local storage/receipt fixture only. The chain and signing key are
// the vectors' PUBLIC coordinator, with no claim of present issuer authority.
func hostedAcceptLocalOwner(t *testing.T) (standinghome.Home, seatBindingEffect, issuedSeat, *hostedAcceptRecord) {
	t.Helper()
	r := hostedAcceptRecordFixture(t)
	root := canonicalDir(t)
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	if err := awid.SaveSigningKey(filepath.Join(root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, root, awconfig.WorktreeIdentity{DID: r.meta.MemberDIDKey, RegistryURL: r.meta.RegistryURL})
	chain, err := hostedAcceptRequestChain(r.private().Request)
	if err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveInstalledIDChain(root, chain.Bundle()); err != nil {
		t.Fatal(err)
	}
	if err := writeGuardedCreateRecord(root, guardedCreateRecord{Version: 1, BindingID: r.meta.BindingID, AttemptKey: r.meta.AttemptKey, SeatHome: root, IntentSHA256: r.meta.IntentSHA256, State: guardedCreateDone, DIDKey: r.meta.MemberDIDKey}); err != nil {
		t.Fatal(err)
	}
	b := seatBinding{BindingID: r.meta.BindingID, SeatHome: root, Issuer: seatBindingIssuer{ID: r.meta.CreatorID, Domain: r.meta.SubjectDomain, RegistryURL: r.meta.RegistryURL}, Team: seatBindingTeam{ID: r.meta.TeamID, RegistryURL: r.meta.RegistryURL, APIBase: r.meta.APIBase, Admission: "hosted"}}
	e := seatBindingEffect{binding: b, seat: seatBindingSeat{DIDKey: r.meta.MemberDIDKey}, attemptKey: r.meta.AttemptKey, intent: r.meta.IntentSHA256, arguments: map[string]any{"name": r.meta.Alias, "invitation_file": r.meta.InvitationFile}}
	issued, err := readIssuedSeat(b, e.seat)
	if err != nil {
		t.Fatal(err)
	}
	return resolvedHome(t, root), e, issued, r
}

func TestHostedAcceptSlotCoordinatesNeverChange(t *testing.T) {
	home, e, issued, r := hostedAcceptLocalOwner(t)
	if err := withHomeLock(home, func() error { return writeHostedAcceptRecord(home.Root, r) }); err != nil {
		t.Fatal(err)
	}
	ids := awid.AgentAdmissionResponseFields{InviteID: r.meta.InviteID, AdmissionID: "20000000-0000-4000-8000-000000000002", CertificateID: "30000000-0000-4000-8000-000000000003"}
	learned, err := retainHostedAcceptIDs(home, e, issued, r, ids)
	if err != nil {
		t.Fatal(err)
	}
	path, _ := hostedAcceptFile(home.Root, r.meta.BindingID).Path()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"invite", "admission", "certificate"} {
		t.Run(name, func(t *testing.T) {
			changed := ids
			switch name {
			case "invite":
				changed.InviteID = "40000000-0000-4000-8000-000000000004"
			case "admission":
				changed.AdmissionID = "40000000-0000-4000-8000-000000000004"
			case "certificate":
				changed.CertificateID = "40000000-0000-4000-8000-000000000004"
			}
			if _, err := retainHostedAcceptIDs(home, e, issued, learned, changed); err == nil {
				t.Fatal("a later observation replaced the original slot")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("changed IDs rewrote the original")
			}
		})
	}
	// A 403's omitted certificate coordinate cannot erase the earlier 202 ID.
	partial := ids
	partial.CertificateID = ""
	kept, err := retainHostedAcceptIDs(home, e, issued, learned, partial)
	if err != nil || kept.meta.CertificateID != ids.CertificateID {
		t.Fatalf("partial observation lost known coordinates: %v", err)
	}
	// Retrying the exact original observation performs no record rewrite.
	if _, err := retainHostedAcceptIDs(home, e, issued, kept, ids); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("identical recovery changed the original bytes")
	}
	other := e
	other.attemptKey = "50000000-0000-4000-8000-000000000005"
	if _, err := retainHostedAcceptIDs(home, other, issued, kept, ids); err == nil {
		t.Fatal("another attempt adopted the original")
	}
	if _, err := changeHostedAcceptRecord(home, e, issued, kept, func(m *hostedAcceptMeta) error {
		m.TeamDIDKey = didOf(newKey(t))
		return nil
	}); err == nil {
		t.Fatal("a later observation replaced the original independently selected team authority")
	}
}

func TestHostedAcceptActivationRequiresTheOriginalHReceipt(t *testing.T) {
	home, e, _, r := hostedAcceptLocalOwner(t)
	cert, err := awid.SignTeamCertificate(hostedAcceptFixtureTeamKey(), awid.TeamCertificateFields{Team: r.meta.TeamID, MemberDIDKey: r.meta.MemberDIDKey, Alias: r.meta.Alias, IdentityScope: awid.IdentityModeLocal})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := awid.EncodeTeamCertificateFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	r.meta.AdmissionID = "20000000-0000-4000-8000-000000000002"
	r.meta.CertificateID = cert.CertificateID
	r.meta.Certificate = base64.RawURLEncoding.EncodeToString(encoded)
	r.meta.CertificateSHA256 = hostedAcceptDigest(encoded)
	r.meta.State = "confirmed"
	if err := withHomeLock(home, func() error { return writeHostedAcceptRecord(home.Root, r) }); err != nil {
		t.Fatal(err)
	}
	a := seatBindingAdmission{TeamID: r.meta.TeamID, RegistryURL: r.meta.RegistryURL, MemberDIDKey: r.meta.MemberDIDKey, CertificateID: r.meta.CertificateID, CertificateSHA256: r.meta.CertificateSHA256}
	receipt := guardedAdmitOutput{Surface: seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}, Mode: "effect", Operation: "accept", BindingID: e.binding.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent, Status: admissionStatusAdmitted, Registration: registrationCurrent, Admission: a.commitment()}
	setReceipt := func(value guardedAdmitOutput) {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		a.OwnerReceipt = handbackRef(t, raw)
	}
	setReceipt(receipt)
	if err := readActivation(e.binding, e.seat, a); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"attempt", "intent", "route", "certificate"} {
		t.Run(name, func(t *testing.T) {
			changed := receipt
			switch name {
			case "attempt":
				changed.AttemptKey = "50000000-0000-4000-8000-000000000005"
			case "intent":
				changed.IntentSHA256 = strings.Repeat("e", 64)
			case "route":
				changed.Operation = "admit"
			case "certificate":
				changed.Admission.CertificateSHA256 = strings.Repeat("e", 64)
			}
			setReceipt(changed)
			if err := readActivation(e.binding, e.seat, a); err == nil {
				t.Fatal("another original receipt was accepted")
			}
		})
	}
	setReceipt(receipt)
	t.Run("an admit intent, which only a hand-off's admission carries", func(t *testing.T) {
		named := a
		named.Intent = &a.OwnerReceipt
		err := readActivation(e.binding, e.seat, named)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
		if !strings.Contains(err.Error(), "admit intent") {
			t.Fatalf("refused for another reason: %v", err)
		}
	})
	if err := os.Remove(mustHostedAcceptPath(t, home.Root, r.meta.BindingID)); err != nil {
		t.Fatal(err)
	}
	if err := readActivation(e.binding, e.seat, a); err == nil {
		t.Fatal("a receipt alone supplied its own original admission")
	}
}

func mustHostedAcceptPath(t *testing.T, root, id string) string {
	t.Helper()
	p, err := hostedAcceptFile(root, id).Path()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// PUBLIC SYNTHETIC team authority for storage/receipt component controls only.
func hostedAcceptFixtureTeamKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32))
}

func TestHostedAcceptRecordBindsTheIndependentlySelectedTeamKey(t *testing.T) {
	for _, different := range []bool{false, true} {
		name := "original key"
		if different {
			name = "different key"
		}
		t.Run(name, func(t *testing.T) {
			r := hostedAcceptRecordFixture(t)
			root := t.TempDir()
			if err := writeHostedAcceptRecord(root, r); err != nil {
				t.Fatal(err)
			}
			path := mustHostedAcceptPath(t, root, r.meta.BindingID)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			key := hostedAcceptFixtureTeamKey()
			if different {
				key = newKey(t)
			}
			certificate, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{Team: r.meta.TeamID, MemberDIDKey: r.meta.MemberDIDKey, Alias: r.meta.Alias, IdentityScope: awid.IdentityModeLocal})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateFile(certificate)
			if err != nil {
				t.Fatal(err)
			}
			next := newHostedAcceptRecord(r.meta, r.private())
			next.meta.AdmissionID = "20000000-0000-4000-8000-000000000002"
			next.meta.CertificateID = certificate.CertificateID
			next.meta.Certificate = base64.RawURLEncoding.EncodeToString(encoded)
			next.meta.CertificateSHA256 = hostedAcceptDigest(encoded)
			err = writeHostedAcceptRecord(root, next)
			if different {
				if err == nil {
					t.Fatal("a returned certificate supplied its own different team authority")
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("different team authority replaced the original request")
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHostedAcceptRecordRefusesAmbiguousRootMembers(t *testing.T) {
	for _, kind := range []string{"canonical", "folded attempt", "duplicate attempt", "unknown member", "missing empty field"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			r := hostedAcceptRecordFixture(t)
			if err := writeHostedAcceptRecord(root, r); err != nil {
				t.Fatal(err)
			}
			path := mustHostedAcceptPath(t, root, r.meta.BindingID)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "folded attempt":
				raw = append(bytes.TrimSpace(raw)[:len(bytes.TrimSpace(raw))-1], []byte(",\"ATTEMPT_KEY\":\"50000000-0000-4000-8000-000000000005\"}\n")...)
			case "duplicate attempt":
				raw = append(bytes.TrimSpace(raw)[:len(bytes.TrimSpace(raw))-1], []byte(",\"attempt_key\":\"50000000-0000-4000-8000-000000000005\"}\n")...)
			case "unknown member":
				raw = append(bytes.TrimSpace(raw)[:len(bytes.TrimSpace(raw))-1], []byte(",\"another_attempt\":\"unused\"}\n")...)
			case "missing empty field":
				raw = bytes.Replace(raw, []byte(`"certificate":"",`), nil, 1)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			kept, err := readHostedAcceptRecord(root, r.meta.BindingID)
			if kind == "canonical" {
				if err != nil || kept == nil || kept.meta.AttemptKey != r.meta.AttemptKey {
					t.Fatalf("canonical original: %v", err)
				}
			} else if err == nil {
				t.Fatal("ambiguous or incomplete root changed the original record's interpretation")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatal("rejected original bytes changed")
			}
		})
	}
}

func TestHostedAcceptCustodyRefusalStopsAndKeepsTheOriginal(t *testing.T) {
	home, e, _, r := hostedAcceptLocalOwner(t)
	for _, known := range []bool{false, true} {
		if known {
			r.meta.AdmissionID = "20000000-0000-4000-8000-000000000002"
			r.meta.CertificateID = "30000000-0000-4000-8000-000000000003"
		}
		if err := writeHostedAcceptRecord(home.Root, r); err != nil {
			t.Fatal(err)
		}
		path, _ := hostedAcceptFile(home.Root, r.meta.BindingID).Path()
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := hostedAcceptCodeOnlyAnswer(e, r, "team_not_in_service_custody")
		if answer != nil || err == nil || !strings.Contains(err.Error(), "not in this service's custody") || !strings.Contains(err.Error(), "controller-owned admission") {
			t.Fatalf("unsupported custody must halt actionably: %v", err)
		}
		refused, ok := err.(*refusal)
		if !ok || refused.code != codeSeatBindingMismatch || refused.exit != 2 {
			t.Fatal("unsupported custody did not stop in the guarded refusal family")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("custody refusal changed the original")
		}
		answer, err = hostedAcceptCodeOnlyAnswer(e, r, "evidence_unavailable")
		pending, ok := answer.(hostedAcceptPending)
		if err != nil || !ok || pending.Reason != "unavailable" || (pending.Result != nil) != known {
			t.Fatal("outage lost pending/original IDs neighbour")
		}
	}
}
