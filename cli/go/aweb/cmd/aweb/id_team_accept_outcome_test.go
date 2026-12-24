package main

import (
	"encoding/base64"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// TestHostedAcceptOutcomeIsWhatTheSeatsRecordSays: the outcome of a seat's
// accept is read from the seat's own record, by a function that has no
// client, resolver or context to send anything with. The seat kept no
// request: nothing was sent, and it was not admitted. Its record says it was
// refused: not admitted. Its record holds the confirmed admission: admitted.
// A request kept with no answer: unknown.
func TestHostedAcceptOutcomeIsWhatTheSeatsRecordSays(t *testing.T) {
	seat := func(t *testing.T) (func() hostedAcceptOutcome, func(func(*hostedAcceptMeta)), seatBindingEffect) {
		t.Helper()
		home, e, issued, r := hostedAcceptLocalOwner(t)
		e.arguments["team"], e.arguments["namespace"], e.arguments["api_base"] = e.binding.Team.Name, e.binding.Team.Namespace, e.binding.Team.APIBase
		read := func() hostedAcceptOutcome {
			t.Helper()
			out, err := readHostedAcceptOutcome(home, e)
			if err != nil {
				t.Fatal(err)
			}
			if out.BindingID != e.binding.BindingID || out.AttemptKey != e.attemptKey || out.IntentSHA256 != e.intent || out.Operation != "accept" {
				t.Fatalf("the outcome is stamped %+v", out.hostedAcceptStamp)
			}
			return out
		}
		if out := read(); out.Status != hostedOutcomeNotAdmitted || out.Code != "" || out.Admission != nil {
			t.Fatalf("a seat that kept no request: %+v", out)
		}
		if err := withHomeLock(home, func() error { return writeHostedAcceptRecord(home.Root, r) }); err != nil {
			t.Fatal(err)
		}
		if out := read(); out.Status != hostedOutcomeUnknown || out.Code != "" || out.Admission != nil {
			t.Fatalf("a request kept with no answer: %+v", out)
		}
		change := func(to func(*hostedAcceptMeta)) {
			t.Helper()
			if _, err := changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error { to(m); return nil }); err != nil {
				t.Fatal(err)
			}
		}
		other := e
		other.attemptKey = "50000000-0000-4000-8000-000000000005"
		if _, err := readHostedAcceptOutcome(home, other); err == nil {
			t.Fatal("another attempt read this one's record")
		}
		return read, change, e
	}

	t.Run("refused with only a code", func(t *testing.T) {
		read, change, _ := seat(t)
		change(func(m *hostedAcceptMeta) { m.State, m.RefusalCode = "refused", "name_taken" })
		if out := read(); out.Status != hostedOutcomeNotAdmitted || out.Code != "name_taken" || out.Admission != nil {
			t.Fatalf("answered %+v", out)
		}
	})
	t.Run("an admission the service named and refused", func(t *testing.T) {
		read, change, _ := seat(t)
		change(func(m *hostedAcceptMeta) { m.State, m.AdmissionID = "refused", "20000000-0000-4000-8000-000000000002" })
		if out := read(); out.Status != hostedOutcomeNotAdmitted || out.Code != "" || out.Admission != nil {
			t.Fatalf("answered %+v", out)
		}
	})
	t.Run("a certificate the service gave, not yet confirmed", func(t *testing.T) {
		read, change, _ := seat(t)
		change(func(m *hostedAcceptMeta) { m.AdmissionID = "20000000-0000-4000-8000-000000000002" })
		if out := read(); out.Status != hostedOutcomeUnknown {
			t.Fatalf("answered %+v", out)
		}
	})
	t.Run("confirmed", func(t *testing.T) {
		read, change, e := seat(t)
		cert, err := awid.SignTeamCertificate(hostedAcceptFixtureTeamKey(), awid.TeamCertificateFields{Team: e.binding.Team.ID, MemberDIDKey: e.seat.DIDKey, Alias: e.arguments["name"].(string), IdentityScope: awid.IdentityModeLocal})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := awid.EncodeTeamCertificateFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		change(func(m *hostedAcceptMeta) {
			m.AdmissionID, m.CertificateID, m.State = "20000000-0000-4000-8000-000000000002", cert.CertificateID, "confirmed"
			m.Certificate, m.CertificateSHA256 = base64.RawURLEncoding.EncodeToString(encoded), hostedAcceptDigest(encoded)
		})
		out := read()
		if out.Status != hostedOutcomeAdmitted || out.Admission == nil || out.Admission.TeamID != e.binding.Team.ID || out.Admission.MemberDIDKey != e.seat.DIDKey ||
			out.Admission.CertificateID != cert.CertificateID || out.Admission.CertificateSHA256 != hostedAcceptDigest(encoded) {
			t.Fatalf("answered %+v", out)
		}
	})
}

// TestHostedAcceptRecordKeepsARefusalsCodeOnlyAsARefusal: the code of a
// refusal is kept only in a record that says refused, with no admission the
// service named, and as a code.
func TestHostedAcceptRecordKeepsARefusalsCodeOnlyAsARefusal(t *testing.T) {
	home, e, issued, r := hostedAcceptLocalOwner(t)
	if err := withHomeLock(home, func() error { return writeHostedAcceptRecord(home.Root, r) }); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*hostedAcceptMeta){
		"a code on a request not refused": func(m *hostedAcceptMeta) { m.RefusalCode = "name_taken" },
		"a code beside a named admission": func(m *hostedAcceptMeta) {
			m.State, m.RefusalCode, m.AdmissionID = "refused", "name_taken", "20000000-0000-4000-8000-000000000002"
		},
		"a code this contract does not have":   func(m *hostedAcceptMeta) { m.State, m.RefusalCode = "refused", "name_taken2" },
		"words where a code goes":              func(m *hostedAcceptMeta) { m.State, m.RefusalCode = "refused", "Name taken" },
		"refused with neither code nor a slot": func(m *hostedAcceptMeta) { m.State = "refused" },
	} {
		if _, err := changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error { change(m); return nil }); err == nil {
			t.Fatalf("%s was kept", name)
		}
	}
	refused, err := changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error {
		m.State, m.RefusalCode = "refused", "invitation_expired"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	read, err := readHostedAcceptRecord(home.Root, r.meta.BindingID)
	if err != nil || read.meta != refused.meta || read.refusal() != "invitation_expired" {
		t.Fatalf("read back %+v: %v", read, err)
	}
	// A refusal is final: no later observation changes its state or its code.
	for name, change := range map[string]func(*hostedAcceptMeta){
		"another code":   func(m *hostedAcceptMeta) { m.RefusalCode = "name_taken" },
		"prepared again": func(m *hostedAcceptMeta) { m.State, m.RefusalCode = "prepared", "" },
	} {
		if _, err := changeHostedAcceptRecord(home, e, issued, refused, func(m *hostedAcceptMeta) error { change(m); return nil }); err == nil {
			t.Fatalf("%s replaced the refusal", name)
		}
	}
}
