package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// statedHostedAccept is r with its request carrying a machine's statement.
func statedHostedAccept(t *testing.T, r *hostedAcceptRecord) *hostedAcceptRecord {
	t.Helper()
	private := r.private()
	var body map[string]json.RawMessage
	if err := json.Unmarshal(private.Request, &body); err != nil {
		t.Fatal(err)
	}
	body["machine_statement"], body["machine_signature"] = json.RawMessage(`"{\"v\":1}"`), json.RawMessage(`"`+strings.Repeat("A", 86)+`"`)
	stated, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	private.Stated = stated
	return newHostedAcceptRecord(r.meta, private)
}

// releasedAcceptReadTheRecord ends what a released client's accept says once
// it has read the seat's record, found it the one of this accept, and gone on
// to the team's service: a test's domain has no record in the DNS.
const releasedAcceptReadTheRecord = "new.example has no _awid record"

// TestAReleasedClientReadsASeatsAcceptRecord: the record this client keeps of
// a seat's accept is one every released client reads, when the request
// carried the machine's statement and when the service refused it with only a
// code. An agent keeps the client it started with, so an older one works on
// the seats this one made.
func TestAReleasedClientReadsASeatsAcceptRecord(t *testing.T) {
	home, e, issued, r := hostedAcceptLocalOwner(t)
	invitation := filepath.Join(t.TempDir(), "invitation")
	writeFileMode(t, invitation, hostedAcceptToken(t)+"\n", 0o600)

	b := seatBindingTestBinding(t)
	b["binding_id"], b["seat_home"] = r.meta.BindingID, home.Root
	b["client"].(map[string]any)["integration_contract"] = 1
	issuer, team := b["issuer"].(map[string]any), b["team"].(map[string]any)
	chain, err := hostedAcceptRequestChain(r.private().Request)
	if err != nil {
		t.Fatal(err)
	}
	issuer["did_key"] = chain.Leaf().IssuerKey()
	issuer["id"], issuer["domain"], issuer["registry_url"] = r.meta.CreatorID, r.meta.SubjectDomain, r.meta.RegistryURL
	team["admission"], team["admission_home"], team["api_base"], team["service_origin"] = "hosted", nil, r.meta.APIBase, "https://child.example"
	team["delivery"].(map[string]any)["primary_identity_home"] = home.Root
	file := writeSeatBindingJSON(t, map[string]any{
		"surface": seatBindingTestSurface(), "mode": "effect", "binding": b, "seat": map[string]any{"did_key": r.meta.MemberDIDKey},
		"call": map[string]any{"operation": "accept", "attempt_key": r.meta.AttemptKey, "arguments": map[string]any{
			"team": team["name"], "namespace": team["namespace"], "name": r.meta.Alias, "api_base": r.meta.APIBase, "invitation_file": invitation}},
		"prior": nil, "membership": map[string]any{"path": "/proof/person-membership.json", "sha256": strings.Repeat("b", 64)},
	})
	e, err = readSeatBindingEffect(file, "accept")
	if err != nil {
		t.Fatal(err)
	}
	r.meta.IntentSHA256, r.meta.InvitationFile = e.intent, invitation
	r = statedHostedAccept(t, r)

	clients := releasedClientsHere(t)
	accepts := func(what, says string) {
		t.Helper()
		for version, client := range clients {
			accept := exec.Command(client, "--identity-home", home.Root, "id", "team", "accept-invitation", "--team", "cohort", "--namespace", "new.example",
				"--name", r.meta.Alias, "--service", r.meta.APIBase, "--invitation-file", invitation, "--expected-binding-file", file, "--json")
			accept.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
			if said, err := accept.CombinedOutput(); err == nil || !strings.Contains(string(said), says) {
				t.Errorf("%s: the accept of aweb %s ended %v and does not say %q: %s", what, version, err, says, said)
			}
		}
	}

	if err := withHomeLock(home, func() error { return writeHostedAcceptRecord(home.Root, r) }); err != nil {
		t.Fatal(err)
	}
	accepts("a request with the machine's statement", releasedAcceptReadTheRecord)
	if _, err := changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error {
		m.State, m.RefusalCode = "refused", "name_taken"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	accepts("a request refused with only a code", releasedAcceptReadTheRecord)

	// The check can fail: a record with a member the released client does
	// not know is not read.
	path, err := hostedAcceptFile(home.Root, r.meta.BindingID).Path()
	if err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, path, strings.Replace(string(kept), `{"version":1,`, `{"version":1,"later":"",`, 1), 0o600)
	accepts("a record with a member it does not know", "noncanonical members")
}

// TestAnUnreleasedAcceptRecordIsRewritten: the record a build between 0.1.8
// and 0.1.9 kept, with the statement in its request and the code of its
// refusal in it, reads as what this client keeps, and is then kept so.
func TestAnUnreleasedAcceptRecordIsRewritten(t *testing.T) {
	for _, refused := range []bool{false, true} {
		home, _, _, r := hostedAcceptLocalOwner(t)
		r = statedHostedAccept(t, r)
		if refused {
			r.meta.State, r.meta.RefusalCode = "refused", "name_taken"
		}
		unreleased := hostedAcceptUnreleased{hostedAcceptDisk{r.meta, r.private()}, r.meta.RefusalCode}
		unreleased.Request, unreleased.RequestSHA256 = r.private().Stated, hostedAcceptDigest(r.private().Stated)
		raw, err := json.Marshal(unreleased)
		if err != nil {
			t.Fatal(err)
		}
		if !refused {
			raw = []byte(strings.Replace(string(raw), `,"refusal_code":""`, "", 1))
		}
		path, err := hostedAcceptFile(home.Root, r.meta.BindingID).Path()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, path, string(raw)+"\n", 0o600)

		read, err := readHostedAcceptRecord(home.Root, r.meta.BindingID)
		if err != nil || read.meta != r.meta || !sameHostedAcceptOriginal(read, r) {
			t.Fatalf("refused %v: read %+v: %v", refused, read, err)
		}
		if kept, err := os.ReadFile(path); err != nil || string(kept) != string(raw)+"\n" {
			t.Fatalf("refused %v: a read rewrote the record (%v)", refused, err)
		}
		// While another holds the home, the record is only read.
		if err := withHomeLock(home, func() error {
			settled, err := settledHostedAcceptRecord(home, r.meta.BindingID)
			if err != nil || settled.meta != r.meta {
				t.Fatalf("refused %v: with the home held, %+v: %v", refused, settled, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		settled, err := settledHostedAcceptRecord(home, r.meta.BindingID)
		if err != nil || settled.meta != r.meta || !sameHostedAcceptOriginal(settled, r) {
			t.Fatalf("refused %v: settled %+v: %v", refused, settled, err)
		}
		again, err := readHostedAcceptRecord(home.Root, r.meta.BindingID)
		if err != nil || again.unreleased || again.meta != r.meta || !sameHostedAcceptOriginal(again, r) {
			t.Fatalf("refused %v: read again %+v: %v", refused, again, err)
		}
		if body := again.private().body(); string(body) != string(r.private().Stated) {
			t.Fatalf("refused %v: it would send %s", refused, body)
		}
	}
}

// TestALaterAnswerIsKeptOverARefusal: an older client does not see the code
// kept beside the record. It may send the request again, and what it then
// keeps in the record is what the service last said.
func TestALaterAnswerIsKeptOverARefusal(t *testing.T) {
	home, e, issued, r := hostedAcceptLocalOwner(t)
	if err := withHomeLock(home, func() error { return writeHostedAcceptRecord(home.Root, r) }); err != nil {
		t.Fatal(err)
	}
	path, err := hostedAcceptFile(home.Root, r.meta.BindingID).Path()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error {
		m.State, m.RefusalCode = "refused", "name_taken"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if kept, err := os.ReadFile(path); err != nil || string(kept) != string(prepared) {
		t.Fatalf("a refusal changed the record: %s (%v)", kept, err)
	}
	const admission = "20000000-0000-4000-8000-000000000002"
	writeFileMode(t, path, strings.Replace(string(prepared), `"admission_id":""`, `"admission_id":"`+admission+`"`, 1), 0o600)
	read, err := readHostedAcceptRecord(home.Root, r.meta.BindingID)
	if err != nil || read.meta.State != "prepared" || read.meta.RefusalCode != "" || read.meta.AdmissionID != admission {
		t.Fatalf("read %+v: %v", read, err)
	}
}
