package idexchange

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

type admissionVectors struct {
	Keys map[string]struct {
		Seed string `json:"seed_hex"`
		Key  string `json:"did_key"`
	} `json:"keys"`
	Certificates map[string]struct {
		Signed map[string]any `json:"signed"`
	} `json:"certificates"`
	Statuses map[string]map[string]any `json:"status_fixtures"`
}

func admissionFixture(t *testing.T, global bool, status string) ([]byte, []byte, string, *awid.IDChainEvidence) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "docs", "vectors", "id-certificates-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors admissionVectors
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	name, keyName := "coordinator", "coordinator"
	if global {
		name, keyName = "global-agent", "global_agent"
	}
	signed := vectors.Certificates[name].Signed
	leaf := signed["certificate"].(map[string]any)
	creator := leaf["parent"].(map[string]any)["id"].(string)
	request := map[string]any{
		"v": 1, "type": "aweb.id-certificate-request", "operation": "issue",
		"request_id":    "20000000-0000-4000-8000-000000000001",
		"invitation_id": "10000000-0000-4000-8000-000000000001", "old_certificate": nil,
		"id": leaf["id"], "domain": leaf["domain"], "parent": leaf["parent"], "kind": leaf["kind"],
		"subject_key": vectors.Keys[keyName].Key,
	}
	seed, err := hex.DecodeString(vectors.Keys[keyName].Seed)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := awid.SignIDCertificateRequest(request, awid.KeySigner(ed25519.NewKeyFromSeed(seed)))
	if err != nil {
		t.Fatal(err)
	}
	chain := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{vectors.Certificates["alice"].Signed, signed}}
	responseRaw, err := awid.EncodeIDCertificateResponse(request["request_id"].(string), chain)
	if err != nil {
		t.Fatal(err)
	}
	facts := vectors.Statuses[status]
	namespace := facts["namespace"].(map[string]any)
	epochs := namespace["epochs"].([]any)
	var controller any
	for _, raw := range epochs {
		epoch := raw.(map[string]any)
		if epoch["retired_at"] == nil {
			controller = epoch["did_key"]
		}
	}
	age := float64(0)
	evidence := &awid.IDChainEvidence{Status: facts, AgeSeconds: &age, NamespaceAuthority: map[string]any{
		"domain": leaf["domain"], "dns_name": "_awid." + leaf["domain"].(string), "inherited": false, "controller_key": controller,
	}}
	return requestRaw, responseRaw, creator, evidence
}

// An offered subject is the same one preparation yields, from the two files
// alone: they must be each other's, the creator's, and a well-signed chain
// for the requested key. Whether it is current is the admitter's to check.
func TestOfferedAdmissionSubjectIsTheFilesOwn(t *testing.T) {
	raw, response, creator, evidence := admissionFixture(t, false, "normal")
	want, err := PrepareAdmissionSubject(raw, response, creator, evidence)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OfferedAdmissionSubject(raw, response, creator)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("the offered subject %+v (%v), want %+v", got.Subject(), err, want.Subject())
	}
	_, other, _, _ := admissionFixture(t, true, "normal")
	if _, err := OfferedAdmissionSubject(raw, other, creator); err == nil {
		t.Fatal("another agent's response was offered")
	}
	if _, err := OfferedAdmissionSubject(raw, response, "did:aw:another"); awid.IDCertificateErrorCode(err) != "request_binding_mismatch" {
		t.Fatalf("another creator's request: %v", err)
	}
	var forged map[string]any
	if err := json.Unmarshal(response, &forged); err != nil {
		t.Fatal(err)
	}
	certificates := forged["chain"].(map[string]any)["certificates"].([]any)
	leaf, issuer := certificates[1].(map[string]any), certificates[0].(map[string]any)
	leaf["signature"] = issuer["signature"]
	badly, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OfferedAdmissionSubject(raw, badly, creator); err == nil {
		t.Fatal("a certificate its issuer did not sign was offered")
	}
}

func TestPrepareAdmissionSubjectUsesCurrentBoundIdentity(t *testing.T) {
	for _, global := range []bool{false, true} {
		name := "local-without-subject-row"
		if global {
			name = "registered"
		}
		t.Run(name, func(t *testing.T) {
			raw, response, creator, evidence := admissionFixture(t, global, "normal")
			prepared, err := PrepareAdmissionSubject(raw, response, creator, evidence)
			if err != nil {
				t.Fatal(err)
			}
			request, _ := awid.DecodeIDCertificateRequest(raw)
			if !global {
				for _, row := range evidence.Status["identities"].([]any) {
					if row.(map[string]any)["id"] == request.ID() {
						t.Fatal("the local neighbor unexpectedly has a registration row")
					}
				}
			}
			if prepared.Subject().ID != request.ID() || prepared.Subject().DIDKey != request.SubjectKey() || prepared.Creator() != creator || prepared.Domain() != request.Domain() {
				t.Fatal("lost original subject/key/creator")
			}
			a, b := prepared.PreparationHashes()
			if a != sha256.Sum256(raw) || b != sha256.Sum256(response) {
				t.Fatal("hashes do not identify the public files")
			}
			copy := prepared.Chain()
			copy["certificates"].([]any)[1].(map[string]any)["certificate"].(map[string]any)["id"] = "changed"
			if prepared.Chain()["certificates"].([]any)[1].(map[string]any)["certificate"].(map[string]any)["id"] != request.ID() {
				t.Fatal("caller rewrote the snapshot")
			}
		})
	}
}

func TestAdmissionPreparationKeepsTheProvedGlobalKey(t *testing.T) {
	raw, response, creator, evidence := admissionFixture(t, true, "normal")
	request, err := awid.DecodeIDCertificateRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields := request.Signed()["request"].(map[string]any)
	pub, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	fields["subject_key"] = awid.ComputeDIDKey(pub)
	changed, err := awid.SignIDCertificateRequest(fields, awid.KeySigner(key))
	if err != nil {
		t.Fatal(err)
	}
	// Possession of another key is a valid request proof. The current global
	// subject's key and the originally intended key still have to agree.
	if _, err := awid.DecodeIDCertificateRequest(changed); err != nil {
		t.Fatal(err)
	}
	if _, err := awid.ImportIDCertificateResponse(request.Signed(), response, evidence, request.Domain()); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareAdmissionSubject(changed, response, creator, evidence); awid.IDCertificateErrorCode(err) != "subject_mismatch" {
		t.Fatalf("replacement proved key was accepted or misclassified: %v", err)
	}
	if _, err := PrepareAdmissionSubject(raw, response, creator, evidence); err != nil {
		t.Fatalf("original key stopped working: %v", err)
	}
}

func TestAdmissionPreparationBindsTheSignedResponseLeaf(t *testing.T) {
	raw, response, creator, evidence := admissionFixture(t, false, "normal")
	_, other, _, _ := admissionFixture(t, true, "normal")
	// Both responses have the same correlation UUID, issuer, domain and agent
	// kind. Only the actual signed child's id differs.
	if _, err := awid.DecodeIDCertificateResponse(other); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareAdmissionSubject(raw, other, creator, evidence); awid.IDCertificateErrorCode(err) != "request_binding_mismatch" {
		t.Fatalf("other signed child passed the preparation binding: %v", err)
	}
	if _, err := PrepareAdmissionSubject(raw, response, creator, evidence); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareAdmissionSubjectRefusesUnavailableOrChangedAuthority(t *testing.T) {
	for _, test := range []struct {
		name, status, want string
		global             bool
		change             func(*[]byte, *[]byte, *string, **awid.IDChainEvidence)
	}{
		{name: "wrong-creator-same-domain", status: "normal", want: "request_binding_mismatch", change: func(_, _ *[]byte, c *string, _ **awid.IDChainEvidence) { *c = "another creator" }},
		{name: "crossed-request", status: "normal", want: "request_binding_mismatch", change: func(_ *[]byte, r *[]byte, _ *string, _ **awid.IDChainEvidence) {
			decoded, _ := awid.DecodeIDCertificateResponse(*r)
			*r, _ = awid.EncodeIDCertificateResponse("20000000-0000-4000-8000-000000000002", decoded.Chain().Bundle())
		}},
		{name: "no-status", status: "normal", want: "evidence_unavailable", change: func(_, _ *[]byte, _ *string, e **awid.IDChainEvidence) { *e = nil }},
		{name: "stale-status", status: "normal", want: "status_expired", change: func(_, _ *[]byte, _ *string, e **awid.IDChainEvidence) { age := float64(61); (*e).AgeSeconds = &age }},
		{name: "revoked-creator", status: "alice-revoked-now", want: "revoked"},
		{name: "rotated-creator", status: "alice-rotated", want: "stale_issuer_key"},
		{name: "global-not-registered", status: "global-not-registered", want: "unregistered_identity", global: true},
		{name: "revoked-global-subject", status: "agent-directly-revoked", want: "revoked", global: true},
		{name: "noncanonical", status: "normal", want: "noncanonical_json", change: func(r, _ *[]byte, _ *string, _ **awid.IDChainEvidence) { *r = append([]byte(" "), (*r)...) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, response, creator, evidence := admissionFixture(t, test.global, test.status)
			if test.change != nil {
				test.change(&raw, &response, &creator, &evidence)
			}
			_, err := PrepareAdmissionSubject(raw, response, creator, evidence)
			if awid.IDCertificateErrorCode(err) != test.want {
				t.Fatalf("got %v, want %s", err, test.want)
			}
		})
	}
}
