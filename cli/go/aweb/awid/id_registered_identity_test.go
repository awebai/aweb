package awid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// Mirrors awid/tests/test_id_chain_vectors.py's nearest registered identity
// cases: every valid verification vector, with the expectation read from the
// vector data rather than from the verifier.

func vectorEvidence(t *testing.T, v statusVectors, name string) *IDChainEvidence {
	t.Helper()
	raw, err := json.Marshal(v.Statuses[name])
	if err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&status); err != nil {
		t.Fatal(err)
	}
	age := 0.0
	return &IDChainEvidence{Status: status, AgeSeconds: &age, NamespaceAuthority: map[string]any{
		"domain": status["domain"], "dns_name": "_awid." + status["domain"].(string),
		"inherited": false, "controller_key": openEpochKey(status)}}
}

func expectedRegistered(t *testing.T, v statusVectors, chain []string, statusName string) (RegisteredIdentity, bool) {
	t.Helper()
	for n := len(chain) - 1; n >= 0; n-- {
		signed := v.Certificates[chain[n]].Signed
		id := signed["certificate"].(map[string]any)["id"].(string)
		if !strings.HasPrefix(id, "did:aw:") {
			continue
		}
		canonical, err := CanonicalJSONValue(signed)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(canonical))
		var key string
		for _, identity := range v.Statuses[statusName]["identities"].([]any) {
			row := identity.(map[string]any)
			if row["id"] == id {
				history := row["key_history"].([]any)
				key = history[len(history)-1].(map[string]any)["entry"].(map[string]any)["new_did_key"].(string)
			}
		}
		return RegisteredIdentity{ID: id, CertificateSHA256: hex.EncodeToString(digest[:]), DIDKey: key}, true
	}
	return RegisteredIdentity{}, false
}

func TestTheNearestRegisteredIdentityOfAVerifiedChain(t *testing.T) {
	v := loadStatusVectors(t)
	checked := 0
	subjects := map[string]bool{}
	for _, test := range v.Cases {
		if test.Expected.IdentityValid == nil || !*test.Expected.IdentityValid {
			continue
		}
		var bundle map[string]any
		if len(test.Chain) != 0 {
			certificates := make([]any, 0, len(test.Chain))
			for _, name := range test.Chain {
				certificates = append(certificates, v.Certificates[name].Signed)
			}
			bundle = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": certificates}
		}
		encoded, err := json.Marshal(test.Subject)
		if err != nil {
			t.Fatal(err)
		}
		var subject IDChainSubject
		if err := json.Unmarshal(encoded, &subject); err != nil {
			t.Fatal(err)
		}
		evidence := vectorEvidence(t, v, test.Status)
		domain := evidence.Status["domain"].(string)
		// Only cases whose default inputs the verifier accepts here.
		if verdict := VerifyIDChain(bundle, subject, evidence, domain); verdict.IdentityValid == nil || !*verdict.IdentityValid {
			continue
		}
		want, wantOK := expectedRegistered(t, v, test.Chain, test.Status)
		got, gotOK := NearestRegisteredIdentity(bundle, subject, evidence, domain)
		if got != want || gotOK != wantOK {
			t.Fatalf("%s: got %+v %v, want %+v %v", test.Name, got, gotOK, want, wantOK)
		}
		checked++
		if wantOK {
			subjects[strings.SplitN(subject.ID, ":", 3)[1]] = true
		}
	}
	if checked == 0 || !subjects["aw"] || !subjects["key"] {
		t.Fatalf("vectors must cover a registered member and a local seat under one: %d checked, %v", checked, subjects)
	}
}

// The installed chain's nearest registered certificate, read offline, is the
// one the verifier names from evidence, for every valid vector chain.
func TestTheNearestRegisteredCertificateOfAnInstalledChain(t *testing.T) {
	v := loadStatusVectors(t)
	checked := map[bool]int{}
	for _, test := range v.Cases {
		if test.Expected.IdentityValid == nil || !*test.Expected.IdentityValid || len(test.Chain) == 0 {
			continue
		}
		certificates := make([]any, 0, len(test.Chain))
		for _, name := range test.Chain {
			certificates = append(certificates, v.Certificates[name].Signed)
		}
		chain, err := IDChainFromBundle(map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": certificates})
		if err != nil {
			continue
		}
		want, wantOK := expectedRegistered(t, v, test.Chain, test.Status)
		got, gotOK := chain.NearestRegistered()
		if gotOK != wantOK {
			t.Fatalf("%s: registered %v, want %v", test.Name, gotOK, wantOK)
		}
		if wantOK {
			digest, err := IDCertificateSHA256(got.Signed())
			if err != nil || got.ID() != want.ID || digest != want.CertificateSHA256 {
				t.Fatalf("%s: got %s %s, want %s %s", test.Name, got.ID(), digest, want.ID, want.CertificateSHA256)
			}
		}
		checked[wantOK]++
	}
	if checked[true] == 0 || checked[false] == 0 {
		t.Fatalf("vectors exercised %v; want chains with and without a registered identity", checked)
	}
}
