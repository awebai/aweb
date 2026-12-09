package awid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSignIDCertificateRequestProducesAParsableRequestUnderTheSubjectKey(t *testing.T) {
	pub, key, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	request := map[string]any{
		"v": 1, "type": "aweb.id-certificate-request", "request_id": "20000000-0000-4000-8000-000000000001", "operation": "issue",
		"id": ComputeStableID(pub), "domain": "example.com", "parent": map[string]any{"kind": "namespace", "id": "example.com"},
		"kind": "human", "subject_key": ComputeDIDKey(pub), "invitation_id": "10000000-0000-4000-8000-000000000001", "old_certificate": nil,
	}
	raw, err := SignIDCertificateRequest(request, KeySigner(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseIDCertificateRequest(raw); err != nil {
		t.Fatalf("signed request does not parse: %v", err)
	}
	_, other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := SignIDCertificateRequest(request, KeySigner(other)); err == nil || raw != nil {
		t.Fatal("signed a request with a key other than its subject key")
	}
}

// The fingerprint a person compares out of band is frozen per request in the
// public vectors (docs/vectors/id-certificates-v1.json, child_requests); the
// verifier's mail and the SDK's key_fingerprint print the same form.
func TestIDKeyFingerprintMatchesTheFrozenRequestFingerprints(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "vectors", "id-certificates-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ChildRequests struct {
			Requests map[string]struct {
				Signed struct {
					Request struct {
						SubjectKey string `json:"subject_key"`
					} `json:"request"`
				} `json:"signed"`
				KeyFingerprint string `json:"key_fingerprint"`
			} `json:"requests"`
		} `json:"child_requests"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.ChildRequests.Requests) == 0 {
		t.Fatal("no frozen requests")
	}
	for name, c := range v.ChildRequests.Requests {
		if c.KeyFingerprint == "" {
			t.Fatalf("%s: no frozen fingerprint", name)
		}
		got, err := IDKeyFingerprint(c.Signed.Request.SubjectKey)
		if err != nil || got != c.KeyFingerprint {
			t.Fatalf("%s: fingerprint %q, %v; frozen %q", name, got, err, c.KeyFingerprint)
		}
	}
}
