package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
)

// receivedVectors are the frozen identity-tree vectors: the keys and the
// alice -> global-agent chain under example.com, with its status fixtures.
type receivedVectors struct {
	Keys map[string]struct {
		DIDKey string `json:"did_key"`
		DIDAW  string `json:"did_aw"`
	} `json:"keys"`
	Certificates map[string]struct {
		Signed map[string]any `json:"signed"`
	} `json:"certificates"`
	Statuses map[string]map[string]any `json:"status_fixtures"`
}

func loadReceivedVectors(t *testing.T) receivedVectors {
	t.Helper()
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v receivedVectors
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// fixedStatus answers every status read with one evidence.
type fixedStatus struct{ evidence *awid.IDChainEvidence }

func (s fixedStatus) IDChainEvidence(context.Context, map[string]any, awid.IDChainSubject, string) *awid.IDChainEvidence {
	return s.evidence
}

// A received global sender's chain and status are valid in example.com; only
// the independent key-route enrollment changes, so a refusal cannot be a
// broken signature. A chain presented in a domain other than the enrolled one
// is invalid and an unknown enrollment is unavailable, as aw's own control
// (cli/go/cmd/aw/who_domain_test.go) holds. An enrolled sender that omits its
// chain is answered by its current registration, never as a chainless legacy
// sender: the registered human, or a revocation.
func TestReceivedGlobalSenderMustMatchItsEnrollment(t *testing.T) {
	v := loadReceivedVectors(t)
	key := v.Keys["global_agent"]
	chain := awid.ReceivedIDChain{"v": 1, "type": "aweb.id-chain", "certificates": []any{v.Certificates["alice"].Signed, v.Certificates["global-agent"].Signed}}
	evidenceOf := func(name string) *awid.IDChainEvidence {
		status := v.Statuses[name]
		epochs := status["namespace"].(map[string]any)["epochs"].([]any)
		age := float64(0)
		return &awid.IDChainEvidence{Status: status, AgeSeconds: &age,
			NamespaceAuthority: map[string]any{"domain": "example.com", "dns_name": "_awid.example.com", "inherited": false, "controller_key": epochs[len(epochs)-1].(map[string]any)["did_key"]}}
	}
	for _, tc := range []struct {
		name, domain, status string
		chain                awid.ReceivedIDChain
		outcome, reason      string
	}{
		{"enrolled", "example.com", "normal", chain, "nearest_human", "verified"},
		{"another domain", "other.example.com", "normal", chain, "unknown", "domain_mismatch"},
		{"unknown enrollment", "", "normal", chain, "unavailable", "evidence_unavailable"},
		{"omitted chain answers its registration", "example.com", "normal", nil, "nearest_human", "verified"},
		{"omitted chain does not bypass a revocation", "example.com", "alice-revoked-now", nil, "unknown", "revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			out, err := executeWhoReceived(t.Context(), awid.InboxMessage{FromDID: key.DIDKey, FromStableID: key.DIDAW, IDChain: tc.chain, VerificationStatus: awid.Verified}, idexchange.WhoOptions{
				Status: fixedStatus{evidenceOf(tc.status)}, TXTResolver: staticTXTResolver{},
				ReceivedEnrollment: func(_ context.Context, id, didKey string) awid.IDTreeEnrollmentResult {
					calls++
					if id != key.DIDAW || didKey != key.DIDKey {
						t.Fatal("enrollment was not bound to the authenticated subject")
					}
					if tc.domain == "" {
						return awid.IDTreeEnrollmentResult{State: "unknown"}
					}
					return awid.IDTreeEnrollmentResult{State: "enrolled", Domain: &tc.domain}
				},
			})
			if err != nil || calls != 1 {
				t.Fatalf("out %+v err=%v enrollment calls=%d", out, err, calls)
			}
			if out.Outcome != tc.outcome || out.Reason != tc.reason {
				t.Fatalf("out %+v, want %s/%s", out, tc.outcome, tc.reason)
			}
			if tc.reason == "domain_mismatch" && (out.IdentityValid == nil || *out.IdentityValid || out.HumanID != nil || out.Kind != nil || len(out.Chain) != 0) {
				t.Fatalf("cross-domain presentation established authority: %+v", out)
			}
			if tc.reason == "verified" && (out.HumanID == nil || *out.HumanID != v.Keys["alice"].DIDAW) {
				t.Fatalf("wrong human: %+v", out)
			}
			if tc.reason == "revoked" && (out.HumanID != nil || len(out.Chain) != 0 || (out.IdentityValid != nil && *out.IdentityValid)) {
				t.Fatalf("a revoked registration established authority: %+v", out)
			}
		})
	}
}
