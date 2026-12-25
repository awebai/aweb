package awid

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func initialRecord(domain, registry string) map[string]any {
	return map[string]any{"v": 1, "domain": domain, "issuer": registry, "definition_commit": nil, "every_agent_answers_to_a_person": true, "admin_team_id": "admin:" + domain, "teams": []any{map[string]any{"team_id": "admin:" + domain, "machine_ids": []any{}, "permanent_agents": []any{}, "operations": []any{}}}}
}
func TestOrganisationRecordSignatureAndClosedShape(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	controller := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	record := initialRecord("acme.example", "https://registry.example")
	signed, err := SignOrganisationRecord(record, "acme.example", "https://registry.example", key)
	if err != nil {
		t.Fatal(err)
	}
	// Literal bytes are the Python contract's sorted JSON, not a second call to
	// the Go serializer being tested.
	want := `aweb.organisation-record/1` + "\n" + `{"admin_team_id":"admin:acme.example","definition_commit":null,"domain":"acme.example","every_agent_answers_to_a_person":true,"issuer":"https://registry.example","teams":[{"machine_ids":[],"operations":[],"permanent_agents":[],"team_id":"admin:acme.example"}],"v":1}`
	sig, _ := base64.RawURLEncoding.DecodeString(signed["signature"].(string))
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(want), sig) {
		t.Fatal("signature differs from the existing Python wire profile")
	}
	if err := VerifyOrganisationRecord(signed, "acme.example", "https://registry.example", controller); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, registry, controller string }{{"other.example", "https://registry.example", controller}, {"acme.example", "https://other.example", controller}, {"acme.example", "https://registry.example", ComputeDIDKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))}} {
		if VerifyOrganisationRecord(signed, tc.domain, tc.registry, tc.controller) == nil {
			t.Fatal("crossed authority accepted")
		}
	}
	record["admitted_people"] = []any{}
	if VerifyOrganisationRecord(signed, "acme.example", "https://registry.example", controller) == nil {
		t.Fatal("membership fields accepted")
	}
	delete(record, "admitted_people")
	record["every_agent_answers_to_a_person"] = false
	if VerifyOrganisationRecord(signed, "acme.example", "https://registry.example", controller) == nil {
		t.Fatal("changed record accepted")
	}
	for _, raw := range []string{`{"record":{},"record":{},"signature":"x"}`, `{} {}`, `null`} {
		if _, err := DecodeOrganisationRecord([]byte(raw)); err == nil {
			t.Fatalf("malformed JSON accepted: %s", raw)
		}
	}
}
func TestOrganisationRecordCreateOnlyCoveringRequest(t *testing.T) {
	_, key, _ := GenerateKeypair()
	domain := "acme.example"
	var signed map[string]any
	requests := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "PATCH" || r.URL.Path != "/v1/namespaces/"+domain {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		json.Unmarshal(raw, &body)
		if body["organisation_record_create_only"] != true {
			t.Error("missing atomic create-only flag")
		}
		payloadBytes, e := base64.RawURLEncoding.DecodeString(r.Header.Get("X-AWEB-Signed-Payload"))
		if e != nil {
			t.Error(e)
		}
		var payload map[string]any
		json.Unmarshal(payloadBytes, &payload)
		sum := sha256.Sum256(raw)
		if payload["body_sha256"] != hex.EncodeToString(sum[:]) || payload["method"] != "PATCH" || payload["path"] != r.URL.Path {
			t.Errorf("covering proof: %s", payloadBytes)
		}
		json.NewEncoder(w).Encode(map[string]any{"domain": domain, "organisation_record": signed})
	}))
	defer peer.Close()
	signed, _ = SignOrganisationRecord(initialRecord(domain, peer.URL), domain, peer.URL, key)
	client := NewAWIDRegistryClient(peer.Client(), nil)
	if err := client.TrustRegistryOrigin(peer.URL); err != nil {
		t.Fatal(err)
	}
	out, err := client.CreateOrganisationRecordAt(context.Background(), peer.URL, domain, signed, key)
	if err != nil || out.Domain != domain || !strings.Contains(string(out.OrganisationRecord), "signature") {
		t.Fatalf("create: %+v %v", out, err)
	}
	if requests != 1 {
		t.Fatalf("unexpected retries: %d", requests)
	}
}

func TestOrganisationTeamHoldingIsTheNamedTeamElseTheAdminTeam(t *testing.T) {
	record := initialRecord("acme.example", "https://registry.example")
	record["teams"] = append(record["teams"].([]any), map[string]any{"team_id": "main:acme.example", "machine_ids": []any{}, "permanent_agents": []any{}, "operations": []any{"people.issue"}})
	if got := OrganisationTeamHolding(record, "people.issue"); got != "main:acme.example" {
		t.Fatalf("people.issue is held by %q", got)
	}
	if got := OrganisationTeamHolding(record, "teams.create"); got != "admin:acme.example" {
		t.Fatalf("an operation no team lists is held by %q, not the admin team", got)
	}
}
