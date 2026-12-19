package registryoperations

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

type records map[string][]string

func (r records) LookupTXT(_ context.Context, name string) ([]string, error) { return r[name], nil }

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// This exercises the actual old and standing producers against exact
// controller-envelope verification. It is a wire component control, not a
// substitute for AWID/PG or the installed founder journey.
func TestStandingCreateNamesTheKeyAndLegacyKeepsItsProfile(t *testing.T) {
	const origin = "https://registry.acme.example"
	pub, controller, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(controller)
	teamPub, teamSecret, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clear(teamSecret)
	teamKey := awid.ComputeDIDKey(teamPub)
	dns := records{"_awid.acme.example": {"awid=v1; controller=" + awid.ComputeDIDKey(pub) + "; registry=" + origin + ";"}}
	calls := 0
	current := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if r.Method != "POST" || r.URL.Path != "/v1/namespaces/acme.example/teams" || body["name"] != "admin" || body["team_did_key"] != teamKey {
			t.Errorf("crossed request: %s %s %+v", r.Method, r.URL, body)
		}
		expected, err := awid.ControllerRequestPayload(origin, r.Method, r.URL.EscapedPath(), raw, r.Header.Get(awid.HeaderRequestTimestamp), "acme.example", "create_team", map[string]any{"name": "admin", "team_did_key": teamKey})
		if err != nil {
			t.Fatal(err)
		}
		supplied, err := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
		if err != nil {
			t.Fatal(err)
		}
		status := 200
		answer := `{"team_id":"admin:acme.example","name":"admin","domain":"acme.example"}`
		if !bytes.Equal(supplied, expected) {
			status = 401
			answer = `{"detail":"AWID controller envelope does not match request"}`
		} else {
			// Verify the actual namespace-controller signature, not only its claims.
			var did, signature string
			_, err := fmt.Sscanf(r.Header.Get("Authorization"), "DIDKey %s %s", &did, &signature)
			if err != nil {
				t.Fatal(err)
			}
			if did != awid.ComputeDIDKey(pub) {
				t.Fatal("signature names another controller")
			}
			sig, err := base64.RawStdEncoding.DecodeString(signature)
			if err != nil {
				t.Fatal(err)
			}
			if err := awid.VerifyControllerRequestSignature(did, sig, expected); err != nil {
				t.Fatal(err)
			}
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewBufferString(answer))}, nil
	})}
	before := http.DefaultClient
	http.DefaultClient = current
	defer func() { http.DefaultClient = before }()
	legacy := awid.NewAWIDRegistryClient(current, dns)
	if err := legacy.TrustRegistryOrigin(origin); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.CreateTeam(t.Context(), origin, "acme.example", "admin", "Admins", teamKey, controller); err == nil {
		t.Fatal("legacy name-only claims unexpectedly passed the standing verifier")
	}
	team, err := CreateTeam(t.Context(), dns, origin, "acme.example", "admin", "Admins", teamKey, controller)
	if err != nil || team.TeamID != "admin:acme.example" {
		t.Fatalf("standing key-act neighbour: %+v %v", team, err)
	}
	if calls != 2 {
		t.Fatalf("unexpected attempts: %d", calls)
	}
}
