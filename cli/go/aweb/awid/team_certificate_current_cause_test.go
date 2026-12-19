package awid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An unregistered certificate keeps why: the registry's own 404, which a
// caller can tell from a registry naming another team without reading the
// message, while the message stays what it was.
func TestCurrentTeamCertificateUnregisteredKeepsItsCause(t *testing.T) {
	_, teamKey, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	memberKey, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SignTeamCertificate(teamKey, TeamCertificateFields{
		Team: "backend:acme.com", MemberDIDKey: ComputeDIDKey(memberKey), Alias: "member", IdentityScope: IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, answer http.HandlerFunc) (error, string) {
		t.Helper()
		registry := httptest.NewServer(answer)
		t.Cleanup(registry.Close)
		client := NewAWIDRegistryClient(registry.Client(), nil)
		if err := client.TrustRegistryOrigin(registry.URL); err != nil {
			t.Fatal(err)
		}
		err := client.CheckCurrentTeamCertificate(context.Background(), CurrentTeamCertificateCheck{RegistryURL: registry.URL, Certificate: cert})
		var refusal *CurrentTeamCertificateError
		if !errors.As(err, &refusal) || refusal.Code != CurrentCertificateUnregistered {
			t.Fatalf("got %v, want %s", err, CurrentCertificateUnregistered)
		}
		return err, registry.URL
	}

	t.Run("the registry's 404", func(t *testing.T) {
		err, url := check(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
		var registryErr *RegistryError
		if !errors.As(err, &registryErr) || registryErr.StatusCode != http.StatusNotFound {
			t.Fatalf("%v does not keep the registry's 404", err)
		}
		want := fmt.Sprintf("the registry at %s holds no certificate %s of %s; ask the team's owner to register its current certificate", url, cert.CertificateID, cert.Team)
		if err.Error() != want {
			t.Fatalf("message %q, want %q", err.Error(), want)
		}
	})

	t.Run("a registry naming another team", func(t *testing.T) {
		err, _ := check(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"team_id": "other:acme.com", "team_did_key": cert.TeamDIDKey, "status": "active", "revoked_at": nil})
		})
		var registryErr *RegistryError
		if errors.As(err, &registryErr) {
			t.Fatalf("%v names a registry error for a positive answer", err)
		}
	})
}
