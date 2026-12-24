package standinghome

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// recordService sets the service signedHome's one membership records.
func recordService(t *testing.T, home Home, service string) {
	t.Helper()
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership(pilotTeam).AwebURL = service
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
		t.Fatal(err)
	}
}

// A membership that records no service, as id team fetch-cert records a team
// with no coordination server, is read for an app call without one, whether
// workspace.yaml binds another service or the home has none; every other
// reading refuses it as before (aweb-aeiz item 7).
func TestLoadSignedMemberReadsAMembershipWithNoService(t *testing.T) {
	for _, c := range []struct {
		name    string
		prepare func(t *testing.T, home Home)
		refusal string
		// stored is the standing store's refusal once a service is bound.
		stored string
	}{
		{"workspace.yaml binds another service", func(*testing.T, Home) {}, "records another service than workspace.yaml, or none", "changed while acquiring standing"},
		{"no workspace.yaml", func(t *testing.T, home Home) {
			if err := os.Remove(filepath.Join(home.Root, "workspace.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "read the service binding of", "read the service binding of"},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, key := signedHome(t, pilotTeam)
			recordService(t, home, "")
			c.prepare(t, home)
			if _, err := LoadSignedService(home, pilotTeam); err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Fatalf("LoadSignedService: %v, want %q", err, c.refusal)
			}
			if _, err := LoadService(home, pilotTeam); err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Fatalf("LoadService: %v, want %q", err, c.refusal)
			}
			signed, err := LoadSignedMember(home, pilotTeam)
			if err != nil {
				t.Fatalf("LoadSignedMember: %v", err)
			}
			if signed.Base != "" || signed.Audience != "" || signed.Workspace != nil || signed.Team != pilotTeam ||
				signed.Certificate == nil || signed.Certificate.Team != pilotTeam || !signed.SigningKey.Equal(key) ||
				signed.Membership.TeamID != pilotTeam || signed.Registry == "" {
				t.Fatalf("reading without a service %+v", signed)
			}

			// A service bound after that reading is a change: the standing
			// store refuses to record against it, as changed, or, with no
			// workspace.yaml, as a membership whose service has no binding.
			recordService(t, home, pilotBase)
			err = StoreMemberStanding(home, signed, &awid.CachedMemberStanding{Statement: "{}", RegistryKey: "did:key:z6Mkunused"})
			if err == nil || !strings.Contains(err.Error(), c.stored) {
				t.Fatalf("store against a reading without the service bound since: %v", err)
			}
		})
	}
}

// A membership that records its service is read for an app call exactly as
// LoadSignedService reads it.
func TestLoadSignedMemberReadsAServedMembershipAsLoadSignedService(t *testing.T) {
	home, _ := signedHome(t, pilotTeam)
	want, err := LoadSignedService(home, pilotTeam)
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadSignedMember(home, pilotTeam)
	if err != nil {
		t.Fatal(err)
	}
	if got.Service != want.Service || got.Base != pilotBase || got.Workspace == nil || got.Credentials != want.Credentials ||
		got.Certificate.CertificateID != want.Certificate.CertificateID {
		t.Fatalf("LoadSignedMember %+v, LoadSignedService %+v", got.Service, want.Service)
	}
}
