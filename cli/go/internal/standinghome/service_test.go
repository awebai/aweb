package standinghome

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
)

const (
	pilotBase     = "https://pilot.example/api"
	pilotRegistry = "https://api.awdid.org"
	pilotTeam     = "backend:awebai.org"
)

// boundHome writes a standing home the way aw writes a connected one:
// identity.yaml with its registry, teams.yaml with one membership, and
// workspace.yaml naming the service.
func boundHome(t *testing.T, base, identityRegistry, teamService, teamRegistry string) Home {
	t.Helper()
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(root, "identity.yaml"), &awconfig.WorktreeIdentity{
		DID: "did:key:z6MkexampleKey", Custody: awid.CustodySelf, IdentityScope: string(awid.IdentityModeLocal), RegistryURL: identityRegistry,
		CreatedAt: "2026-11-30T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	certPath := awconfig.TeamCertificateRelativePath(pilotTeam)
	if err := awconfig.SaveTeamStateToIdentityHome(root, &awconfig.TeamState{
		ActiveTeam: pilotTeam,
		Memberships: []awconfig.TeamMembership{{
			TeamID: pilotTeam, Alias: "seat", CertPath: certPath, RegistryURL: teamRegistry, AwebURL: teamService,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeWorkspaceTo(filepath.Join(root, "workspace.yaml"), &awconfig.WorktreeWorkspace{
		AwebURL:     base,
		Memberships: []awconfig.WorktreeMembership{{TeamID: pilotTeam, Alias: "seat", CertPath: certPath}},
	}); err != nil {
		t.Fatal(err)
	}
	home, err := Resolve(canonicalTempDir(t), ptr(root))
	if err != nil {
		t.Fatalf("the bound home does not resolve: %v", err)
	}
	return home
}

// The reader returns workspace.yaml's exact base, mount included, its origin
// as the v2 audience, and the home's pinned registry.
func TestLoadServiceReturnsTheBoundBaseAndRegistry(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	service, err := LoadService(home)
	if err != nil {
		t.Fatal(err)
	}
	want := Service{Base: pilotBase, Audience: "https://pilot.example", Registry: pilotRegistry}
	if service != want {
		t.Fatalf("service %+v, want %+v", service, want)
	}
}

// An inherited AWEB_URL or AWID_REGISTRY_URL never replaces the home's own
// binding.
func TestLoadServiceIgnoresInheritedLocators(t *testing.T) {
	t.Setenv("AWEB_URL", "https://frozen.example")
	t.Setenv("AWID_REGISTRY_URL", "https://other-registry.example")
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	service, err := LoadService(home)
	if err != nil || service.Base != pilotBase || service.Registry != pilotRegistry {
		t.Fatalf("service %+v, %v", service, err)
	}
}

// A binding that is missing, not canonical, crossed with the team's own
// record, unpinned or pinned to the frozen registry is refused.
func TestLoadServiceRefusesAnUnverifiedBinding(t *testing.T) {
	cases := map[string]struct{ base, identityRegistry, teamService, teamRegistry, want string }{
		"non-canonical base":   {"https://Pilot.Example/api/", pilotRegistry, "", pilotRegistry, "aweb_url"},
		"team names another":   {pilotBase, pilotRegistry, "https://other.example/api", pilotRegistry, "team"},
		"no registry":          {pilotBase, "", pilotBase, "", "registry"},
		"crossed registry":     {pilotBase, pilotRegistry, pilotBase, "https://other-registry.example", "registry"},
		"frozen registry":      {pilotBase, awid.DefaultAWIDRegistryURL, pilotBase, awid.DefaultAWIDRegistryURL, "frozen"},
		"frozen team registry": {pilotBase, "", pilotBase, awid.DefaultAWIDRegistryURL, "frozen"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			home := boundHome(t, c.base, c.identityRegistry, c.teamService, c.teamRegistry)
			service, err := LoadService(home)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %+v, %v; want a refusal naming %q", service, err, c.want)
			}
		})
	}
}

// A home that is not a resolved standing home, or one with no workspace
// binding, is refused before any of its files is trusted.
func TestLoadServiceNeedsAStandingHomeWithABinding(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	unresolved := home
	unresolved.State = StateFresh
	if _, err := LoadService(unresolved); err == nil {
		t.Fatal("read a service from a home the resolver did not classify as standing")
	}
	if err := os.Remove(filepath.Join(home.Root, "workspace.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home); err == nil {
		t.Fatal("read a service from a home with no workspace.yaml")
	}
}

// A workspace.yaml whose service line was removed is refused, not read as no
// binding.
func TestLoadServiceRefusesAWorkspaceWithNoService(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	path := filepath.Join(home.Root, "workspace.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	kept := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "aweb_url:") {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home); err == nil {
		t.Fatal("read a service from a workspace.yaml with no aweb_url")
	}
}
