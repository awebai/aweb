package standinghome

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/registrysel"
	"gopkg.in/yaml.v3"
)

const maxWorkspaceBytes = 64 * 1024

// Service is where a standing home's signed requests go: the exact API base
// its workspace binding names, mount included, that base's origin as the v2
// audience, and the registry the home is pinned to.
type Service struct {
	Base     string
	Audience string
	Registry string
}

// LoadService reads, for a request of team (the active team when empty), a
// standing home's service binding from aw's own files, as aw writes them on
// connect: workspace.yaml's aweb_url, identity.yaml's registry_url, and the
// service and registry the team's teams.yaml membership records. Every request
// a standing identity signs goes to this binding, and nothing else selects it:
// an inherited AWEB_URL or AWID_REGISTRY_URL, a response or an address domain
// never replaces it (docs/design/aweb-cli.md section 1.2 and section 3.1's
// workspace.yaml row). It refuses, before any request:
//   - a home that is not a resolved standing home;
//   - a stored aweb_url that is not exactly a canonical base;
//   - a team the home is not in, or whose membership records no service or
//     another one;
//   - a registry value that is not a canonical registry origin;
//   - registries that disagree, no registry, or the frozen registry.
func LoadService(home Home, team string) (Service, error) {
	if home.State != StateStanding {
		return Service{}, fmt.Errorf("no standing identity at %s", filepath.ToSlash(home.Root))
	}
	// An update of the binding that has not completed is never read as a
	// binding: the connect that began it completes it (awconfig.UpdateCredentials).
	credentials, err := awconfig.ReadCredentialState(home.Root)
	if err != nil {
		return Service{}, fmt.Errorf("read the credential state of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if credentials.Marker != nil && !credentials.Committed() {
		return Service{}, fmt.Errorf("the service binding of %s is mid-update: an interrupted update has not completed; run the same command again to complete it", filepath.ToSlash(home.Root))
	}
	workspacePath := filepath.Join(home.Root, "workspace.yaml")
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(workspacePath)
	if err != nil {
		return Service{}, fmt.Errorf("read the service binding of %s: %w", filepath.ToSlash(home.Root), err)
	}
	stored, err := storedAwebURL(workspacePath)
	if err != nil {
		return Service{}, err
	}
	// Refusals name the field, never the refused value, which may carry
	// credentials.
	base, audience, err := awid.CanonicalTeamServerURL(stored)
	if err != nil {
		return Service{}, fmt.Errorf("the service binding of %s: workspace.yaml aweb_url is not a canonical base: %w", filepath.ToSlash(home.Root), err)
	}
	if stored != workspace.AwebURL {
		return Service{}, fmt.Errorf("the service binding of %s: workspace.yaml aweb_url is not stored exactly as its canonical base", filepath.ToSlash(home.Root))
	}

	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return Service{}, fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if team = strings.TrimSpace(team); team == "" {
		team = strings.TrimSpace(teams.ActiveTeam)
	}
	var selected *awconfig.TeamMembership
	for i := range teams.Memberships {
		if teams.Memberships[i].TeamID == team {
			selected = &teams.Memberships[i]
		}
	}
	if team == "" || selected == nil {
		return Service{}, fmt.Errorf("%s is not a member of team %q", filepath.ToSlash(home.Root), team)
	}
	if selected.AwebURL != base {
		return Service{}, fmt.Errorf("the service binding of %s: team %s records another service than workspace.yaml, or none", filepath.ToSlash(home.Root), team)
	}

	registry, err := TeamRegistry(home, team)
	if err != nil {
		return Service{}, err
	}
	return Service{Base: base, Audience: audience, Registry: registry}, nil
}

// TeamRegistry is the registry a standing home's requests for team (the
// active team when empty) are checked against: identity.yaml's registry_url
// when set, else the team's teams.yaml membership's. Each value must be a
// canonical registry origin, the two must agree when both are set, and the
// result is neither the frozen registry nor none. Refusals name the field,
// never a value that may carry credentials. The service binding's reader
// (LoadService) and the command that writes it (workspace connect) both use
// this one rule.
func TeamRegistry(home Home, team string) (string, error) {
	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return "", fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if team = strings.TrimSpace(team); team == "" {
		team = strings.TrimSpace(teams.ActiveTeam)
	}
	var selected *awconfig.TeamMembership
	for i := range teams.Memberships {
		if teams.Memberships[i].TeamID == team {
			selected = &teams.Memberships[i]
		}
	}
	if team == "" || selected == nil {
		return "", fmt.Errorf("%s is not a member of team %q", filepath.ToSlash(home.Root), team)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return "", fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	registry := ""
	for _, raw := range []string{identity.RegistryURL, selected.RegistryURL} {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		origin, err := awid.CanonicalRegistryServerOrigin(raw)
		if err != nil {
			// The registry parser's own error names no credentials, path or
			// query.
			return "", fmt.Errorf("the registry of %s is not a registry origin: %w", filepath.ToSlash(home.Root), err)
		}
		if registry == "" {
			registry = origin
		} else if !awid.SameRegistryOrigin(registry, origin) {
			return "", fmt.Errorf("the registry of %s is crossed: team %s names %s, not %s", filepath.ToSlash(home.Root), team, origin, registry)
		}
	}
	if registry == "" {
		return "", fmt.Errorf("%s records no registry for its identity or team %s", filepath.ToSlash(home.Root), team)
	}
	if registrysel.Frozen(registry) {
		return "", fmt.Errorf("%s is pinned to the frozen registry %s, which a standing identity never uses", filepath.ToSlash(home.Root), registry)
	}
	return registry, nil
}

// storedAwebURL reads workspace.yaml's aweb_url scalar as stored, through the
// record reader, before any normalization could change it.
func storedAwebURL(path string) (string, error) {
	data, err := readRecord(path, maxWorkspaceBytes)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", filepath.ToSlash(path), err)
	}
	var raw struct {
		AwebURL string `yaml:"aweb_url"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return "", fmt.Errorf("read %s: %w", filepath.ToSlash(path), err)
	}
	return raw.AwebURL, nil
}
