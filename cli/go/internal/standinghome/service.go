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
	// Team is the team the binding was checked for. RecordedIdentityRegistry
	// and RecordedTeamRegistry are identity.yaml's and that team membership's
	// registry_url as recorded ("" when none is): spellings that passed
	// canonicalization, so they carry no credentials, but they may differ
	// from Registry by case or a trailing dot. Equivalence is
	// awid.SameRegistryOrigin; a caller that hands the binding on passes
	// these exact values, so a change to the files can be detected, rather
	// than reading the files again. The stored aweb_url and the membership's
	// service are Base exactly.
	Team                     string
	RecordedIdentityRegistry string
	RecordedTeamRegistry     string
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

	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return Service{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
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
			return Service{}, fmt.Errorf("the registry of %s is not a registry origin: %w", filepath.ToSlash(home.Root), err)
		}
		if registry == "" {
			registry = origin
		} else if !awid.SameRegistryOrigin(registry, origin) {
			return Service{}, fmt.Errorf("the registry of %s is crossed: team %s names %s, not %s", filepath.ToSlash(home.Root), team, origin, registry)
		}
	}
	if registry == "" {
		return Service{}, fmt.Errorf("%s records no registry for its identity or team %s", filepath.ToSlash(home.Root), team)
	}
	if registrysel.Frozen(registry) {
		return Service{}, fmt.Errorf("%s is pinned to the frozen registry %s, which a standing identity never uses", filepath.ToSlash(home.Root), registry)
	}
	return Service{Base: base, Audience: audience, Registry: registry,
		Team: team, RecordedIdentityRegistry: identity.RegistryURL, RecordedTeamRegistry: selected.RegistryURL}, nil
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
