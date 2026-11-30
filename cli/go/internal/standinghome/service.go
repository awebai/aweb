package standinghome

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/registrysel"
)

// Service is where a standing home's signed requests go: the exact API base
// its workspace binding names, mount included, that base's origin as the v2
// audience, and the registry the home is pinned to.
type Service struct {
	Base     string
	Audience string
	Registry string
}

// LoadService reads a standing home's service binding from aw's own files,
// as aw writes them on connect: workspace.yaml's aweb_url, identity.yaml's
// registry_url and the registry and service each teams.yaml membership
// records. Every request a standing identity signs goes to this binding, and
// nothing else selects it: an inherited AWEB_URL or AWID_REGISTRY_URL, a
// response or an address domain never replaces it (docs/design/aweb-cli.md
// section 1.2 and section 3.1's workspace.yaml row). It refuses, before any
// request, a home that is not a resolved standing home, a missing or
// non-canonical base, a membership that names another service or registry,
// no registry at all, and the frozen registry.
func LoadService(home Home) (Service, error) {
	if home.State != StateStanding {
		return Service{}, fmt.Errorf("no standing identity at %s", filepath.ToSlash(home.Root))
	}
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(filepath.Join(home.Root, "workspace.yaml"))
	if err != nil {
		return Service{}, fmt.Errorf("read the service binding of %s: %w", filepath.ToSlash(home.Root), err)
	}
	base, audience, err := awid.CanonicalTeamServerURL(workspace.AwebURL)
	if err != nil {
		return Service{}, fmt.Errorf("the service binding of %s: workspace.yaml aweb_url %q: %w", filepath.ToSlash(home.Root), workspace.AwebURL, err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return Service{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	registry := strings.TrimSpace(identity.RegistryURL)
	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return Service{}, fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	for _, membership := range teams.Memberships {
		if service := strings.TrimSpace(membership.AwebURL); service != "" && service != base {
			return Service{}, fmt.Errorf("the service binding of %s is crossed: team %s names the service %s, not %s", filepath.ToSlash(home.Root), membership.TeamID, service, base)
		}
		teamRegistry := strings.TrimSpace(membership.RegistryURL)
		if teamRegistry == "" {
			continue
		}
		if registry == "" {
			registry = teamRegistry
		} else if !awid.SameRegistryOrigin(registry, teamRegistry) {
			return Service{}, fmt.Errorf("the registry of %s is crossed: team %s names %s, not %s", filepath.ToSlash(home.Root), membership.TeamID, teamRegistry, registry)
		}
	}
	if registry == "" {
		return Service{}, fmt.Errorf("%s records no registry for its identity or teams", filepath.ToSlash(home.Root))
	}
	if registrysel.Frozen(registry) {
		return Service{}, fmt.Errorf("%s is pinned to the frozen registry %s, which a standing identity never uses", filepath.ToSlash(home.Root), registry)
	}
	return Service{Base: base, Audience: audience, Registry: registry}, nil
}
