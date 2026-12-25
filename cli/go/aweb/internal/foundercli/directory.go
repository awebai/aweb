package foundercli

import (
	"context"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/founderauth"
)

// DirectoryCommand gives o, an organization that the person is in already,
// its directory on this computer. A name is lowercase letters, digits and
// hyphens, so nothing in it is the shell's.
func DirectoryCommand(o founderauth.Organisation) string {
	return "mkdir -p ~/" + o.Name + " && cd ~/" + o.Name + " && aweb org create " + o.Name
}

// DirectoryStep says what DirectoryCommand is for.
func DirectoryStep(o founderauth.Organisation) string {
	return "To use " + o.Domain + " on this computer"
}

// undirected is the organizations of p's person that have no directory
// here. A list that cannot be read takes nothing from the sign-in, which is
// done: aweb status says it.
func undirected(ctx context.Context, p *founderauth.Profile) []founderauth.Organisation {
	organizations, err := p.Organisations(ctx)
	if err != nil {
		return nil
	}
	without, err := p.Undirected(organizations)
	if err != nil {
		return nil
	}
	return without
}

// underHome is path as a person writes it: from ~ when it is in their home.
func underHome(path string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if real, err := filepath.EvalSymlinks(home); err == nil {
		if under, err := filepath.Rel(real, path); err == nil && filepath.IsLocal(under) && under != "." {
			return "~/" + under
		}
	}
	if under, err := filepath.Rel(home, path); err == nil && filepath.IsLocal(under) && under != "." {
		return "~/" + under
	}
	return path
}
