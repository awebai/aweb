package foundercli

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/founderauth"
)

// DirectoryCommand gives the organization name, which the person has
// already, its directory on this computer. A name is lowercase letters,
// digits and hyphens, so nothing in it is the shell's.
func DirectoryCommand(name string) string {
	return "mkdir -p ~/" + name + " && cd ~/" + name + " && aweb org create " + name
}

// DirectoryStep says what DirectoryCommand is for.
func DirectoryStep(name string) string { return "To use " + name + " on this computer, run" }

// nextDirectoryStep says what the commands of nextDirectories are for.
func nextDirectoryStep(commands string) string {
	if strings.Contains(commands, "\n") {
		return "Next, to use one of your organizations on this computer, run its line"
	}
	return "Next, to use your organization on this computer, run"
}

// nextDirectories is DirectoryCommand for each organization of p's person
// that has no directory here, one a line. A list that cannot be read takes
// nothing from the sign-in, which is done: aweb status says it.
func nextDirectories(ctx context.Context, p *founderauth.Profile) string {
	organizations, err := p.Organisations(ctx)
	if err != nil {
		return ""
	}
	names, err := p.Undirected(organizations)
	if err != nil {
		return ""
	}
	for i, name := range names {
		names[i] = DirectoryCommand(name)
	}
	return strings.Join(names, "\n")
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
