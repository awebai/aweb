package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/internal/githome"
)

// organizationKeysGuide is the guide's section on what then helps
// (docs/own-domain-install.md).
const organizationKeysGuide = "If Git has your organization's keys"

var releasedVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// guideLink is the guide file of this client's own release, at anchor, and
// empty for a build that has none.
func guideLink(file, anchor string) string {
	if !releasedVersion.MatchString(version) {
		return ""
	}
	return "https://github.com/awebai/aweb/blob/aweb-v" + version + "/docs/" + file + "#" + anchor
}

// organizationKeysTracked is what the person has to know when Git has the keys
// of organization, in the founding's folder that an earlier version kept in the
// organization's directory dir; empty when it has none. An agent may read it
// too, so it names no command.
func organizationKeysTracked(dir, organization string) string {
	if filepath.Base(organization) != organization {
		return ""
	}
	folder := filepath.Join(".aweb-founder", organization)
	if info, err := os.Stat(filepath.Join(dir, folder)); err != nil || !info.IsDir() {
		return ""
	}
	tracked, err := githome.Tracked(filepath.Join(dir, folder))
	if err != nil || len(tracked) == 0 {
		return ""
	}
	named := []string{}
	for _, path := range tracked[:min(3, len(tracked))] {
		named = append(named, filepath.ToSlash(filepath.Join(folder, path)))
	}
	if more := len(tracked) - len(named); more > 0 {
		named = append(named, fmt.Sprintf("and %d more", more))
	}
	then := `Then, what else to do is in the guide "Your own domain, on aweb's servers", under "` + organizationKeysGuide + `".`
	if link := guideLink("own-domain-install.md", "if-git-has-your-organizations-keys"); link != "" {
		then = "Then, what else to do: " + link
	}
	return fmt.Sprintf("Git has the keys of your organization %s: %s. Whoever has this repository, or a copy of it, controls your organization. aweb can't replace these keys yet. First take the repository away from everybody who isn't you. %s", organization, strings.Join(named, ", "), then)
}

// sayOrganizationKeysTracked says it on out for the organization's directory
// that the working directory is in. It stops nothing.
func sayOrganizationKeysTracked(out io.Writer) {
	here, err := os.Getwd()
	if err != nil {
		return
	}
	dir, in := organizationDirectoryOf(here)
	if !in {
		return
	}
	if organization, err := organizationIn(dir); err == nil {
		if said := organizationKeysTracked(dir, organization); said != "" {
			fmt.Fprintln(out, said)
		}
	}
}
