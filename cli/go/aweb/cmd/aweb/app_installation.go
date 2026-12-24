package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The resident's consent is to one team's exact installation. These are aw's
// installation checks (cli/go/cmd/aw/app_installation_approval.go:21-180): the
// refusal that names the recovery, the live read of the team's current
// installation, and the list's read-back of approval against installation.

// installationRecovery re-approves the app for the team's current
// installation (aw: app_installation_approval.go:25-27).
func installationRecovery(origin, home, teamID string) []string {
	return []string{"aweb", "--identity-home", home, "--team", teamID, "plugin", "install", origin}
}

// installationApprovalError is aw's (app_installation_approval.go:29-34) as a
// typed refusal, with recovery commands in aweb's own spelling.
func installationApprovalError(code, origin, home, teamID string) error {
	return refuse(code, "%s: The team's installation approval is missing, inactive or changed. Re-approve with %s, then mint a new grant with %s and restart the worker using that new grant seat.",
		code,
		shellCommand(installationRecovery(origin, home, teamID)...),
		shellCommand(grantRefreshCommand(home, teamID)...))
}

// pluginListItem and pluginListOutput are aw's (cli/go/cmd/aw/plugin.go:85-98)
// for manifest apps, the only kind aweb installs.
type pluginListItem struct {
	ApprovalStatus  string   `json:"approval_status,omitempty"`
	ApprovalCode    string   `json:"approval_code,omitempty"`
	RecoveryCommand []string `json:"recovery_command,omitempty"`
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	// Origin is the team's installation's, for an app the team has.
	Origin string `json:"origin,omitempty"`
	// Path and what follows are the home's own copy, when it has one.
	Path            string            `json:"path,omitempty"`
	ManifestPath    string            `json:"manifest_path,omitempty"`
	Provenance      *pluginProvenance `json:"provenance,omitempty"`
	IdentityInstall *identityInstall  `json:"identity_install,omitempty"`
}

type pluginListOutput struct {
	Plugins []pluginListItem `json:"plugins"`
	// TeamUnread is why the team's installations could not be read, so that
	// the list may lack some of them.
	TeamUnread string `json:"team_unread,omitempty"`
}

func newPluginListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the team's apps and whether each is approved here for the grants this home mints",
		Args:  cobra.NoArgs,
		RunE:  runPluginList,
	}
}

// runPluginList lists the apps of the home's team: the selected team's
// installations, each with this resident's approval of it, which a grant
// needs and a call does not, and the apps this home holds a copy of and the
// team does not have, which it calls only for this identity or for a team
// with no server (appOfHome). A grant seat holds no catalog, so it lists
// nothing.
func runPluginList(cmd *cobra.Command, _ []string) error {
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	plugins, err := installedPlugins(home.Root)
	if err != nil {
		return err
	}
	catalog, err := loadAppApprovals(home.Root)
	if err != nil {
		return err
	}
	out := pluginListOutput{}
	team := ""
	var installed map[string]grantapps.Installation
	// A home in no team, or in one with no server, has no installations.
	if member, err := standinghome.LoadSignedMember(home, selectedTeam(cmd)); err == nil && member.Service.Base != "" {
		team = member.Service.Team
		client, _, err := signedTeamClient(cmd.Context(), home, team, nil)
		if err == nil {
			installed, err = grantapps.ActiveInstallations(cmd.Context(), client, team)
		}
		if err != nil {
			out.TeamUnread = err.Error()
		}
	}
	for name := range installed {
		if !slices.ContainsFunc(plugins, func(p pluginListItem) bool { return p.Name == name }) {
			plugins = append(plugins, pluginListItem{Name: name, Kind: "manifest"})
		}
	}
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].Name < plugins[j].Name })
	annotateInstallationApprovals(installed, out.TeamUnread != "", team, home.Root, catalog, plugins)
	out.Plugins = plugins
	return printOutput(cmd, out, formatPluginList)
}

// installedPlugins is aw's (cli/go/cmd/aw/plugin.go:404-451) for the home's
// manifest apps.
func installedPlugins(home string) ([]pluginListItem, error) {
	dir := pluginStoreDir(home)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []pluginListItem{}, nil
	}
	if err != nil {
		return nil, err
	}
	plugins := make([]pluginListItem, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || validAppName(name) != nil {
			continue
		}
		manifestPath := manifestPluginManifestPath(home, name)
		if _, err := os.Stat(manifestPath); err != nil {
			continue
		}
		provenance, err := loadPluginProvenanceAt(home, name)
		if err != nil {
			return nil, err
		}
		identity, err := loadIdentityInstall(home, name)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, pluginListItem{Name: name, Kind: "manifest", Path: manifestPluginDir(home, name), ManifestPath: manifestPath, Provenance: provenance, IdentityInstall: identity})
	}
	return plugins, nil
}

// annotateInstallationApprovals is aw's (app_installation_approval.go:110-180):
// an app is approved only when this resident's binding names the team's
// current active installation and that installation's origin. installed is
// the team's active installations, and unread that they could not be read.
func annotateInstallationApprovals(installed map[string]grantapps.Installation, unread bool, team, home string, catalog *appApprovalCatalog, plugins []pluginListItem) {
	for i := range plugins {
		plugin := &plugins[i]
		current, active := installed[plugin.Name]
		plugin.Origin = current.Origin
		if plugin.IdentityInstall != nil && !active {
			// An identity install needs no team approval.
			plugin.ApprovalStatus = "identity"
			continue
		}
		plugin.ApprovalStatus, plugin.ApprovalCode = "needs_approval", "app_installation_approval_required"
		if team == "" {
			continue
		}
		approval := catalog.Installations[team][plugin.Name]
		origin := cmp.Or(approval.Origin, catalog.Apps[plugin.Name], current.Origin)
		if origin != "" {
			plugin.RecoveryCommand = installationRecovery(origin, home, team)
		}
		if approval.InstallationID == "" {
			continue
		}
		if unread {
			plugin.ApprovalStatus, plugin.ApprovalCode = "unavailable", "app_installation_unavailable"
			continue
		}
		if !active {
			plugin.ApprovalCode = notInstalledInTeam
			continue
		}
		if current.InstallationID != approval.InstallationID {
			plugin.ApprovalCode = "app_installation_changed"
			continue
		}
		if at, err := grantapps.CanonicalOrigin(current.Origin); err != nil || at != approval.Origin {
			plugin.ApprovalCode = "app_origin_mismatch"
			continue
		}
		plugin.ApprovalStatus, plugin.ApprovalCode = "approved", ""
	}
}

// formatPluginList is aw's (cli/go/cmd/aw/plugin.go:453-474).
func formatPluginList(v any) string {
	out := v.(pluginListOutput)
	unread := ""
	if out.TeamUnread != "" {
		unread = "Your team's apps could not be read: " + out.TeamUnread + "\n"
	}
	if len(out.Plugins) == 0 {
		if unread != "" {
			return unread
		}
		return "No apps installed.\n"
	}
	var sb strings.Builder
	sb.WriteString(unread + "Installed apps:\n")
	for _, plugin := range out.Plugins {
		origin := plugin.Origin
		if origin == "" && plugin.Provenance != nil {
			origin = strings.TrimSpace(plugin.Provenance.Origin)
		}
		extra := ""
		if plugin.ApprovalCode == notInstalledInTeam {
			extra += "\tnot installed in this team"
		} else if plugin.ApprovalStatus == "needs_approval" {
			extra += "\tneeds approval before a grant can use it"
		}
		if plugin.ApprovalStatus == "unavailable" {
			extra += "\tinstallation approval unavailable"
		}
		sb.WriteString(fmt.Sprintf("  %s\t%s%s\n", plugin.Name, origin, extra))
	}
	return sb.String()
}
