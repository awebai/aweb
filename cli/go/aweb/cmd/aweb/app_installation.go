package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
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

// installationUnavailable is an installation the service could not report
// now (aw: app_installation_approval.go:36-44).
type installationUnavailable struct {
	retryAfter time.Duration
	hinted     bool
}

func (e *installationUnavailable) Error() string { return "app_installation_unavailable" }

// retryAfterHint reads an unavailable answer's Retry-After as delta-seconds
// (aw: app_installation_approval.go:46-55).
func retryAfterHint(value string) (time.Duration, bool) {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds < 0 || seconds > int64(math.MaxInt64/int64(time.Second)) || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "+-") {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

// activeInstallation is aw's (app_installation_approval.go:58-80). There is
// no cache: a decision must observe the team's current installation.
func activeInstallation(ctx context.Context, client *aweb.Client, teamID, appID string) (appInstallationReceipt, error) {
	var current appInstallationReceipt
	if client == nil {
		return current, &installationUnavailable{}
	}
	err := client.Get(ctx, "/v1/apps/"+url.PathEscape(appID)+"/installation?team_id="+url.QueryEscape(teamID), &current)
	if err != nil {
		var apiErr *awid.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return current, fmt.Errorf("app_installation_inactive")
		}
		unavailable := &installationUnavailable{}
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusServiceUnavailable {
			unavailable.retryAfter, unavailable.hinted = retryAfterHint(apiErr.RetryAfter)
		}
		return current, unavailable
	}
	if current.State != "active" || !current.OriginVerified || strings.TrimSpace(current.InstallationID) == "" || current.Generation <= 0 {
		return current, fmt.Errorf("app_installation_inactive")
	}
	return current, nil
}

// pluginListItem and pluginListOutput are aw's (cli/go/cmd/aw/plugin.go:85-98)
// for manifest apps, the only kind aweb installs.
type pluginListItem struct {
	ApprovalStatus  string            `json:"approval_status,omitempty"`
	ApprovalCode    string            `json:"approval_code,omitempty"`
	RecoveryCommand []string          `json:"recovery_command,omitempty"`
	Name            string            `json:"name"`
	Kind            string            `json:"kind"`
	Path            string            `json:"path"`
	ManifestPath    string            `json:"manifest_path,omitempty"`
	Provenance      *pluginProvenance `json:"provenance,omitempty"`
}

type pluginListOutput struct {
	Plugins []pluginListItem `json:"plugins"`
}

func newPluginListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List this resident's installed apps and whether each is approved for the team's current installation",
		Args:  cobra.NoArgs,
		RunE:  runPluginList,
	}
}

// runPluginList is aw's (cli/go/cmd/aw/plugin.go:159-169): the home's
// installed apps, each read back against the selected team's current
// installation. A grant seat holds no catalog, so it lists nothing.
func runPluginList(cmd *cobra.Command, _ []string) error {
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	plugins, err := installedPlugins(home.Root)
	if err != nil {
		return err
	}
	if len(plugins) > 0 {
		catalog, err := loadAppApprovals(home.Root)
		if err != nil {
			return err
		}
		client, signed, clientErr := signedTeamClient(cmd.Context(), home, selectedTeam(cmd), nil)
		team := ""
		if clientErr == nil {
			team = signed.Team
		}
		annotateInstallationApprovals(cmd.Context(), client, team, home.Root, catalog, plugins)
	}
	return printOutput(cmd, pluginListOutput{Plugins: plugins}, formatPluginList)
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
		plugins = append(plugins, pluginListItem{Name: name, Kind: "manifest", Path: manifestPluginDir(home, name), ManifestPath: manifestPath, Provenance: provenance})
	}
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].Name < plugins[j].Name })
	return plugins, nil
}

// annotateInstallationApprovals is aw's (app_installation_approval.go:110-180):
// an app is approved only when this resident's binding names the team's
// current active installation and the installed origin matches it.
func annotateInstallationApprovals(ctx context.Context, client *aweb.Client, team, home string, catalog *appApprovalCatalog, plugins []pluginListItem) {
	for i := range plugins {
		plugin := &plugins[i]
		plugin.ApprovalStatus, plugin.ApprovalCode = "needs_approval", "app_installation_approval_required"
		if team == "" {
			continue
		}
		approval := catalog.Installations[team][plugin.Name]
		origin := approval.Origin
		if origin == "" {
			origin = catalog.Apps[plugin.Name]
		}
		if origin != "" {
			plugin.RecoveryCommand = installationRecovery(origin, home, team)
		}
		if approval.InstallationID == "" {
			continue
		}
		current, err := activeInstallation(ctx, client, team, plugin.Name)
		if err != nil {
			plugin.ApprovalCode = err.Error()
			if plugin.ApprovalCode == "app_installation_unavailable" {
				plugin.ApprovalStatus = "unavailable"
			}
			continue
		}
		if current.InstallationID != approval.InstallationID {
			plugin.ApprovalCode = "app_installation_changed"
			continue
		}
		if plugin.Provenance == nil || plugin.Provenance.Origin != approval.Origin {
			plugin.ApprovalCode = "app_origin_mismatch"
			continue
		}
		plugin.ApprovalStatus, plugin.ApprovalCode = "approved", ""
	}
}

// formatPluginList is aw's (cli/go/cmd/aw/plugin.go:453-474).
func formatPluginList(v any) string {
	out := v.(pluginListOutput)
	if len(out.Plugins) == 0 {
		return "No apps installed.\n"
	}
	var sb strings.Builder
	sb.WriteString("Installed apps:\n")
	for _, plugin := range out.Plugins {
		extra := ""
		if plugin.Provenance != nil && strings.TrimSpace(plugin.Provenance.Origin) != "" {
			extra = "\t" + strings.TrimSpace(plugin.Provenance.Origin)
		}
		if plugin.ApprovalStatus == "needs_approval" {
			extra += "\tneeds approval for this team's installation"
		}
		if plugin.ApprovalStatus == "unavailable" {
			extra += "\tinstallation approval unavailable"
		}
		sb.WriteString(fmt.Sprintf("  %s\t%s%s\n", plugin.Name, plugin.Path, extra))
	}
	return sb.String()
}
