package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	aweb "github.com/awebai/aw"
	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/spf13/cobra"
)

// workspace status is aw's (cli/go/cmd/aw/workspace.go:100-111, 176-305 at
// 8a93651be7) on the standing home: the selected team's roster, read from the
// home's bound service through standinghome.LoadService, with the home's own
// workspace apart. It is display only (the standing contract's
// workspace_status_roster). aw's claims, reservation and coordination reads,
// and its gone-workspace scan, supply no promised field and are not carried
// (install eef15765).

type workspaceStatusOutput struct {
	SelectedTeam string               `json:"selected_team"`
	Workspace    aweb.WorkspaceInfo   `json:"workspace"`
	ContextKind  string               `json:"context_kind"`
	Team         []aweb.WorkspaceInfo `json:"team"`
	TeamHasMore  bool                 `json:"team_has_more"`
	TeamLimit    int                  `json:"team_limit"`
}

func newWorkspaceStatusCmd() *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the selected team's roster from this home's service",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeWorkspaceStatus(cmd.Context(), home, limit)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatWorkspaceStatus)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum team workspaces to show")
	return cmd
}

// executeWorkspaceStatus reads at most limit workspaces of the home's active
// team from its bound service, signed with the home's key under that team's
// certificate. The team is the one LoadService checked the binding for.
func executeWorkspaceStatus(ctx context.Context, home standinghome.Home, limit int) (workspaceStatusOutput, error) {
	service, err := standinghome.LoadService(home, "")
	if err != nil {
		return workspaceStatusOutput{}, err
	}
	if afterStatusServiceLoaded != nil {
		afterStatusServiceLoaded()
	}
	teamID := service.Team
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, teamID)
	if err != nil {
		return workspaceStatusOutput{}, fmt.Errorf("load team certificate: %w", err)
	}
	if cert.Team != teamID {
		return workspaceStatusOutput{}, fmt.Errorf("the certificate the membership in %s names is for team %q", teamID, cert.Team)
	}
	signingKey, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return workspaceStatusOutput{}, fmt.Errorf("load signing key: %w", err)
	}
	client, err := aweb.NewWithCertificate(service.Base, signingKey, cert)
	if err != nil {
		return workspaceStatusOutput{}, err
	}
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(filepath.Join(home.Root, "workspace.yaml"))
	if err != nil {
		return workspaceStatusOutput{}, err
	}
	selfID := ""
	if membership := workspace.Membership(teamID); membership != nil {
		selfID = strings.TrimSpace(membership.WorkspaceID)
	}

	teamResp, err := client.WorkspaceTeam(ctx, aweb.WorkspaceTeamParams{
		IncludePresence:          true,
		AlwaysIncludeWorkspaceID: selfID,
		Limit:                    limit,
	})
	if err != nil {
		return workspaceStatusOutput{}, err
	}
	var self aweb.WorkspaceInfo
	team := make([]aweb.WorkspaceInfo, 0, len(teamResp.Workspaces))
	for _, info := range teamResp.Workspaces {
		if info.WorkspaceID == selfID {
			self = info
			continue
		}
		team = append(team, info)
	}
	if self.WorkspaceID == "" {
		self = fallbackWorkspaceInfo(workspace, teamID)
	}
	return workspaceStatusOutput{
		SelectedTeam: teamID,
		Workspace:    self,
		ContextKind:  inferWorkspaceContextKind(self, workspace),
		Team:         team,
		TeamHasMore:  teamResp.HasMore,
		TeamLimit:    limit,
	}, nil
}

// afterStatusServiceLoaded runs once LoadService has returned; a test seam.
var afterStatusServiceLoaded func()

// fallbackWorkspaceInfo is aw's (workspace.go:768-800): the home's own record
// of its workspace, offline, when the service's page did not include it.
func fallbackWorkspaceInfo(workspace *awconfig.WorktreeWorkspace, teamID string) aweb.WorkspaceInfo {
	info := aweb.WorkspaceInfo{Status: "offline"}
	if membership := workspace.Membership(teamID); membership != nil {
		info.WorkspaceID = strings.TrimSpace(membership.WorkspaceID)
		info.Alias = strings.TrimSpace(membership.Alias)
	}
	info.HumanName = stringPtr(workspace.HumanName)
	info.Hostname = stringPtr(workspace.Hostname)
	info.WorkspacePath = stringPtr(workspace.WorkspacePath)
	info.Repo = stringPtr(workspace.CanonicalOrigin)
	return info
}

// inferWorkspaceContextKind is aw's (workspace.go:803-816).
func inferWorkspaceContextKind(info aweb.WorkspaceInfo, state *awconfig.WorktreeWorkspace) string {
	if kind := derefString(info.ContextKind); kind != "" {
		return kind
	}
	if state != nil {
		if strings.TrimSpace(state.CanonicalOrigin) != "" || strings.TrimSpace(state.WorkspacePath) != "" {
			return "repo_worktree"
		}
	}
	if derefString(info.Repo) != "" || derefString(info.Branch) != "" || derefString(info.WorkspacePath) != "" {
		return "repo_worktree"
	}
	return "none"
}

// formatWorkspaceStatus is the self and roster parts of aw's formatter
// (workspace.go:1126-1220).
func formatWorkspaceStatus(v any) string {
	out := v.(workspaceStatusOutput)
	var sb strings.Builder
	sb.WriteString("## Self\n")
	if strings.TrimSpace(out.SelectedTeam) != "" {
		sb.WriteString(fmt.Sprintf("- Team: %s\n", out.SelectedTeam))
	}
	sb.WriteString(fmt.Sprintf("- Name: %s\n", out.Workspace.Alias))
	sb.WriteString(fmt.Sprintf("- Context: %s\n", out.ContextKind))
	if role := derefString(out.Workspace.Role); role != "" {
		sb.WriteString(fmt.Sprintf("- Role: %s\n", role))
	}
	sb.WriteString(fmt.Sprintf("- Status: %s\n", out.Workspace.Status))
	if hostname := derefString(out.Workspace.Hostname); hostname != "" {
		sb.WriteString(fmt.Sprintf("- Hostname: %s\n", hostname))
	}
	if path := derefString(out.Workspace.WorkspacePath); path != "" {
		sb.WriteString(fmt.Sprintf("- Path: %s\n", abbreviateUserHome(path)))
	}
	if repo := derefString(out.Workspace.Repo); repo != "" {
		sb.WriteString(fmt.Sprintf("- Repo: %s\n", repo))
	}
	if branch := derefString(out.Workspace.Branch); branch != "" {
		sb.WriteString(fmt.Sprintf("- Branch: %s\n", branch))
	}

	sb.WriteString("\n## Team\n")
	if len(out.Team) == 0 {
		sb.WriteString("No other workspaces.\n")
	} else {
		formatTeamWorkspace := func(workspace aweb.WorkspaceInfo) {
			line := workspace.Alias
			if role := derefString(workspace.Role); role != "" {
				line += " (" + role + ")"
			}
			line += " — " + workspace.Status
			if lastSeen := derefString(workspace.LastSeen); lastSeen != "" {
				line += ", seen " + formatTimeAgo(lastSeen)
			}
			sb.WriteString(line + "\n")
			if hostPathLine := formatWorkspaceHostPath(workspace); hostPathLine != "" {
				sb.WriteString(fmt.Sprintf("  %s\n", hostPathLine))
			}
			if repoLine := formatWorkspaceRepoBranch(workspace, true); repoLine != "" {
				sb.WriteString(fmt.Sprintf("  %s\n", repoLine))
			}
		}
		for _, workspace := range out.Team {
			if derefString(workspace.Repo) != "" {
				formatTeamWorkspace(workspace)
			}
		}
		unknownRepoHeadingWritten := false
		for _, workspace := range out.Team {
			if derefString(workspace.Repo) != "" {
				continue
			}
			if !unknownRepoHeadingWritten {
				sb.WriteString("### Unknown repo\n")
				unknownRepoHeadingWritten = true
			}
			formatTeamWorkspace(workspace)
		}
	}
	if out.TeamHasMore {
		sb.WriteString(fmt.Sprintf("Team roster incomplete: showing at most %d workspaces.\n", out.TeamLimit))
	}
	return sb.String()
}

// The helpers below are aw's (cli/go/cmd/aw at 8a93651be7).

func formatWorkspaceHostPath(workspace aweb.WorkspaceInfo) string {
	hostname := derefString(workspace.Hostname)
	path := derefString(workspace.WorkspacePath)
	if path != "" {
		path = abbreviateUserHome(path)
	}
	switch {
	case hostname != "" && path != "":
		return fmt.Sprintf("Host: %s  Path: %s", hostname, path)
	case hostname != "":
		return fmt.Sprintf("Host: %s", hostname)
	case path != "":
		return fmt.Sprintf("Path: %s", path)
	default:
		return ""
	}
}

func formatWorkspaceRepoBranch(workspace aweb.WorkspaceInfo, hideDefaultBranch bool) string {
	repo := derefString(workspace.Repo)
	branch := derefString(workspace.Branch)
	if hideDefaultBranch && isDefaultBranch(branch) {
		branch = ""
	}
	switch {
	case repo != "" && branch != "":
		return fmt.Sprintf("Repo: %s  Branch: %s", repo, branch)
	case repo != "":
		return fmt.Sprintf("Repo: %s", repo)
	case branch != "":
		return fmt.Sprintf("Branch: %s", branch)
	default:
		return ""
	}
}

func isDefaultBranch(branch string) bool {
	switch strings.TrimSpace(branch) {
	case "main", "master":
		return true
	default:
		return false
	}
}

func formatTimeAgo(timestamp string) string {
	ts, ok := parseTimeBestEffort(timestamp)
	if !ok {
		return timestamp
	}
	d := time.Since(ts)
	if d < 0 {
		d = 0
	}
	secs := int(d.Seconds())
	if secs < 60 {
		return fmt.Sprintf("%ds ago", secs)
	}
	mins := secs / 60
	if mins < 60 {
		return fmt.Sprintf("%dm ago", mins)
	}
	hours := mins / 60
	if hours < 48 {
		return fmt.Sprintf("%dh ago", hours)
	}
	return fmt.Sprintf("%dd ago", hours/24)
}

func parseTimeBestEffort(value string) (time.Time, bool) {
	if value == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return ts, true
	}
	if ts, err := time.Parse(time.RFC3339, value); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

func abbreviateUserHome(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	home = filepath.Clean(home)
	path = filepath.Clean(path)
	if path == home {
		return "~"
	}
	prefix := home + string(filepath.Separator)
	if strings.HasPrefix(path, prefix) {
		return "~" + string(filepath.Separator) + strings.TrimPrefix(path, prefix)
	}
	return path
}

func derefString(v *string) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(*v)
}

func stringPtr(v string) *string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return &v
}
