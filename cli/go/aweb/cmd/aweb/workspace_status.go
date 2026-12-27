package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// workspace status is aw's (cli/go/cmd/aw/workspace.go:100-111, 176-305 at
// 8a93651be7) on the standing home: the selected team's roster, read from the
// home's bound service through the standing team client, with the home's own
// workspace apart. It is display only (the standing contract's
// workspace_status_roster). aw's claims, reservation and coordination reads,
// and its gone-workspace scan, supply no promised field and are not carried
// (install eef15765).
//
// In the session of a permanent agent it answers the same, by the run's grant,
// which the service lets read the team (coord.read): pi's extension asks it
// who the agent is before it opens the agent's channel.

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
			home, err := selectedMessagingHome(cmd)
			if err != nil {
				return err
			}
			team := ""
			if home.State == standinghome.StateGrantSeat {
				team = selectedTeam(cmd) // The grant is for one team, and refuses another.
			}
			out, err := executeWorkspaceStatus(cmd.Context(), home, team, limit)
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
// team from its bound service, through the standing team client: the team,
// the certificate, the key and the workspace record are those the home's one
// locked reading checked with the binding.
func executeWorkspaceStatus(ctx context.Context, home standinghome.Home, team string, limit int) (workspaceStatusOutput, error) {
	if limit <= 0 {
		return workspaceStatusOutput{}, fmt.Errorf("--limit must be positive")
	}
	client, own, err := ownWorkspace(ctx, home, team)
	if err != nil {
		return workspaceStatusOutput{}, err
	}

	teamResp, err := client.WorkspaceTeam(ctx, aweb.WorkspaceTeamParams{
		IncludePresence:          true,
		AlwaysIncludeWorkspaceID: own.id,
		Limit:                    limit,
	})
	if err != nil {
		return workspaceStatusOutput{}, err
	}
	var self aweb.WorkspaceInfo
	others := make([]aweb.WorkspaceInfo, 0, len(teamResp.Workspaces))
	for _, info := range teamResp.Workspaces {
		if (own.id != "" && info.WorkspaceID == own.id) || (own.id == "" && info.Alias == own.recorded.Alias) {
			self = info
			continue
		}
		others = append(others, info)
	}
	if self.WorkspaceID == "" {
		self = own.recorded
	}
	return workspaceStatusOutput{
		SelectedTeam: own.team,
		Workspace:    self,
		ContextKind:  inferWorkspaceContextKind(self, own.workspace),
		Team:         others,
		TeamHasMore:  teamResp.HasMore,
		TeamLimit:    limit,
	}, nil
}

// ownWorkspaceRecord is what the home itself knows of its agent's place in the
// team: the workspace's ID, or, in the session of a permanent agent, only the
// agent's name there.
type ownWorkspaceRecord struct {
	team, id  string
	workspace *awconfig.WorktreeWorkspace
	recorded  aweb.WorkspaceInfo
}

func ownWorkspace(ctx context.Context, home standinghome.Home, team string) (*aweb.Client, ownWorkspaceRecord, error) {
	if home.State == standinghome.StateGrantSeat {
		seat, err := standinghome.LoadGrantSeat(home, team)
		if err == nil && seatOfPerson(seat) {
			err = errGrantSeat
		}
		if err != nil {
			return nil, ownWorkspaceRecord{}, err
		}
		// A read signs no message, so it asks nothing of the agent's custody,
		// which is away for seconds when the background service has begun.
		reading := *seat.Grant
		reading.Custody.SocketPath = ""
		seat.Grant = &reading
		client, err := seatClientOf(ctx, seat, userTrust{})
		if err != nil {
			return nil, ownWorkspaceRecord{}, err
		}
		return client, ownWorkspaceRecord{team: seat.Service.Team, recorded: aweb.WorkspaceInfo{Status: "offline", Alias: strings.TrimSpace(seat.Grant.Subject.Alias)}}, nil
	}
	client, service, err := signedTeamClient(ctx, home, team, nil)
	if err != nil {
		return nil, ownWorkspaceRecord{}, err
	}
	recorded := fallbackWorkspaceInfo(service.Workspace, service.Team)
	return client, ownWorkspaceRecord{team: service.Team, id: recorded.WorkspaceID, workspace: service.Workspace, recorded: recorded}, nil
}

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
	sb.WriteString(fmt.Sprintf("- Name: %s\n", termtext.Line(out.Workspace.Alias)))
	sb.WriteString(fmt.Sprintf("- Context: %s\n", out.ContextKind))
	if role := derefString(out.Workspace.Role); role != "" {
		sb.WriteString(fmt.Sprintf("- Role: %s\n", termtext.Line(role)))
	}
	sb.WriteString(fmt.Sprintf("- Status: %s\n", termtext.Line(out.Workspace.Status)))
	if hostname := derefString(out.Workspace.Hostname); hostname != "" {
		sb.WriteString(fmt.Sprintf("- Hostname: %s\n", termtext.Line(hostname)))
	}
	if path := derefString(out.Workspace.WorkspacePath); path != "" {
		sb.WriteString(fmt.Sprintf("- Path: %s\n", termtext.Line(abbreviateUserHome(path))))
	}
	if repo := derefString(out.Workspace.Repo); repo != "" {
		sb.WriteString(fmt.Sprintf("- Repo: %s\n", termtext.Line(repo)))
	}
	if branch := derefString(out.Workspace.Branch); branch != "" {
		sb.WriteString(fmt.Sprintf("- Branch: %s\n", termtext.Line(branch)))
	}

	sb.WriteString("\n## Team\n")
	if len(out.Team) == 0 {
		sb.WriteString("No other workspaces.\n")
	} else {
		formatTeamWorkspace := func(workspace aweb.WorkspaceInfo) {
			line := termtext.Line(workspace.Alias)
			if role := derefString(workspace.Role); role != "" {
				line += " (" + termtext.Line(role) + ")"
			}
			line += " — " + termtext.Line(workspace.Status)
			if lastSeen := derefString(workspace.LastSeen); lastSeen != "" {
				line += ", seen " + termtext.Line(formatTimeAgo(lastSeen))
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
	hostname := termtext.Line(derefString(workspace.Hostname))
	path := derefString(workspace.WorkspacePath)
	if path != "" {
		path = termtext.Line(abbreviateUserHome(path))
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
	repo := termtext.Line(derefString(workspace.Repo))
	branch := termtext.Line(derefString(workspace.Branch))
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
