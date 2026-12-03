package awconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"gopkg.in/yaml.v3"
)

type TeamMembership struct {
	Standing    *awid.CachedMemberStanding `yaml:"standing,omitempty"`
	TeamKey     *awid.TeamKeyEvidence      `yaml:"team_key,omitempty"`
	TeamID      string                     `yaml:"team_id"`
	Alias       string                     `yaml:"alias,omitempty"`
	CertPath    string                     `yaml:"cert_path"`
	JoinedAt    string                     `yaml:"joined_at,omitempty"`
	RegistryURL string                     `yaml:"registry_url,omitempty"`
	AwebURL     string                     `yaml:"aweb_url,omitempty"`

	// IdentityStanding is the cross-issuer ID statement, read from the
	// identity's own registry when that is not the team's.
	IdentityStanding *awid.CachedMemberStanding `yaml:"identity_standing,omitempty"`

	RegistryOperatorOrigin string `yaml:"registry_operator_origin"`
	LegacyRegistryOrigin   bool   `yaml:"-"`
}

type TeamState struct {
	ActiveTeam  string           `yaml:"active_team,omitempty"`
	Memberships []TeamMembership `yaml:"memberships,omitempty"`
}

type teamStateYAML struct {
	ActiveTeam  string               `yaml:"active_team,omitempty"`
	Memberships []teamMembershipYAML `yaml:"memberships,omitempty"`
}

type teamMembershipYAML struct {
	Standing    *awid.CachedMemberStanding `yaml:"standing,omitempty"`
	TeamKey     *awid.TeamKeyEvidence      `yaml:"team_key,omitempty"`
	TeamID      string                     `yaml:"team_id"`
	Alias       string                     `yaml:"alias,omitempty"`
	CertPath    string                     `yaml:"cert_path"`
	JoinedAt    string                     `yaml:"joined_at,omitempty"`
	RegistryURL string                     `yaml:"registry_url,omitempty"`
	AwebURL     string                     `yaml:"aweb_url,omitempty"`

	IdentityStanding *awid.CachedMemberStanding `yaml:"identity_standing,omitempty"`

	RegistryOperatorOrigin *string `yaml:"registry_operator_origin"`
}

func (m *TeamMembership) normalize() {
	if m == nil {
		return
	}
	m.TeamID = strings.TrimSpace(m.TeamID)
	m.Alias = strings.TrimSpace(m.Alias)
	m.CertPath = filepath.ToSlash(strings.TrimSpace(m.CertPath))
	m.JoinedAt = strings.TrimSpace(m.JoinedAt)
	m.RegistryURL = strings.TrimSpace(m.RegistryURL)
	m.AwebURL = strings.TrimSpace(m.AwebURL)
}

func (s *TeamState) normalize() {
	if s == nil {
		return
	}
	s.ActiveTeam = strings.TrimSpace(s.ActiveTeam)
	normalized := make([]TeamMembership, 0, len(s.Memberships))
	for _, membership := range s.Memberships {
		membership.normalize()
		if membership.TeamID == "" && membership.CertPath == "" && membership.Alias == "" && membership.JoinedAt == "" {
			continue
		}
		normalized = append(normalized, membership)
	}
	s.Memberships = normalized
}

func (s *TeamState) validate() error {
	if s == nil {
		return errors.New("nil team state")
	}
	if len(s.Memberships) == 0 {
		return errors.New("teams.yaml must contain at least one membership")
	}
	if strings.TrimSpace(s.ActiveTeam) == "" {
		return errors.New("teams.yaml is missing active_team")
	}
	seen := make(map[string]struct{}, len(s.Memberships))
	for _, membership := range s.Memberships {
		if membership.TeamID == "" {
			return errors.New("teams.yaml membership is missing team_id")
		}
		if err := membership.validateTeamKey(); err != nil {
			return err
		}

		if membership.CertPath == "" {
			return fmt.Errorf("teams.yaml membership %q is missing cert_path", membership.TeamID)
		}
		key := strings.ToLower(strings.TrimSpace(membership.TeamID))
		if _, ok := seen[key]; ok {
			return fmt.Errorf("teams.yaml contains duplicate membership for %q", membership.TeamID)
		}
		seen[key] = struct{}{}
	}
	if s.ActiveMembership() == nil {
		return fmt.Errorf("teams.yaml active_team %q is not present in memberships", s.ActiveTeam)
	}
	return nil
}

func (m TeamMembership) validateTeamKey() error {
	if m.TeamKey != nil {
		if err := m.TeamKey.Validate(); err != nil {
			return fmt.Errorf("teams.yaml membership %q: %w", m.TeamID, err)
		}
	}
	return nil
}

func (s *TeamState) Membership(teamID string) *TeamMembership {
	if s == nil {
		return nil
	}
	teamID = strings.TrimSpace(teamID)
	if teamID == "" {
		return nil
	}
	for i := range s.Memberships {
		if strings.EqualFold(strings.TrimSpace(s.Memberships[i].TeamID), teamID) {
			return &s.Memberships[i]
		}
	}
	return nil
}

func (s *TeamState) ActiveMembership() *TeamMembership {
	if s == nil {
		return nil
	}
	return s.Membership(s.ActiveTeam)
}

// ActiveMembershipFor returns the workspace membership whose TeamID matches
// the active team recorded in ts.
func ActiveMembershipFor(ws *WorktreeWorkspace, ts *TeamState) *WorktreeMembership {
	if ws == nil || ts == nil {
		return nil
	}
	return ws.Membership(strings.TrimSpace(ts.ActiveTeam))
}

func (s *TeamState) AvailableTeamIDs() []string {
	if s == nil || len(s.Memberships) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(s.Memberships))
	teamIDs := make([]string, 0, len(s.Memberships))
	for _, membership := range s.Memberships {
		teamID := strings.TrimSpace(membership.TeamID)
		if teamID == "" {
			continue
		}
		key := strings.ToLower(teamID)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		teamIDs = append(teamIDs, teamID)
	}
	sort.Strings(teamIDs)
	return teamIDs
}

func (s *TeamState) AddMembership(m TeamMembership) {
	if s == nil {
		return
	}
	m.normalize()
	if strings.TrimSpace(m.TeamID) == "" {
		return
	}
	for i := range s.Memberships {
		if strings.EqualFold(strings.TrimSpace(s.Memberships[i].TeamID), strings.TrimSpace(m.TeamID)) {
			s.Memberships[i] = m
			if strings.TrimSpace(s.ActiveTeam) == "" {
				s.ActiveTeam = m.TeamID
			}
			return
		}
	}
	s.Memberships = append(s.Memberships, m)
	if strings.TrimSpace(s.ActiveTeam) == "" {
		s.ActiveTeam = m.TeamID
	}
}

func (s *TeamState) RemoveMembership(teamID string) {
	if s == nil {
		return
	}
	teamID = strings.TrimSpace(teamID)
	if teamID == "" || len(s.Memberships) == 0 {
		return
	}
	filtered := make([]TeamMembership, 0, len(s.Memberships))
	removedActive := strings.EqualFold(strings.TrimSpace(s.ActiveTeam), teamID)
	for _, membership := range s.Memberships {
		if strings.EqualFold(strings.TrimSpace(membership.TeamID), teamID) {
			continue
		}
		filtered = append(filtered, membership)
	}
	s.Memberships = filtered
	if len(filtered) == 0 {
		s.ActiveTeam = ""
		return
	}
	if removedActive || s.ActiveMembership() == nil {
		s.ActiveTeam = strings.TrimSpace(filtered[0].TeamID)
	}
}

func (s *TeamState) UnmarshalYAML(value *yaml.Node) error {
	var raw teamStateYAML
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*s = raw.normalizedTeamState()
	return s.validate()
}

func (raw teamStateYAML) normalizedTeamState() TeamState {
	memberships := make([]TeamMembership, 0, len(raw.Memberships))
	for _, membership := range raw.Memberships {
		origin := ""
		if membership.RegistryOperatorOrigin != nil {
			origin = *membership.RegistryOperatorOrigin
		}
		memberships = append(memberships, TeamMembership{
			TeamID:                 membership.TeamID,
			TeamKey:                membership.TeamKey,
			Standing:               membership.Standing,
			IdentityStanding:       membership.IdentityStanding,
			Alias:                  membership.Alias,
			CertPath:               membership.CertPath,
			JoinedAt:               membership.JoinedAt,
			RegistryURL:            membership.RegistryURL,
			RegistryOperatorOrigin: origin,
			LegacyRegistryOrigin:   membership.RegistryOperatorOrigin == nil,
			AwebURL:                membership.AwebURL,
		})
	}
	state := TeamState{
		ActiveTeam:  raw.ActiveTeam,
		Memberships: memberships,
	}
	state.normalize()
	return state
}

func (s TeamState) MarshalYAML() (any, error) {
	s.normalize()
	if err := s.validate(); err != nil {
		return nil, err
	}
	memberships := make([]teamMembershipYAML, 0, len(s.Memberships))
	for _, membership := range s.Memberships {
		memberships = append(memberships, teamMembershipYAML{
			TeamID:                 membership.TeamID,
			TeamKey:                membership.TeamKey,
			Standing:               membership.Standing,
			IdentityStanding:       membership.IdentityStanding,
			Alias:                  membership.Alias,
			CertPath:               membership.CertPath,
			JoinedAt:               membership.JoinedAt,
			RegistryURL:            membership.RegistryURL,
			RegistryOperatorOrigin: &membership.RegistryOperatorOrigin,
			AwebURL:                membership.AwebURL,
		})
	}
	return teamStateYAML{
		ActiveTeam:  s.ActiveTeam,
		Memberships: memberships,
	}, nil
}

func DefaultTeamStateRelativePath() string {
	return filepath.ToSlash(filepath.Join(".aw", "teams.yaml"))
}

func TeamStatePath(root string) string {
	return filepath.Join(WorktreeIdentityHome(root), "teams.yaml")
}

func LoadTeamState(workingDir string) (*TeamState, error) {
	path := TeamStatePath(workingDir)
	state, err := loadTeamStateFrom(path)
	if os.IsNotExist(err) {
		return migrateTeamStateFromWorkspace(workingDir)
	}
	return state, err
}

func LoadTeamStateFromIdentityHome(identityHome string) (*TeamState, error) {
	path, err := IdentityHomePath(IdentityHome{Root: identityHome}, "teams.yaml")
	if err != nil {
		return nil, err
	}
	return loadTeamStateFrom(path)
}

func loadTeamStateFrom(path string) (*TeamState, error) {
	if err := preflightIdentityFile(path, "team state file"); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var state TeamState
	if err := yaml.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

// LoadWorkspaceAndTeamState loads workspace.yaml and teams.yaml from the same
// worktree root. teams.yaml is authoritative for active-team selection after
// LoadTeamState has applied any one-time legacy workspace migration.
func LoadWorkspaceAndTeamStateFromIdentityHome(identityHome string) (*WorktreeWorkspace, *TeamState, string, error) {
	identityHome = filepath.Clean(identityHome)
	home := IdentityHome{Root: identityHome}
	workspacePath, err := IdentityHomePath(home, "workspace.yaml")
	if err != nil {
		return nil, nil, "", err
	}
	workspace, err := LoadWorktreeWorkspaceFrom(workspacePath)
	if err != nil {
		return nil, nil, "", err
	}
	teamStatePath, err := IdentityHomePath(home, "teams.yaml")
	if err != nil {
		return workspace, nil, identityHome, err
	}
	data, err := os.ReadFile(teamStatePath)
	if err != nil {
		return workspace, nil, identityHome, err
	}
	var teamState TeamState
	if err := yaml.Unmarshal(data, &teamState); err != nil {
		return workspace, nil, identityHome, err
	}
	return workspace, &teamState, identityHome, nil
}

func LoadWorkspaceAndTeamState(startDir string) (*WorktreeWorkspace, *TeamState, string, error) {
	workspace, workspacePath, err := LoadWorktreeWorkspaceFromDir(startDir)
	if err != nil {
		return nil, nil, "", err
	}
	root := WorktreeRootFromWorkspacePath(workspacePath)
	if strings.TrimSpace(root) == "" {
		root = strings.TrimSpace(startDir)
	}
	teamState, err := LoadTeamState(root)
	if err != nil {
		return workspace, nil, root, err
	}
	return workspace, teamState, root, nil
}

func SaveTeamState(workingDir string, state *TeamState) error {
	return saveTeamStateTo(TeamStatePath(workingDir), state)
}

func SaveTeamStateToIdentityHome(identityHome string, state *TeamState) error {
	path, err := IdentityHomePath(IdentityHome{Root: identityHome}, "teams.yaml")
	if err != nil {
		return err
	}
	return saveTeamStateTo(path, state)
}

func saveTeamStateTo(path string, state *TeamState) error {
	if err := preflightIdentityFile(path, "team state file"); err != nil {
		return err
	}
	if state == nil {
		return errors.New("nil team state")
	}
	data, err := yaml.Marshal(state)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(bytesTrimRightNewlines(data), '\n'))
}

func migrateTeamStateFromWorkspace(workingDir string) (*TeamState, error) {
	workspacePath := WorktreeWorkspacePath(workingDir)
	workspace, err := LoadWorktreeWorkspaceFrom(workspacePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, &os.PathError{Op: "load teams state", Path: TeamStatePath(workingDir), Err: os.ErrNotExist}
		}
		return nil, err
	}
	activeTeam, err := loadLegacyWorkspaceActiveTeam(workspacePath)
	if err != nil {
		return nil, err
	}
	if activeTeam == "" {
		return nil, &os.PathError{Op: "load teams state", Path: TeamStatePath(workingDir), Err: os.ErrNotExist}
	}
	if workspace.Membership(activeTeam) == nil {
		return nil, fmt.Errorf("workspace.yaml legacy active_team %q is not present in memberships", activeTeam)
	}
	state := teamStateFromLegacyWorkspace(workspace, activeTeam)
	if err := SaveTeamState(workingDir, state); err != nil {
		return nil, err
	}
	return state, nil
}

func loadLegacyWorkspaceActiveTeam(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var raw worktreeWorkspaceYAML
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return "", err
	}
	return strings.TrimSpace(raw.ActiveTeam), nil
}

func teamStateFromLegacyWorkspace(workspace *WorktreeWorkspace, activeTeam string) *TeamState {
	if workspace == nil {
		return nil
	}
	state := &TeamState{
		ActiveTeam: strings.TrimSpace(activeTeam),
	}
	for _, membership := range workspace.Memberships {
		state.Memberships = append(state.Memberships, TeamMembership{
			TeamID:   strings.TrimSpace(membership.TeamID),
			Alias:    strings.TrimSpace(membership.Alias),
			CertPath: filepath.ToSlash(strings.TrimSpace(membership.CertPath)),
			JoinedAt: strings.TrimSpace(membership.JoinedAt),
		})
	}
	state.normalize()
	return state
}
