package orgcreate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// HeldTeam is a team, not an admin team, whose key a completed founding's
// home holds.
type HeldTeam struct {
	Home, TeamID, Registry string
	// MemberName is the founder's name in the organisation's teams.
	MemberName string
}

// HeldTeams are the teams of the foundings in this person's founder homes
// and in chosen, another home. It takes no founder lock and opens no key; a
// home whose founding is not completed, or cannot be read, holds none, and
// errs says why.
func HeldTeams(chosen string) (teams []HeldTeam, errs error) {
	root, err := personFounderHome("")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var homes []string
	for _, entry := range entries {
		homes = append(homes, filepath.Join(root, entry.Name()))
	}
	if chosen != "" && !slices.Contains(homes, chosen) {
		homes = append(homes, chosen)
	}
	for _, home := range homes {
		held, err := heldTeams(home)
		teams, errs = append(teams, held...), errors.Join(errs, err)
	}
	return teams, errs
}

func heldTeams(home string) ([]HeldTeam, error) {
	file := filepath.Join(home, "founder.json")
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := protected(home, true); err != nil {
		return nil, err
	}
	if err := protected(file, false); err != nil {
		return nil, err
	}
	raw, err := (awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: home}, Name: "founder.json"}).ReadBounded(131072)
	if err != nil {
		return nil, err
	}
	op := operation{state: &state{}}
	if err := json.Unmarshal(raw, op.state); err != nil {
		return nil, err
	}
	if s := op.state; !s.Completed || s.Domain == "" {
		return nil, nil
	}
	keys, err := os.ReadDir(filepath.Join(home, standinghome.TeamKeysDir, op.state.Domain))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var teams []HeldTeam
	for _, key := range keys {
		if name, ok := strings.CutSuffix(key.Name(), ".key"); ok && name != "admin" {
			teams = append(teams, HeldTeam{Home: home, TeamID: awid.BuildTeamID(op.state.Domain, name), Registry: op.state.Registry, MemberName: op.memberName()})
		}
	}
	return teams, nil
}

// FoundedMainTeam is the main team of the completed founding in home, the
// team a founder's commands act on when no team is named. It takes no
// founder lock and opens no key; a home that holds no main team's key
// answers "".
func FoundedMainTeam(home string) (string, error) {
	teams, err := heldTeams(home)
	for _, team := range teams {
		if _, name, _ := awid.ParseTeamID(team.TeamID); name == MainTeam {
			return team.TeamID, nil
		}
	}
	return "", err
}
