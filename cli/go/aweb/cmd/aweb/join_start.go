package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// teamNameInFile is a team's name as aweb-org.yaml may hold it.
var teamNameInFile = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// startJoined leaves p, who is now in teamID, a directory to start their
// agents in, as org create does, and says on errOut how. They stay in the
// team whatever happens here. Nothing is left where an organisation's
// directory is already, or for a team outside an organisation. Nor is it
// for a member of the organisation's admin team: they may apply the file,
// and this one names no other team.
func startJoined(ctx context.Context, p *personSelection, teamID string, resolver awid.TXTResolver, errOut io.Writer) {
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil || team == "admin" || !teamNameInFile.MatchString(team) {
		return
	}
	if admin, err := inTeam(p, awid.BuildTeamID(domain, "admin")); err != nil || admin {
		return
	}
	directory, err := os.Getwd()
	if err != nil {
		return
	}
	within, err := withinOrganisation(directory)
	if err != nil || within {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := readOrgRecord(ctx, resolver, domain); err != nil {
		return
	}
	name, _, _ := strings.Cut(domain, ".")
	start, err := startDirectory(directory, name)
	if err == nil {
		err = writeStart(start, orgcreate.TeamDefinition(name, domain, team))
	}
	if err != nil {
		fmt.Fprintf(errOut, "No directory was made to start your agents in: %v\n", err)
		return
	}
	enter := ""
	if start != directory {
		enter = "  cd " + shellQuote(start) + "\n"
	}
	fmt.Fprintf(errOut, "To run agents of yours on this computer:\n\n%s  aweb machine add\n  aweb spawn %s\n\n", enter, orgcreate.FirstSoul)
}

// inTeam is whether p has a membership of teamID on this machine.
func inTeam(p *personSelection, teamID string) (bool, error) {
	selected, err := loadHumanParent(awconfig.NormalizeDomain(p.Domain), strings.TrimSpace(p.ID))
	if err != nil {
		return false, err
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return slices.Contains(state.AvailableTeamIDs(), teamID), nil
}

// withinOrganisation is whether directory, or one above it, is an
// organisation's.
func withinOrganisation(directory string) (bool, error) {
	for {
		_, err := os.Lstat(filepath.Join(directory, orgDefinitionFile))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		above := filepath.Dir(directory)
		if above == directory {
			return false, nil
		}
		directory = above
	}
}

// startDirectory is where the agents of the organisation called name start:
// directory, or, where that is the person's home, one in it of that name.
func startDirectory(directory, name string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	here, err := os.Stat(directory)
	if err != nil {
		return "", err
	}
	if at, err := os.Stat(home); err != nil || !os.SameFile(here, at) {
		return directory, nil
	}
	return filepath.Join(directory, name), nil
}

// writeStart makes directory an organisation's, with definition. One that
// holds another definition is left as it is, and refused.
func writeStart(directory string, definition []byte) error {
	if err := os.Mkdir(directory, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	path := filepath.Join(directory, orgDefinitionFile)
	if held, err := os.ReadFile(path); err == nil {
		if !bytes.Equal(held, definition) {
			return fmt.Errorf("%s is another team's, and is left as it is", path)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicfile.WriteExclusive(path, definition, 0o644)
}
