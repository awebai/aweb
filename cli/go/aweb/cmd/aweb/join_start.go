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
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"gopkg.in/yaml.v3"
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
	fmt.Fprintf(errOut, "To run agents of yours on this computer:\n\n%s  aweb machine add\n%s\n", enter, foundercli.FirstAgent())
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
		if !orgcreate.IsDefinition(held, orgcreate.WithReports(definition)) {
			return fmt.Errorf("%s is another team's, and is left as it is", path)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicfile.WriteExclusive(path, definition, 0o644)
}

// codeMachineStartDirectory refuses a team no directory can be made or used
// for on this machine, and codeDefinitionTeamUnlisted one the person's own
// definition there does not list.
const (
	codeMachineStartDirectory  = "machine_start_directory"
	codeDefinitionTeamUnlisted = "definition_team_unlisted"
)

// machineStartDirectory is the organisation's directory this machine starts
// its owner's agents of teamID in, when nobody has sat at it to make one
// (aweb-aein.27): the one startJoined leaves a person, in the home, named
// after the organisation, with the same definition. own says the definition
// there is the machine's: what aweb writes and nobody has touched
// (untouchedDefinition). To its own it adds a team it does not list yet.
// Any other definition of that organisation is the person's, and is never
// written: a team it lists starts there, and one it does not is refused. A
// directory of another organisation is never used.
func machineStartDirectory(teamID string) (directory string, own bool, err error) {
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil || team == "admin" || !teamNameInFile.MatchString(team) {
		return "", false, refuse(codeMachineStartDirectory, "No directory can be made to start agents of %s in: it is not a team of an organization that agents join.", teamID)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, err
	}
	name, _, _ := strings.Cut(domain, ".")
	if directory, err = startDirectory(home, name); err != nil {
		return "", false, err
	}
	// The directory is one of its own in the home: through a link there,
	// the machine would make or write a definition somewhere else.
	if at, err := os.Lstat(directory); err == nil && !at.IsDir() {
		return "", false, refuse(codeMachineStartDirectory, "%s is a link or a file, not a directory of its own, so agents of %s are not started in it.", directory, domain)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	path := filepath.Join(directory, orgDefinitionFile)
	at, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := writeStart(directory, orgcreate.TeamsDefinition(name, domain, team)); err != nil {
			return "", false, err
		}
		return directory, true, nil
	}
	if err != nil {
		return "", false, err
	}
	held, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	var file struct {
		Organization string                    `yaml:"organization"`
		Teams        map[string]map[string]any `yaml:"teams"`
	}
	if err := yaml.Unmarshal(held, &file); err != nil || file.Organization != domain {
		return "", false, refuse(codeMachineStartDirectory, "%s is not a definition of %s, so its agents are not started in %s.", path, domain, directory)
	}
	_, listed := file.Teams[team]
	// A definition that is a link is never the machine's to write.
	with := untouchedDefinition(held, name, domain)
	own = at.Mode().IsRegular() && with != nil
	switch {
	case listed:
		return directory, own, nil
	case !own:
		return "", false, refuse(codeDefinitionTeamUnlisted, "%s does not list the team %s. It is your own definition, so aweb did not change it: add %s to its teams, with the souls it offers, and start the agent again.", path, team, team)
	}
	return directory, true, atomicfile.Write(path, with(team), 0o644)
}

// untouchedDefinition is whether held is what aweb writes for the teams that it
// lists, in its order: the file of a team join or of this machine, or that of
// org create, which has report-agents. It gives the same file with one team
// more, or nil when the file is a person's.
func untouchedDefinition(held []byte, name, domain string) (with func(team string) []byte) {
	teams := machineDefinitionTeams(held)
	if teams == nil {
		return nil
	}
	plain := func(teams ...string) []byte { return orgcreate.TeamsDefinition(name, domain, teams...) }
	reporting := func(teams ...string) []byte { return orgcreate.WithReports(plain(teams...)) }
	for _, write := range []func(...string) []byte{plain, reporting} {
		if bytes.Equal(held, write(teams...)) {
			return func(team string) []byte { return write(append(teams, team)...) }
		}
	}
	return nil
}

// machineTeamLine is a team's line in a definition the machine wrote.
var machineTeamLine = regexp.MustCompile(`^  ([a-z0-9]+(?:-[a-z0-9]+)*): \{souls: \[` + orgcreate.FirstSoul + `\]\}$`)

// machineDefinitionTeams is the teams, in order, of the lines of definition
// that are a team's as the machine writes it, or nil when it has none.
func machineDefinitionTeams(definition []byte) []string {
	var teams []string
	for _, line := range strings.Split(string(definition), "\n") {
		if found := machineTeamLine.FindStringSubmatch(line); found != nil {
			teams = append(teams, found[1])
		}
	}
	return teams
}
