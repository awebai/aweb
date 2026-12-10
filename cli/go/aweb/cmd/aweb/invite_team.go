package main

import (
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// invitedTeam is the team selected invites into when they name none: the
// one ordinary team they are in among the organisations they can invite for,
// which is admission's when it is given and every one whose admin team they
// are in otherwise.
func invitedTeam(selected *humanParent, admission string) (string, error) {
	state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", usage("you are in no team yet; make an organisation with `aweb org create NAME`, or join one with `aweb team join`")
	}
	if err != nil {
		return "", err
	}
	var teams []string
	for _, membership := range state.Memberships {
		domain, name, err := awid.ParseTeamID(membership.TeamID)
		if err != nil {
			return "", err
		}
		admits := awid.BuildTeamID(domain, "admin")
		if admission != "" {
			if of, _, err := awid.ParseTeamID(admission); err != nil || of != domain {
				continue
			}
			admits = admission
		}
		if name != "admin" && membership.TeamID != admits && state.Membership(admits) != nil {
			teams = append(teams, membership.TeamID)
		}
	}
	slices.Sort(teams)
	switch len(teams) {
	case 0:
		return "", usage("say which team to invite them into, with --team TEAM:DOMAIN")
	case 1:
		return teams[0], nil
	}
	return "", usage("you are in several teams; say which to invite them into, with --team: %s", strings.Join(teams, ", "))
}
