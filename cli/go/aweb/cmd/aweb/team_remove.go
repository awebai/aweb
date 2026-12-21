package main

import (
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// team remove takes a person out of a team by the name they have in it, or
// their address, with no certificate ID (product spec Appendix H, "Let
// people in and out"; aweb-adyx.11.11). It is remove-member's removal
// (id_team_remove_member.go): the person's certificate is revoked, and so is
// every member that answers to them (id_team_remove_person.go). The member
// is found in the team's roster, which the team's key reads.
func newTeamRemoveCmd() *cobra.Command {
	var request teamRemoveMemberRequest
	var team, founderHome string
	cmd := &cobra.Command{
		Use:   "remove <name | address>",
		Short: "Remove a person from a team, and their agents with them",
		Long: "Remove a person from a team by the name they have in it, or their address:\n\n" +
			"  aweb team remove bob\n\n" +
			"Their agents go with them: every member of the team that answers to them is\n" +
			"removed too. A person who still owns one of the team's permanent agents is\n" +
			"not removed until the team names another owner.\n\n" +
			"On your own domain, on the machine you made your organization on, you remove\n" +
			"as its founder, from the main team unless --team names another. In the home\n" +
			"that holds the team's key, --team names the team. A team on aweb.ai is\n" +
			"refused: its members are removed through its service.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			request.Member = args[0]
			if !cmd.Flags().Changed("founder-home") && request.Registry == "" {
				home, founded, err := founderTeam(cmd, team)
				if err != nil {
					return err
				}
				if home != "" {
					founderHome, team = home, founded
				}
			}
			if strings.TrimSpace(team) == "" {
				return usage("--team is required: the team, as name:domain")
			}
			domain, name, err := awid.ParseTeamID(team)
			if err != nil {
				return usage("--team: %v", err)
			}
			request.Team, request.Namespace = name, domain
			var out teamRemoveMemberOutput
			if founderHome != "" || cmd.Flags().Changed("founder-home") {
				if err := founderHomeSelection(cmd); err != nil {
					return err
				}
				out, err = removeTeamMember(cmd.Context(), request, founderTeamController(founderHome, teamServiceResolver), teamServiceResolver)
			} else {
				home, homeErr := selectedHome(cmd)
				if homeErr != nil {
					return homeErr
				}
				out, err = removeTeamMember(cmd.Context(), request, homeTeamController(home, request.Registry, "team remove", teamServiceResolver), teamServiceResolver)
			}
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamRemoveMember)
		},
	}
	cmd.Flags().StringVar(&team, "team", "", "The team, as name:domain (on the machine you made your organization on, its main team by default)")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The team's registry, when this home records none for it")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Remove from an own-domain founding's team with the key its founder home keeps")
	return cmd
}

// memberNamed is the one member of roster whose name in the team, or whose
// address, is who. An active member is meant; a name that only a revoked
// member has finds it, so a removal that stopped part way can be run again
// and finish. None, or more than one, is refused, naming who is there.
func memberNamed(roster []awid.RegistryCertificate, who string) (awid.RegistryCertificate, error) {
	who = strings.TrimSpace(who)
	if who == "" {
		return awid.RegistryCertificate{}, usage("name the person: their name in the team, or their address")
	}
	var active, revoked []awid.RegistryCertificate
	var names []string
	for _, member := range roster {
		if strings.TrimSpace(member.RevokedAt) == "" {
			names = append(names, member.Alias)
		}
		if !strings.EqualFold(strings.TrimSpace(member.Alias), who) && !strings.EqualFold(strings.TrimSpace(member.MemberAddress), who) {
			continue
		}
		if strings.TrimSpace(member.RevokedAt) == "" {
			active = append(active, member)
		} else {
			revoked = append(revoked, member)
		}
	}
	matched := active
	if len(matched) == 0 {
		matched = revoked
	}
	switch len(matched) {
	case 1:
		return matched[0], nil
	case 0:
		slices.Sort(names)
		return awid.RegistryCertificate{}, usage("no member named %s is in the team; its members are %s", who, strings.Join(names, ", "))
	}
	var ids []string
	for _, member := range matched {
		ids = append(ids, member.CertificateID)
	}
	return awid.RegistryCertificate{}, usage("%d members are named %s, with certificates %s: remove one with `aweb id team remove-member --cert-id`", len(matched), who, strings.Join(ids, ", "))
}

// founderTeam is the founder's home and the team it removes from or invites
// into, when the person selected on this machine is the founder of team's
// organization and no home is selected; otherwise both are empty. An empty
// team is the main team.
func founderTeam(cmd *cobra.Command, team string) (string, string, error) {
	request := teamInviteRequest{Team: team}
	home, err := founderInvites(cmd, &request)
	if err != nil || home == "" {
		return "", "", err
	}
	return home, request.Team, nil
}
