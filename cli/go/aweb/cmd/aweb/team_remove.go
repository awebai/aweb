package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/termtext"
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
			"as its founder, from the main team unless --team names another; so does\n" +
			"--founder-home, from its founding's main team. In the home that holds the\n" +
			"team's key, --team names the team. A team on aweb.ai is\n" +
			"refused: its members are removed through its service.\n\n" +
			"An agent or a machine is not removed here: remove it alone with\n" +
			"aweb id team remove-member --cert-id. When a name has had more than one\n" +
			"holder, or a removal stopped part way, --cert-id names the person's\n" +
			"team certificate, and the removal binds to it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The person is always named, and a binding asked for is never
			// dropped: both are refused before a home or the registry is read.
			request.Member = strings.TrimSpace(args[0])
			if request.Member == "" {
				return usage("name the person: their name in the team, or their address")
			}
			request.CertificateID = strings.TrimSpace(request.CertificateID)
			if cmd.Flags().Changed("cert-id") && request.CertificateID == "" {
				return usage("--cert-id is empty: give the person's certificate, or leave it out")
			}
			request.personOnly = true
			if !cmd.Flags().Changed("founder-home") && request.Registry == "" {
				home, founded, err := founderTeam(cmd, team)
				if err != nil {
					return err
				}
				if home != "" {
					founderHome, team = home, founded
				}
			}
			if strings.TrimSpace(team) == "" && cmd.Flags().Changed("founder-home") {
				// The founder home's main team, as with no --founder-home.
				if err := founderHomeSelection(cmd); err != nil {
					return err
				}
				main, err := orgcreate.FoundedMainTeam(founderHome)
				if err != nil {
					return err
				}
				if main == "" {
					return usage("%s holds no main team: name the team, with --team NAME:DOMAIN", founderHome)
				}
				team = main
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
	cmd.Flags().StringVar(&team, "team", "", "The team, as name:domain (on the machine you made your organization on, or with --founder-home, its main team by default)")
	cmd.Flags().StringVar(&request.CertificateID, "cert-id", "", "The person's team certificate, when their name has had more than one holder or a removal stopped part way")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The team's registry, when this home records none for it")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Remove from an own-domain founding's team with the key its founder home keeps")
	return cmd
}

// memberNamed is the one member of roster whose name in the team, or whose
// address, is who, compared without case. An active member is meant; when
// only one revoked member has the name, it is found, so a removal that
// stopped part way can be run again and finish. None is refused, naming who
// is there. More than one, an active holder beside a revoked one included,
// is refused naming their certificates: the name could be either, as the
// registry gives a revoked member's name to someone new. A certificateID
// binds the choice: it is that member, and it must have the name.
func memberNamed(roster []awid.RegistryCertificate, who, certificateID string) (awid.RegistryCertificate, error) {
	who = strings.TrimSpace(who)
	if who == "" {
		return awid.RegistryCertificate{}, usage("name the person: their name in the team, or their address")
	}
	named := func(member awid.RegistryCertificate) bool {
		return strings.EqualFold(strings.TrimSpace(member.Alias), who) || strings.EqualFold(strings.TrimSpace(member.MemberAddress), who)
	}
	if certificateID = strings.TrimSpace(certificateID); certificateID != "" {
		for _, member := range roster {
			if member.CertificateID == certificateID && named(member) {
				return member, nil
			}
		}
		return awid.RegistryCertificate{}, usage("the certificate %s is not %s's in the team", certificateID, who)
	}
	var matched []awid.RegistryCertificate
	var names []string
	for _, member := range roster {
		if strings.TrimSpace(member.RevokedAt) == "" {
			names = append(names, termtext.Line(member.Alias))
		}
		if named(member) {
			matched = append(matched, member)
		}
	}
	switch len(matched) {
	case 1:
		return matched[0], nil
	case 0:
		slices.SortStableFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		return awid.RegistryCertificate{}, usage("no member named %s is in the team; its members are %s", who, strings.Join(names, ", "))
	}
	slices.SortFunc(matched, func(a, b awid.RegistryCertificate) int { return strings.Compare(a.CertificateID, b.CertificateID) })
	var holders []string
	for _, member := range matched {
		state := "active"
		if revoked := strings.TrimSpace(member.RevokedAt); revoked != "" {
			state = "revoked " + revoked
		}
		holders = append(holders, termtext.Line(fmt.Sprintf("%s (%s)", member.CertificateID, state)))
	}
	return awid.RegistryCertificate{}, usage("%d members are named %s: %s; name one with --cert-id", len(matched), who, strings.Join(holders, ", "))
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
