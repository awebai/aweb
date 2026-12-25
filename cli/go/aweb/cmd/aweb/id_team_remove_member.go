package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// id team remove-member is aw's exact-certificate path of runTeamRemoveMember
// (cli/go/cmd/aw/id_team.go:2570-2662 at 8a93651be7) on the standing home:
// the home holding the team's current key revokes one registered team
// certificate at the team's pinned registry (docs/awid-sot.md, Revocation).
// It writes nothing to the home. The team key and the pin are chosen as for
// add-member. Removing a person also revokes the members that answer to
// them (id_team_remove_person.go). What the standing home changes:
//   - only --cert-id selects the certificate: aw's --member alias resolution
//     is not carried;
//   - a hosted team is refused before any request: aw's hosted branch posts
//     to the hosted service, which this client does not carry.

type teamRemoveMemberRequest struct {
	Team, Namespace, CertificateID string
	Registry                       string
	// Member is team remove's person, by name or address, found in the
	// team's roster (memberNamed); a CertificateID with it binds the choice.
	// Only a person is removed this way.
	Member string
	// personOnly is team remove: the member is found by Member (with
	// CertificateID binding it) and must be a person, never an agent,
	// a machine or a local member alone.
	personOnly bool
	// agentLeaving is an agent's own leave: its one certificate, which no
	// other member answers to.
	agentLeaving bool
}

// teamRemoveMemberOutput is aw's (id_team.go:76-83) for this path.
// Agents, Unattributed and Removal are the person's removal
// (id_team_remove_person.go).
type teamRemoveMemberOutput struct {
	Status        string              `json:"status"`
	TeamID        string              `json:"team_id"`
	CertificateID string              `json:"certificate_id"`
	Agents        []teamRemovedMember `json:"agents,omitempty"`
	Unattributed  []teamRemovedMember `json:"unattributed,omitempty"`
	Removal       string              `json:"removal,omitempty"`
	// MemberKeyGone says that the leaving agent's own key is lost, so its
	// person asked in its place.
	MemberKeyGone bool `json:"member_key_gone,omitempty"`
}

func newTeamRemoveMemberCmd() *cobra.Command {
	var request teamRemoveMemberRequest
	var founderHome string
	cmd := &cobra.Command{
		Use:   "remove-member",
		Short: "Remove a member by revoking its exact team certificate",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("founder-home") {
				if err := founderHomeSelection(cmd); err != nil {
					return err
				}
				out, err := removeTeamMember(cmd.Context(), request, founderTeamController(founderHome, teamServiceResolver), teamServiceResolver)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamRemoveMember)
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamRemoveMember(cmd.Context(), home, request, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamRemoveMember)
		},
	}
	cmd.Flags().StringVar(&request.Team, "team", "", "Team name")
	cmd.Flags().StringVar(&request.Namespace, "namespace", "", "Namespace domain")
	cmd.Flags().StringVar(&request.CertificateID, "cert-id", "", "The certificate ID to revoke")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The team's registry, when this home records none for it")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Sign with the admin team key an own-domain founding's home retained")
	return cmd
}

// executeTeamRemoveMember revokes the certificate request names, with the
// team key home holds (homeTeamController).
func executeTeamRemoveMember(ctx context.Context, home standinghome.Home, request teamRemoveMemberRequest, resolver awid.TXTResolver) (teamRemoveMemberOutput, error) {
	return removeTeamMember(ctx, request, homeTeamController(home, request.Registry, "remove-member", resolver), resolver)
}

// removeTeamMember revokes the certificate request names, with the
// controller source selects for the team.
func removeTeamMember(ctx context.Context, request teamRemoveMemberRequest, source teamControllerSource, resolver awid.TXTResolver) (teamRemoveMemberOutput, error) {
	team := strings.ToLower(strings.TrimSpace(request.Team))
	domain := awconfig.NormalizeDomain(request.Namespace)
	certificateID := strings.TrimSpace(request.CertificateID)
	if team == "" {
		return teamRemoveMemberOutput{}, fmt.Errorf("--team is required")
	}
	if domain == "" {
		return teamRemoveMemberOutput{}, fmt.Errorf("--namespace is required")
	}
	if certificateID == "" && !request.personOnly {
		return teamRemoveMemberOutput{}, fmt.Errorf("--cert-id is required")
	}
	teamID := awid.BuildTeamID(domain, team)
	if isAwebHostedNamespace(domain) {
		return teamRemoveMemberOutput{}, fmt.Errorf("team %s is hosted: its members are removed through the hosted service, which this client does not carry", teamID)
	}
	controller, _, release, err := source(ctx, domain, team)
	if err != nil {
		return teamRemoveMemberOutput{}, err
	}
	defer release()
	// The whole roster, revoked certificates included: a rerun after a
	// failed revocation finds the removed person and finishes.
	roster, err := controller.registry.ListCertificates(ctx, controller.pin, domain, team, false, controller.key)
	if status, ok := awid.HTTPStatusCode(err); ok && status == http.StatusForbidden && request.personOnly {
		return teamRemoveMemberOutput{}, fmt.Errorf("the team's members could not be listed, so %s cannot be found: only the team's key lists them: %w", strings.TrimSpace(request.Member), err)
	}
	if status, ok := awid.HTTPStatusCode(err); ok && status == http.StatusForbidden {
		// The registry reads a team-key-signed roster for the team's key
		// alone: with another key, its own refusal of the revocation says so.
		if _, revokeErr := revokeTeamCertificate(ctx, controller.registry, controller.pin, domain, team, certificateID, controller.key); revokeErr != nil {
			return teamRemoveMemberOutput{}, revokeErr
		}
		return teamRemoveMemberOutput{}, fmt.Errorf("the certificate %s is revoked, but the team's members could not be listed to find those who answer to it: %w", certificateID, err)
	}
	if err != nil {
		return teamRemoveMemberOutput{}, fmt.Errorf("list the team's members: %w", err)
	}
	if request.personOnly {
		member, err := memberNamed(roster, request.Member, certificateID)
		if err != nil {
			return teamRemoveMemberOutput{}, err
		}
		certificateID = member.CertificateID
	}
	var plan personRemoval
	person := false
	for _, member := range roster {
		if member.CertificateID == certificateID && strings.TrimSpace(member.MemberDIDAW) != "" && !request.agentLeaving {
			if plan, person, err = planPersonRemoval(ctx, controller, domain, team, member, roster, resolver); err != nil {
				return teamRemoveMemberOutput{}, err
			}
		}
	}
	again := "run the same command again to finish the removal"
	if request.personOnly {
		who := strings.TrimSpace(request.Member)
		// team remove takes out a person, never an agent or machine alone;
		// and its continuation names the certificate, as the name could
		// come to mean someone else.
		if !person {
			return teamRemoveMemberOutput{}, usage("%s is not a person in the team: certificate %s is an agent, a machine or a local member; to remove it alone, run aweb id team remove-member --cert-id %s", who, certificateID, certificateID)
		}
		again = fmt.Sprintf("run the same command again with --cert-id %s to finish the removal", certificateID)
	}
	status, err := revokeTeamCertificate(ctx, controller.registry, controller.pin, domain, team, certificateID, controller.key)
	if err != nil {
		return teamRemoveMemberOutput{}, err
	}
	out := teamRemoveMemberOutput{Status: status, TeamID: teamID, CertificateID: certificateID, Unattributed: plan.unattributed}
	for _, agent := range plan.agents {
		agentStatus, err := revokeTeamCertificate(ctx, controller.registry, controller.pin, domain, team, agent.CertificateID, controller.key)
		if err != nil {
			return out, fmt.Errorf("the person's certificate is %s, but their member %s (%s) is still in the team: %w; %s", status, agent.Alias, agent.CertificateID, err, again)
		}
		out.Agents = append(out.Agents, teamRemovedMember{Alias: agent.Alias, CertificateID: agent.CertificateID, Status: agentStatus})
	}
	if person && len(out.Unattributed) > 0 {
		out.Removal = removalPartial
	}
	return out, nil
}

// formatTeamRemoveMember is aw's (id_team_format.go:89-106) for this path.
func formatTeamRemoveMember(v any) string {
	out := v.(teamRemoveMemberOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Team:        %s\n", out.TeamID))
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	for _, agent := range out.Agents {
		sb.WriteString(fmt.Sprintf("Also %s, as it answers to this person: %s (%s)\n", agent.Status, agent.Alias, agent.CertificateID))
	}
	if len(out.Unattributed) > 0 {
		// Each comes with the whole exact-certificate command: the team
		// is this removal's, and the authority the one used here. The
		// service refuses an agent whose verified chain answers to the
		// removed person (aweb-adyx.43.16, answering_person.py) once the
		// team's revocations it caches show the removal, so such a member
		// is no longer accepted though its certificate stands; one
		// that answers to nobody removed, such as a teammate's, still is.
		sb.WriteString("These members' certificates stay active, as the registry does not tie them to this person. Any of them that answers to this person is no longer accepted by the team: its requests are refused once the team's service sees the removal. Once you have confirmed one is theirs, remove it from the same home, with the --founder-home or --registry you gave here, if any:\n")
		namespace, team, _ := awid.ParseTeamID(out.TeamID)
		for _, member := range out.Unattributed {
			sb.WriteString(fmt.Sprintf("  %s (%s): %s\n", member.Alias, member.CertificateID, member.Reason))
			sb.WriteString(fmt.Sprintf("    aweb id team remove-member --team %s --namespace %s --cert-id %s\n", team, namespace, member.CertificateID))
		}
	}
	if out.Removal != "" {
		sb.WriteString(fmt.Sprintf("Removal:     %s\n", out.Removal))
	}
	return sb.String()
}
