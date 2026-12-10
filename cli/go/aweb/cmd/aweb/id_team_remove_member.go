package main

import (
	"context"
	"fmt"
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
// add-member. What the standing home changes:
//   - only --cert-id selects the certificate: aw's --member alias resolution
//     is not carried;
//   - a hosted team is refused before any request: aw's hosted branch posts
//     to the hosted service, which this client does not carry.

type teamRemoveMemberRequest struct {
	Team, Namespace, CertificateID string
	Registry                       string
}

// teamRemoveMemberOutput is aw's (id_team.go:76-83) for this path.
type teamRemoveMemberOutput struct {
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	CertificateID string `json:"certificate_id"`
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
				out, err := removeTeamMember(cmd.Context(), request, founderTeamController(founderHome, teamServiceResolver))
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
	return removeTeamMember(ctx, request, homeTeamController(home, request.Registry, "remove-member", resolver))
}

// removeTeamMember revokes the certificate request names, with the
// controller source selects for the team.
func removeTeamMember(ctx context.Context, request teamRemoveMemberRequest, source teamControllerSource) (teamRemoveMemberOutput, error) {
	team := strings.ToLower(strings.TrimSpace(request.Team))
	domain := awconfig.NormalizeDomain(request.Namespace)
	certificateID := strings.TrimSpace(request.CertificateID)
	if team == "" {
		return teamRemoveMemberOutput{}, fmt.Errorf("--team is required")
	}
	if domain == "" {
		return teamRemoveMemberOutput{}, fmt.Errorf("--namespace is required")
	}
	if certificateID == "" {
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
	status, err := revokeTeamCertificate(ctx, controller.registry, controller.pin, domain, team, certificateID, controller.key)
	if err != nil {
		return teamRemoveMemberOutput{}, err
	}
	return teamRemoveMemberOutput{Status: status, TeamID: teamID, CertificateID: certificateID}, nil
}

// formatTeamRemoveMember is aw's (id_team_format.go:89-106) for this path.
func formatTeamRemoveMember(v any) string {
	out := v.(teamRemoveMemberOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Team:        %s\n", out.TeamID))
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	return sb.String()
}
