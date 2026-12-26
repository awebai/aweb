package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// id team leave ends the selected home's membership of a hosted team: the
// service, which keeps the team's key, revokes the certificate it admitted
// this home's own key with; or, with --key-holder, of an own domain's team: the
// holder of its key does. remove-member does it for a team whose key is here.

type teamLeaveRequest struct {
	Team, Namespace, CertificateID, Service string
}

// serviceCodePattern is the shape of a code a service answers a leave or an
// organisation's change with: this client passes on no other.
var serviceCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func newTeamLeaveCmd() *cobra.Command {
	var request teamLeaveRequest
	var keyHolder bool
	cmd := &cobra.Command{
		Use:   "leave",
		Short: "End an agent's own membership of a team whose key is not here",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			leave := executeTeamLeave
			if keyHolder {
				leave = func(ctx context.Context, home standinghome.Home, request teamLeaveRequest) (teamRemoveMemberOutput, error) {
					return leaveByKeyHolder(ctx, home, request, teamServiceResolver)
				}
			}
			out, err := leave(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamRemoveMember)
		},
	}
	cmd.Flags().StringVar(&request.Team, "team", "", "Team name")
	cmd.Flags().StringVar(&request.Namespace, "namespace", "", "Namespace domain")
	cmd.Flags().StringVar(&request.CertificateID, "cert-id", "", "The certificate ID the team's service admitted this home with")
	cmd.Flags().StringVar(&request.Service, "service", "", "The API base of the team's service")
	cmd.Flags().BoolVar(&keyHolder, "key-holder", false, "Ask the holder of the team's key, on another computer, for a team of an own domain")
	return cmd
}

// executeTeamLeave asks the service once. Its answer left means the registry
// shows the certificate revoked; pending, that the service has recorded the
// leave and needs nothing more from this home's key. Anything else changes
// nothing here, and the same request may be sent again.
func executeTeamLeave(ctx context.Context, home standinghome.Home, request teamLeaveRequest) (teamRemoveMemberOutput, error) {
	var none teamRemoveMemberOutput
	team, domain := strings.TrimSpace(request.Team), awconfig.NormalizeDomain(request.Namespace)
	certificateID := strings.TrimSpace(request.CertificateID)
	if team == "" || domain == "" || certificateID == "" {
		return none, usage("--team, --namespace and --cert-id are required")
	}
	base, err := checkServiceBase(request.Service)
	if err != nil {
		return none, err
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return none, err
	}
	client, err := awid.NewWithIdentity(base, key, awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)))
	if err != nil {
		return none, err
	}
	out := teamRemoveMemberOutput{TeamID: awid.BuildTeamID(domain, team), CertificateID: certificateID}
	body, err := json.Marshal(map[string]string{"team_id": out.TeamID, "certificate_id": certificateID})
	if err != nil {
		return none, err
	}
	response, err := client.PostAgentInvitation(ctx, awid.AgentLeave, body)
	if err != nil {
		return none, fmt.Errorf("the team's service gave no answer to the leave, which may have reached it: run the same command again")
	}
	out.Status, err = endedMembership(response, "leave", out.TeamID, certificateID)
	if err != nil {
		return none, err
	}
	return out, nil
}

// endedMembership reads the service's answer to asked, a leave or a person's
// removal of their own agent: left, pending, or its refusal.
func endedMembership(response *awid.AgentInvitationHTTPResponse, asked, teamID, certificateID string) (string, error) {
	var answer struct {
		State         string `json:"state"`
		CertificateID string `json:"certificate_id"`
		Code          string `json:"code"`
	}
	decoder := json.NewDecoder(bytes.NewReader(response.Body()))
	decoder.DisallowUnknownFields()
	status := response.StatusCode()
	unknown := fmt.Errorf("the team's service answered the %s with status %d and no answer this client knows", asked, status)
	if decoder.Decode(&answer) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return "", unknown
	}
	switch {
	case status == http.StatusOK && answer.State == "left" && answer.CertificateID == certificateID,
		status == http.StatusAccepted && answer.State == "pending":
		return answer.State, nil
	case status >= 400 && serviceCodePattern.MatchString(answer.Code):
		return "", refuse(answer.Code, "the team's service refused the %s of %s: %s", asked, teamID, answer.Code)
	}
	return "", unknown
}
