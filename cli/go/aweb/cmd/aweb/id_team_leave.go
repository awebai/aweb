package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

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
				leave = leaveByKeyHolder
			}
			out, err := leave(cmd.Context(), home, request, teamServiceResolver)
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
// nothing here, and the same request may be sent again. A home whose key is
// lost can sign no leave: the person in use here, whose agent it is, asks in
// its place (removeOwnAgent).
func executeTeamLeave(ctx context.Context, home standinghome.Home, request teamLeaveRequest, resolver awid.TXTResolver) (teamRemoveMemberOutput, error) {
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
	out := teamRemoveMemberOutput{TeamID: awid.BuildTeamID(domain, team), CertificateID: certificateID}
	if standinghome.SigningKeyGone(home) {
		out.MemberKeyGone = true
		if out.Status, err = removeOwnAgent(ctx, base, out.TeamID, certificateID, resolver); err != nil {
			return none, err
		}
		return out, nil
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return none, err
	}
	client, err := awid.NewWithIdentity(base, key, awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)))
	if err != nil {
		return none, err
	}
	if out.Status, err = askLeave(ctx, client, awid.AgentLeave, out.TeamID, certificateID); err != nil {
		return none, err
	}
	return out, nil
}

// askLeave asks the service, with client, to end the membership
// certificateID of teamID, by operation: the agent's own leave, or its
// removal by its person. It answers left or pending.
func askLeave(ctx context.Context, client *awid.Client, operation awid.AgentInvitationOperation, teamID, certificateID string) (string, error) {
	body, err := json.Marshal(map[string]string{"team_id": teamID, "certificate_id": certificateID})
	if err != nil {
		return "", err
	}
	response, err := client.PostAgentInvitation(ctx, operation, body)
	if err != nil {
		return "", fmt.Errorf("the team's service gave no answer to the leave, which may have reached it: run the same command again")
	}
	var answer struct {
		State         string `json:"state"`
		CertificateID string `json:"certificate_id"`
		Code          string `json:"code"`
	}
	decoder := json.NewDecoder(bytes.NewReader(response.Body()))
	decoder.DisallowUnknownFields()
	status := response.StatusCode()
	unknown := fmt.Errorf("the team's service answered the leave with status %d and no answer this client knows", status)
	if decoder.Decode(&answer) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return "", unknown
	}
	switch {
	case status == http.StatusOK && answer.State == "left" && answer.CertificateID == certificateID,
		status == http.StatusAccepted && answer.State == "pending":
		return answer.State, nil
	case status >= 400 && serviceCodePattern.MatchString(answer.Code):
		return "", refuse(answer.Code, "the team's service refused the leave of %s: %s", teamID, answer.Code)
	}
	return "", unknown
}

// ownAgentRefusals says why a team's service did not remove a person's own
// agent (removeOwnAgent), by its codes.
var ownAgentRefusals = map[string]string{
	"membership_unknown":           "the team's service knows no agent of yours under this certificate",
	"agent_not_attributable":       "the team's service cannot tell whose agent this is, so somebody who manages the organization's members has to remove it",
	"roster_reduction_unavailable": "the team's service does not remove agents from the organization's admin team yet",
	"team_not_in_service_custody":  "the team's service does not keep this team's key, so it cannot remove anybody from it",
	"not_a_person":                 "the team's service does not take you for a person of the team",
	"starter_not_a_current_member": "you are not in the team now, so somebody who manages the organization's members has to remove it",
	"evidence_unavailable":         "the team's service could not check now whose agent this is; run the same command again",
	"scope_missing":                "your sign-in on this computer may not take your agents out of your teams; sign out and in again, then run the same command",
}

// removeOwnAgent ends the membership certificateID of teamID at its hosted
// service base, that of an agent whose key is lost, as the person in use
// here, whose agent it is: with their key, or through their sign-in when the
// service holds it. The service checks at the registry that the agent
// answers to them.
func removeOwnAgent(ctx context.Context, base, teamID, certificateID string, resolver awid.TXTResolver) (string, error) {
	p, err := personInUse()
	if err != nil {
		return "", fmt.Errorf("this agent's key is gone, so its person removes it from the team: %w", err)
	}
	state, err := byCustody(ctx, p, resolver, func(held servedPerson) (string, error) {
		return untilLeft(ctx, func() (string, error) { return held.signIn.RemoveAgent(ctx, teamID, certificateID) })
	}, func() (string, error) {
		client, done, err := personAtTeamService(ctx, p, teamID, base, "remove an agent of yours from "+teamID, resolver)
		if err != nil {
			return "", err
		}
		defer done()
		return untilLeft(ctx, func() (string, error) { return askLeave(ctx, client, awid.AgentRemoval, teamID, certificateID) })
	})
	for code, words := range ownAgentRefusals {
		if refusalCodeIs(err, code) {
			return "", refuse(code, "this agent's key is gone, and it was not removed: %s", words)
		}
	}
	return state, err
}

// ownRemovalWait is how long a removal the service has recorded is waited for,
// and ownRemovalPoll how often it is asked again. A retire gives its commands
// 30 s.
var ownRemovalWait, ownRemovalPoll = 15 * time.Second, 3 * time.Second

// untilLeft asks, and asks again while the answer is pending and the wait
// lasts. It asks within one signing session, so a person whose key needs a
// passphrase types it once.
func untilLeft(ctx context.Context, ask func() (string, error)) (string, error) {
	until := time.Now().Add(ownRemovalWait)
	for {
		state, err := ask()
		if err != nil || state != "pending" || time.Until(until) <= ownRemovalPoll {
			return state, err
		}
		timer := time.NewTimer(ownRemovalPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return state, nil
		case <-timer.C:
		}
	}
}

// refusalCodeIs reports whether err is a refusal of code, of this client or of
// a service it asked.
func refusalCodeIs(err error, code string) bool {
	var refused *refusal
	return hasErrorCode(err, code) || (errors.As(err, &refused) && refused.code == code)
}
