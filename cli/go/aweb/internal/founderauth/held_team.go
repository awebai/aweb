package founderauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

// The service acts for a person whose key it holds, in their signed-in
// session, where their own client would sign as them (the person model,
// "whoever holds the key runs the person's client"). These are the reads and
// the one act `aweb spawn` needs of such a person: the wire is agreed with
// the service. Each is only for a team the session's person is a current
// member of, which the service reads at the registry when asked.

// teamPath is the session's path for teamID's tail.
func (p *Profile) teamPath(teamID, tail string) (string, error) {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil || awid.BuildTeamID(domain, name) != teamID {
		return "", refusal("team_id_invalid", "The team must be named by its canonical ID, name:domain.")
	}
	return p.sessionPath("/teams/" + url.PathEscape(teamID) + tail)
}

// HeldMembership is the held person's own current certificate of teamID, as
// registered, and the bytes the registry serves it in. The service's word
// is not trusted for it: CurrentMembership checks it at the registry.
func (p *Profile) HeldMembership(ctx context.Context, teamID string) (*awid.TeamCertificate, string, error) {
	path, err := p.teamPath(teamID, "/membership")
	if err != nil {
		return nil, "", err
	}
	var answer struct {
		Certificate string `json:"certificate"`
	}
	if err := p.do(ctx, http.MethodGet, path, nil, false, &answer); err != nil {
		return nil, "", notAMember(err, teamID)
	}
	certificate, err := awid.DecodeTeamCertificateHeader(answer.Certificate)
	held := p.Held()
	if err != nil || held == nil || certificate.Team != teamID || certificate.MemberDIDAW != held.ID || certificate.MemberDIDKey != held.Key {
		return nil, "", refusal("membership_answer_invalid", "The service's answer is not your certificate of "+teamID+"; nothing was changed.")
	}
	return certificate, answer.Certificate, nil
}

// notAMember names the service's refusal of a team the person is not in.
func notAMember(err error, teamID string) error {
	var refused *Error
	if errors.As(err, &refused) && refused.Code == "not_a_member" {
		return refusal("team_membership_missing", "You are not a member of "+teamID+".")
	}
	return err
}

// HeldMembers is teamID's roster as the registry lists it to a member, the
// revoked included, read by the service as the held person. It is the
// service's word: nothing here can read a private team's roster without the
// person's key. Rows of another team are refused.
func (p *Profile) HeldMembers(ctx context.Context, teamID string) ([]awid.RegistryCertificate, error) {
	path, err := p.teamPath(teamID, "/members")
	if err != nil {
		return nil, err
	}
	var answer struct {
		Members []awid.RegistryCertificate `json:"members"`
	}
	if err := p.do(ctx, http.MethodGet, path, nil, false, &answer); err != nil {
		return nil, notAMember(err, teamID)
	}
	for _, row := range answer.Members {
		if row.TeamID != teamID || row.CertificateID == "" || row.Alias == "" || row.MemberDIDKey == "" {
			return nil, refusal("members_answer_invalid", "The service's answer is not the members of "+teamID+".")
		}
	}
	return answer.Members, nil
}

// HeldTeamApps are the IDs of the apps that teamID has installed and its
// agents can use, read by the service as the held person. An answer that does
// not hold the list is refused: a team without apps has an empty one.
func (p *Profile) HeldTeamApps(ctx context.Context, teamID string) ([]string, error) {
	answer, err := p.teamApps(ctx, teamID)
	return answer.Apps, err
}

// HeldTeamAppsPage is the address of the service's page on which the held
// person adds and removes teamID's apps, "" where the service has none. It is
// at the service that the person signed in at, with no query, which the caller
// adds, or refused.
func (p *Profile) HeldTeamAppsPage(ctx context.Context, teamID string) (string, error) {
	answer, err := p.teamApps(ctx, teamID)
	if err != nil || answer.PageURL == "" {
		return "", err
	}
	page, err := url.Parse(answer.PageURL)
	if err != nil || page.User != nil || page.RawQuery != "" || page.ForceQuery || strings.Contains(answer.PageURL, "#") || page.Scheme+"://"+page.Host != p.state.Origin {
		return "", refusal("apps_answer_invalid", "The service names a page for the apps of "+teamID+" that is not its own.")
	}
	return page.String(), nil
}

type teamAppsAnswer struct {
	TeamID  string   `json:"team_id"`
	Apps    []string `json:"apps"`
	PageURL string   `json:"page_url"`
}

func (p *Profile) teamApps(ctx context.Context, teamID string) (teamAppsAnswer, error) {
	path, err := p.teamPath(teamID, "/apps")
	if err != nil {
		return teamAppsAnswer{}, err
	}
	var answer teamAppsAnswer
	if err := p.do(ctx, http.MethodGet, path, nil, false, &answer); err != nil {
		return teamAppsAnswer{}, notAMember(err, teamID)
	}
	if answer.TeamID != teamID || answer.Apps == nil || slices.Contains(answer.Apps, "") {
		return teamAppsAnswer{}, refusal("apps_answer_invalid", "The service's answer is not the apps of "+teamID+".")
	}
	return answer, nil
}

// AgentInvitation is the service's answer about an invitation the held
// person asked it to mint for one of their agents.
type AgentInvitation struct {
	// State is pending, issued or refused.
	State string
	// ID names the asking, to read it again.
	ID string
	// Token is the invitation's bearer token, answered once, when asked.
	Token string
	// Invitation is the team server's answer to the mint, less its token.
	Invitation json.RawMessage
	// Code is why the team's service or the registry refused.
	Code string
}

var agentInvitationID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// AskAgentInvitation asks the service to mint teamID's invitation for the
// agent mint names, signing as the held person, a member of the team. mint
// is the body the team's server takes, unchanged
// (agentinvitation.BuildMint). The token is answered here once and the
// service keeps only its digest; it opens nothing until the invitation is
// issued. An asking for the same agent that is not yet settled is
// already_asking.
func (p *Profile) AskAgentInvitation(ctx context.Context, teamID string, mint json.RawMessage) (AgentInvitation, error) {
	path, err := p.teamPath(teamID, "/agent-invitations")
	if err != nil {
		return AgentInvitation{}, err
	}
	var answer agentInvitationAnswer
	if err := p.do(ctx, http.MethodPost, path, mint, false, &answer); err != nil {
		return AgentInvitation{}, notAMember(err, teamID)
	}
	if answer.State != "pending" || !agentInvitationID.MatchString(answer.ID) || answer.Token == "" {
		return AgentInvitation{}, refusal("invitation_answer_invalid", "The service's answer is not an invitation being made; nothing was written.")
	}
	return AgentInvitation{State: answer.State, ID: answer.ID, Token: answer.Token}, nil
}

// AgentInvitationAsked reads the asking id of teamID again.
func (p *Profile) AgentInvitationAsked(ctx context.Context, teamID, id string) (AgentInvitation, error) {
	if !agentInvitationID.MatchString(id) {
		return AgentInvitation{}, refusal("invitation_answer_invalid", "The service named no invitation to read.")
	}
	path, err := p.teamPath(teamID, "/agent-invitations/"+id)
	if err != nil {
		return AgentInvitation{}, err
	}
	var answer agentInvitationAnswer
	if err := p.do(ctx, http.MethodGet, path, nil, false, &answer); err != nil {
		return AgentInvitation{}, err
	}
	switch {
	case answer.State == "pending":
	case answer.State == "issued" && len(answer.Invitation) > 0:
	case answer.State == "refused" && serviceCode.MatchString(answer.Code):
	default:
		return AgentInvitation{}, refusal("invitation_answer_invalid", "The service's answer is not an invitation this client knows; nothing was written.")
	}
	return AgentInvitation{State: answer.State, ID: id, Invitation: answer.Invitation, Code: answer.Code}, nil
}

type agentInvitationAnswer struct {
	State      string          `json:"state"`
	ID         string          `json:"id"`
	Token      string          `json:"token"`
	Invitation json.RawMessage `json:"invitation"`
	Code       string          `json:"code"`
}
