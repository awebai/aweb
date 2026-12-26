package founderauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/awebai/aw/aweb/awid"
)

// TeamInvitationClaim is the service's inspect answer for an address team
// invitation, returned only to a session whose account verified the invited
// address. AliasHint is the name the inviter proposes, when they give one.
type TeamInvitationClaim struct {
	InviteID  string  `json:"invite_id"`
	TeamID    string  `json:"team_id"`
	ServerURL string  `json:"server_url"`
	AliasHint *string `json:"alias_hint"`
	ExpiresAt string  `json:"expires_at"`
	Status    string  `json:"status"`
}

// TeamAdmission is the service's answer to an acceptance: "unsettled" while
// the original admission is pending, and "admitted" only after the
// registry's current read of its original certificate.
type TeamAdmission struct {
	Status            string `json:"status"`
	InviteID          string `json:"invite_id"`
	AdmissionID       string `json:"admission_id"`
	CertificateID     string `json:"certificate_id"`
	TeamID            string `json:"team_id"`
	ServerURL         string `json:"server_url"`
	SubjectID         string `json:"subject_id"`
	SubjectDIDKey     string `json:"subject_did_key"`
	IdentityScope     string `json:"identity_scope"`
	Name              string `json:"name"`
	TeamCert          string `json:"team_cert"`
	CertificateStatus string `json:"certificate_status"`
	RetryAfterSeconds int    `json:"retry_after_seconds"`
}

// InspectTeamInvitation sends body, the closed {token} inspect request,
// under the session, signed as its person, or by the sign-in's key alone
// for an account that has no ID yet.
func (p *Profile) InspectTeamInvitation(ctx context.Context, body json.RawMessage) (TeamInvitationClaim, error) {
	var claim TeamInvitationClaim
	path, err := p.sessionPath("/team-invitations/inspect")
	if err != nil {
		return claim, err
	}
	err = p.do(ctx, http.MethodPost, path, body, p.state.Subject != nil || p.state.Registered, &claim)
	return claim, err
}

// IssuerPending is the service's answer while the organisation has not
// signed the ID yet: the same request is asked again after RetryAfter.
const IssuerPending = "issuer_pending"

// invitationIssuesNone are the final refusals of a request for an invited
// person's ID: the invitation will not issue it, so it is not kept.
var invitationIssuesNone = []string{"invitation_unknown", "invitation_revoked", "invitation_expired", "invitation_already_accepted",
	"issuing_team_required", "invitation_gives_no_id", "request_binding_mismatch", "request_conflict", "account_holds_an_id", "founding_another_organisation"}

// TakeInvitedID gives an account with no ID the one its invitation carries:
// the inviting organisation issues it for the key this sign-in made, and the
// person registers it, as at a founding (registerFounder). token is the
// invitation and claim its inspection. It is safe to run again, and sends
// the same request until it is answered; while the organisation has not
// signed, it refuses as IssuerPending. The ID grants no membership: the
// acceptance does, and registers its address. An account whose ID this
// sign-in registered before is only told to the session again.
func (p *Profile) TakeInvitedID(ctx context.Context, token string, claim TeamInvitationClaim) error {
	if err := p.requireOwnedKey(); err != nil {
		return err
	}
	if p.Held() != nil {
		return refusal("service_custody", "The service holds your key, so nothing on this machine can sign as you: accept the invitation in the browser, at "+p.state.Origin+".")
	}
	if !p.state.Registered {
		if len(p.state.Response) == 0 {
			if err := p.requestInvitedID(ctx, token, claim); err != nil {
				return err
			}
		}
		if err := p.registerFounder(ctx, p.state.Response); err != nil {
			return err
		}
	}
	return p.bindOwn(ctx)
}

// requestInvitedID asks for the ID and keeps the organisation's response.
func (p *Profile) requestInvitedID(ctx context.Context, token string, claim TeamInvitationClaim) error {
	domain, _, err := awid.ParseTeamID(claim.TeamID)
	if err != nil {
		return err
	}
	if err := p.ownRequest(ctx, domain, claim.InviteID); err != nil {
		return err
	}
	path, err := p.sessionPath("/team-invitations/identity")
	if err != nil {
		return err
	}
	var issued struct {
		State    string `json:"state"`
		Response string `json:"response_b64url"`
	}
	err = p.do(ctx, http.MethodPost, path, map[string]any{"token": token, "request_b64url": base64.RawURLEncoding.EncodeToString(p.state.Request)}, false, &issued)
	var refused *Error
	if errors.As(err, &refused) && slices.Contains(invitationIssuesNone, refused.Code) {
		if e := p.forgetFounderRequest(); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	if issued.State != "issued" {
		return refusal("identity_state_invalid", "The service gave an answer about your ID that this aweb does not know; nothing was changed. Run the same command again, or install the newest aweb.")
	}
	raw, err := decodeIssued(issued.Response)
	if err != nil {
		return err
	}
	return p.acceptResponse(raw)
}

// TeamAdmissionTarget is the inspected invitation an acceptance is for:
// its ID, its team and the name the person accepts under.
type TeamAdmissionTarget struct {
	InviteID, TeamID, Name string
}

// AcceptTeamInvitation sends body, the person's closed acceptance of target,
// under the session, signed as its person; the same bytes are sent again on
// retry. Every answer must be target's invitation; an admitted one must also
// be its team and name, and this session's person, globally and active.
func (p *Profile) AcceptTeamInvitation(ctx context.Context, body json.RawMessage, target TeamAdmissionTarget) (TeamAdmission, error) {
	var admission TeamAdmission
	path, err := p.sessionPath("/team-invitations/accept")
	if err != nil {
		return admission, err
	}
	if err := p.do(ctx, http.MethodPost, path, body, true, &admission); err != nil {
		return admission, err
	}
	if admission.InviteID != target.InviteID {
		return admission, refusal("admission_target_mismatch", "The service answered for another invitation than the one inspected; nothing was installed.")
	}
	switch admission.Status {
	case "unsettled":
		return admission, nil
	case "admitted":
		if admission.TeamID != target.TeamID || admission.Name != target.Name {
			return admission, refusal("admission_target_mismatch", "The service admitted another team or name than the inspected invitation's; nothing was installed.")
		}
		if admission.SubjectID != p.state.ID || admission.SubjectDIDKey != p.state.Key || admission.IdentityScope != "global" || admission.CertificateStatus != "active" {
			return admission, refusal("admission_subject_mismatch", "The service answered an admission that is not this person's active global membership; nothing was reported joined.")
		}
		return admission, nil
	default:
		return admission, refusal("admission_answer_invalid", "The service's acceptance answer is not one this client knows; the original acceptance is retained.")
	}
}
