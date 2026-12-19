package founderauth

import (
	"context"
	"encoding/json"
	"net/http"
)

// TeamInvitationClaim is the service's inspect answer for an address team
// invitation, returned only to a session whose account verified the invited
// address. AliasHint is the name the inviter fixed, when they fixed one.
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
// under the session, signed as its person.
func (p *Profile) InspectTeamInvitation(ctx context.Context, body json.RawMessage) (TeamInvitationClaim, error) {
	var claim TeamInvitationClaim
	path, err := p.sessionPath("/team-invitations/inspect")
	if err != nil {
		return claim, err
	}
	err = p.do(ctx, http.MethodPost, path, body, true, &claim)
	return claim, err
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
