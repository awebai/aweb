package founderauth

import (
	"context"
	"net/http"
	"net/url"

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
// is not trusted for it: the caller checks it at the registry.
func (p *Profile) HeldMembership(ctx context.Context, teamID string) (*awid.TeamCertificate, string, error) {
	path, err := p.teamPath(teamID, "/membership")
	if err != nil {
		return nil, "", err
	}
	var answer struct {
		Certificate string `json:"certificate"`
	}
	if err := p.do(ctx, http.MethodGet, path, nil, false, &answer); err != nil {
		return nil, "", err
	}
	certificate, err := awid.DecodeTeamCertificateHeader(answer.Certificate)
	held := p.Held()
	if err != nil || held == nil || certificate.Team != teamID || certificate.MemberDIDAW != held.ID || certificate.MemberDIDKey != held.Key {
		return nil, "", refusal("membership_answer_invalid", "The service's answer is not your certificate of "+teamID+"; nothing was changed.")
	}
	return certificate, answer.Certificate, nil
}
