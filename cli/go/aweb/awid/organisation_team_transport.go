package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
)

// PostOrganisationTeam makes ONE attempt at the hosted service's team create
// (POST <API base>/v1/organisations/teams), signed as the client's member of
// its acting team: the team request signer with its certificate and ID chain,
// whose team_id is the acting team that holds teams.create. The body is sent
// unchanged. The answer is transport data only: the caller owns the closed
// answer, the retained original request and the registry's confirmation.
// Redirects, cookie authority and retries are absent; after a transport error
// the effect is unknown, and only the same request again, sent when its
// person asks, can learn it.
func (c *Client) PostOrganisationTeam(ctx context.Context, body []byte) (int, []byte, error) {
	return c.postOrganisation(ctx, "/api/v1/organisations/teams", "team create", body)
}

// PostOrganisationRecord makes ONE attempt at the hosted service's apply
// (POST <API base>/v1/organisations/record), signed and sent as
// PostOrganisationTeam's is, as a member of the organisation's admin team.
// The body's base makes the same request safe to send again.
func (c *Client) PostOrganisationRecord(ctx context.Context, body []byte) (int, []byte, error) {
	return c.postOrganisation(ctx, "/api/v1/organisations/record", "apply", body)
}

func (c *Client) postOrganisation(ctx context.Context, path, act string, body []byte) (int, []byte, error) {
	if c == nil {
		return 0, nil, errors.New("select the team's service before sending the request")
	}
	if len(body) > MaxResponseSize || !json.Valid(body) {
		return 0, nil, errors.New("supply a bounded JSON " + act + " request")
	}
	return c.postOnce(ctx, path, body, func(req *http.Request) error {
		if c.grantID != "" || (len(c.signingKey) != ed25519.PrivateKeySize && c.interactiveSigner == nil) || c.teamCertificateHeader() == "" {
			return errors.New("the " + act + " requires the person's identity key and their certificate in the acting team")
		}
		if err := c.signRequest(req, body); err != nil {
			return invitationRequestError(ctx, err, "could not sign the "+act+"; check the person's current team authority")
		}
		return nil
	}, postOnceMessages{
		base:     "select an HTTP(S) service API base without credentials, query or fragment",
		request:  "select a valid service API base and request context",
		send:     "the " + act + " has no confirmed result; send the same request again to learn it",
		response: "the " + act + "'s answer is unusable; send the same request again to learn it",
	})
}
