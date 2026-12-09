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
	if c == nil {
		return 0, nil, errors.New("select the team's service before sending the request")
	}
	if len(body) > MaxResponseSize || !json.Valid(body) {
		return 0, nil, errors.New("supply a bounded JSON team create request")
	}
	return c.postOnce(ctx, "/api/v1/organisations/teams", body, func(req *http.Request) error {
		if c.grantID != "" || (len(c.signingKey) != ed25519.PrivateKeySize && c.interactiveSigner == nil) || c.teamCertificateHeader() == "" {
			return errors.New("the team create requires the creator's identity key and their certificate in the acting team")
		}
		if err := c.signRequest(req, body); err != nil {
			return invitationRequestError(ctx, err, "could not sign the team create; check the creator's current team authority")
		}
		return nil
	}, postOnceMessages{
		base:     "select an HTTP(S) service API base without credentials, query or fragment",
		request:  "select a valid service API base and request context",
		send:     "the team create has no confirmed result; send the same request again to learn it",
		response: "the team create's answer is unusable; send the same request again to learn it",
	})
}
