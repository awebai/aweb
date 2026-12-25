package grantapps

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// SignResidentRequest is aw's signIDRequestHeaders (id_request.go:242-296)
// for a team-auth request, with teamRequestCertificate's checks (:371-403), from
// the resident's one locked reading instead of aw's selected identity. custom
// is the shared signer's standing claims (awid.StandingClaims). The
// resident's own app dispatch and its custody for a grant both sign with it.
func SignResidentRequest(headers http.Header, method string, parsedURL *url.URL, signed standinghome.SignedService, bodyBytes []byte, timestamp string, custom map[string]any) error {
	if len(signed.SigningKey) != ed25519.PrivateKeySize || signed.Certificate == nil || signed.Identity == nil {
		return fmt.Errorf("the resident's signing identity is required")
	}
	teamID := strings.TrimSpace(signed.Membership.TeamID)
	cert := signed.Certificate
	if strings.TrimSpace(cert.Team) != teamID {
		return fmt.Errorf("active team certificate team_id %q does not match selected team %q", cert.Team, teamID)
	}
	didKey := awid.ComputeDIDKey(signed.SigningKey.Public().(ed25519.PublicKey))
	if strings.TrimSpace(cert.MemberDIDKey) != didKey {
		return fmt.Errorf("active team certificate member_did_key %q does not match local signing key %q", cert.MemberDIDKey, didKey)
	}
	certHeader, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		return fmt.Errorf("encode team certificate header: %w", err)
	}
	headers.Set("X-AWID-Team-Certificate", certHeader)
	didKey, signature, canonical, err := awid.SignRequestCredential(signed.SigningKey, method, parsedURL, "team_id", teamID, timestamp, bodyBytes, custom)
	if err != nil {
		return err
	}
	headers.Set("Authorization", fmt.Sprintf("DIDKey %s %s", didKey, signature))
	headers.Set("X-AWEB-Timestamp", timestamp)
	headers.Set("X-AWEB-Signed-Payload", base64.RawURLEncoding.EncodeToString([]byte(canonical)))
	headers.Set("X-AWEB-DID-AW", strings.TrimSpace(signed.Identity.StableID))
	if len(bodyBytes) > 0 && strings.TrimSpace(headers.Get("Content-Type")) == "" {
		headers.Set("Content-Type", "application/json")
	}
	return nil
}
