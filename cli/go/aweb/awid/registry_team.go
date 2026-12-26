package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const RegistryCodeCertificateAlreadyRegistered = "certificate_already_registered"

// RegistryCodeTeamPrivate is the registry's machine-readable code for reads
// blocked by team visibility (awid_service/routes/teams.py
// TEAM_PRIVATE_ERROR_CODE). The CLI branches on it to explain the refusal;
// keep it in sync with the service.
const RegistryCodeTeamPrivate = "team_private"

// IsTeamPrivateError reports whether err is the registry's team_private
// visibility refusal. The parsed detail code is preferred; a 403 whose raw
// body carries the code is accepted as a fallback so a registry that answers
// with a differently shaped detail is still recognized.
func IsTeamPrivateError(err error) bool {
	var regErr *RegistryError
	if !errors.As(err, &regErr) || regErr.StatusCode != http.StatusForbidden {
		return false
	}
	return regErr.HasCode(RegistryCodeTeamPrivate) || strings.Contains(regErr.Detail, RegistryCodeTeamPrivate)
}

// RegistryTeam represents a team from the awid registry.
type RegistryTeam struct {
	TeamID      string `json:"team_id"`
	Domain      string `json:"domain"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	TeamDIDKey  string `json:"team_did_key"`
	Visibility  string `json:"visibility"`
	CreatedAt   string `json:"created_at"`
}

// RegistryCertificate represents a registered team membership certificate.
type RegistryCertificate struct {
	CertificateID string `json:"certificate_id"`
	TeamID        string `json:"team_id"`
	MemberDIDKey  string `json:"member_did_key"`
	MemberDIDAW   string `json:"member_did_aw,omitempty"`
	MemberAddress string `json:"member_address,omitempty"`
	Alias         string `json:"alias"`
	IdentityScope string `json:"identity_scope"`
	IssuedAt      string `json:"issued_at"`
	RevokedAt     string `json:"revoked_at,omitempty"`
}

type registryCertificateFetchResponse struct {
	CertificateID string          `json:"certificate_id"`
	TeamID        string          `json:"team_id"`
	MemberDIDKey  string          `json:"member_did_key"`
	MemberDIDAW   string          `json:"member_did_aw,omitempty"`
	MemberAddress string          `json:"member_address,omitempty"`
	Alias         string          `json:"alias"`
	IdentityScope string          `json:"identity_scope"`
	IssuedAt      string          `json:"issued_at"`
	RevokedAt     string          `json:"revoked_at,omitempty"`
	Certificate   string          `json:"certificate"`
	Standing      json.RawMessage `json:"standing,omitempty"`
}

type CertificateAlreadyRegisteredError struct {
	CertificateID string
	StatusCode    int
	Message       string
}

func (e *CertificateAlreadyRegisteredError) Error() string {
	message := strings.TrimSpace(e.Message)
	if message == "" {
		message = "Certificate already registered"
	}
	if strings.TrimSpace(e.CertificateID) == "" {
		return message
	}
	return fmt.Sprintf("%s: %s", message, strings.TrimSpace(e.CertificateID))
}

// TeamMemberReference resolves a (team_id, alias) reference to an active member.
type TeamMemberReference struct {
	TeamID        string `json:"team_id"`
	CertificateID string `json:"certificate_id"`
	MemberDIDKey  string `json:"member_did_key"`
	MemberDIDAW   string `json:"member_did_aw,omitempty"`
	MemberAddress string `json:"member_address,omitempty"`
	Alias         string `json:"alias"`
	IdentityScope string `json:"identity_scope"`
	IssuedAt      string `json:"issued_at"`
}

type teamCreateRequest struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	TeamDIDKey  string `json:"team_did_key"`
	Visibility  string `json:"visibility,omitempty"`
}

type teamVisibilityRequest struct {
	Visibility string `json:"visibility"`
}

type certificateRevokeRequest struct {
	CertificateID string `json:"certificate_id"`
}

type teamListResponse struct {
	Teams      []RegistryTeam `json:"teams"`
	HasMore    bool           `json:"has_more"`
	NextCursor string         `json:"next_cursor"`
}

type certificateListResponse struct {
	Certificates []RegistryCertificate `json:"certificates"`
	HasMore      bool                  `json:"has_more"`
	NextCursor   string                `json:"next_cursor,omitempty"`
}

// listPageLimit is the registry's MAX_LIMIT, the largest page it will
// serve. listPageCap bounds the walk so a registry that never stops
// reporting more pages cannot spin here forever.
const (
	listPageLimit = 200
	listPageCap   = 500
)

// CreateTeam registers a team under a namespace at awid.
// Auth: namespace controller DIDKey signature.
func (c *RegistryClient) CreateTeam(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	displayName string,
	teamDIDKey string,
	controllerKey ed25519.PrivateKey,
) (*RegistryTeam, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if name == "" {
		return nil, fmt.Errorf("team name is required")
	}
	if controllerKey == nil {
		return nil, fmt.Errorf("controller signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams"
	var out RegistryTeam
	if err := c.controllerWrite(
		ctx,
		http.MethodPost,
		registryURL,
		path,
		domain, "create_team", map[string]any{"name": name},
		teamCreateRequest{
			Name:        name,
			DisplayName: strings.TrimSpace(displayName),
			TeamDIDKey:  strings.TrimSpace(teamDIDKey),
			Visibility:  "private",
		},
		KeySigner(controllerKey), nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetTeamVisibility updates a team's visibility metadata at awid.
// Auth: team controller DIDKey signature (using the team private key).
func (c *RegistryClient) SetTeamVisibility(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	visibility string,
	teamKey ed25519.PrivateKey,
) (*RegistryTeam, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	visibility = strings.TrimSpace(visibility)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if name == "" {
		return nil, fmt.Errorf("team name is required")
	}
	if visibility != "public" && visibility != "private" {
		return nil, fmt.Errorf("visibility must be 'public' or 'private'")
	}
	if teamKey == nil {
		return nil, fmt.Errorf("team signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/visibility"
	var out RegistryTeam
	if err := c.controllerWrite(
		ctx,
		http.MethodPost,
		registryURL,
		path,
		domain, "set_team_visibility", map[string]any{"team_name": name, "visibility": visibility},
		teamVisibilityRequest{Visibility: visibility},
		KeySigner(teamKey), nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTeam fetches team details from awid.
//
// signingKey is optional. When present the request carries the same
// path-signature the certificate blob fetch uses, which is what lets a team
// member or the team controller read a private team; nil keeps the request
// anonymous, which is enough for public teams and is the pre-visibility
// behavior byte for byte.
func (c *RegistryClient) GetTeam(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	signingKey ed25519.PrivateKey,
) (*RegistryTeam, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name)
	var out RegistryTeam
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, optionalSignedPathHeaders(http.MethodGet, path, signingKey), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTeamWithSigner is GetTeam signed with GetTeam's path signature by a
// member whose key stays in interactive custody, as
// FetchTeamCertificateWithSigner signs the certificate fetch.
func (c *RegistryClient) GetTeamWithSigner(ctx context.Context, registryURL, domain, name, did string, sign InteractiveSigner) (*RegistryTeam, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name)
	headers, err := interactiveSignedPathHeaders(http.MethodGet, path, did, sign, "read team "+domain+"/"+name)
	if err != nil {
		return nil, err
	}
	var out RegistryTeam
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, headers, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteTeam removes a team after the caller has already revoked any active
// certificates. Auth: namespace controller DIDKey signature.
func (c *RegistryClient) DeleteTeam(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	controllerKey ed25519.PrivateKey,
	reason string,
) error {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	if domain == "" {
		return fmt.Errorf("domain is required")
	}
	if name == "" {
		return fmt.Errorf("team name is required")
	}
	if controllerKey == nil {
		return fmt.Errorf("controller signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name)
	var body any
	if strings.TrimSpace(reason) != "" {
		body = deleteReasonRequest{Reason: strings.TrimSpace(reason)}
	}
	return c.controllerWrite(
		ctx,
		http.MethodDelete,
		registryURL,
		path,
		domain, "delete_team", map[string]any{"team_name": name},
		body,
		KeySigner(controllerKey), nil,
		nil,
	)
}

// RegisterCertificate registers a team membership certificate at awid.
// Auth: team controller DIDKey signature (using the team private key).
func (c *RegistryClient) RegisterCertificate(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	cert *TeamCertificate,
	teamKey ed25519.PrivateKey,
) error {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	if cert == nil {
		return fmt.Errorf("certificate is required")
	}
	if teamKey == nil {
		return fmt.Errorf("team signing key is required")
	}
	// The certificate travels inside the signed body as canonical JSON, the
	// bytes the Python client sends for the same certificate.
	certificateJSON, err := sortedJSONBytes(cert)
	if err != nil {
		return fmt.Errorf("encode team certificate: %w", err)
	}
	encodedCert := base64.StdEncoding.EncodeToString(certificateJSON)

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/certificates"
	if err := c.controllerWrite(
		ctx,
		http.MethodPost,
		registryURL,
		path,
		domain, "register_certificate", map[string]any{"team_name": name, "certificate_id": cert.CertificateID},
		map[string]any{
			"certificate_id": cert.CertificateID,
			"member_did_key": cert.MemberDIDKey,
			"member_did_aw":  nullIfEmpty(cert.MemberDIDAW),
			"member_address": nullIfEmpty(cert.MemberAddress),
			"alias":          cert.Alias,
			"identity_scope": NormalizeIdentityScope(cert.IdentityScope),
			"certificate":    encodedCert,
		},
		KeySigner(teamKey), nil,
		nil,
	); err != nil {
		var registryErr *RegistryError
		if errors.As(err, &registryErr) && registryErr.StatusCode == http.StatusConflict && registryErr.HasCode(RegistryCodeCertificateAlreadyRegistered) {
			return &CertificateAlreadyRegisteredError{
				CertificateID: cert.CertificateID,
				StatusCode:    registryErr.StatusCode,
				Message:       registryErr.Message,
			}
		}
		return err
	}
	return nil
}

// FetchTeamCertificate downloads a signed team certificate blob from awid.
// Auth: the certificate subject's DIDKey signature, or another DID authorized
// by awid policy for this certificate.
func (c *RegistryClient) FetchTeamCertificate(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	certificateID string,
	signingKey ed25519.PrivateKey,
) (*TeamCertificate, error) {
	if signingKey == nil {
		return nil, fmt.Errorf("signing key is required")
	}
	did := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	return c.FetchTeamCertificateWithSigner(ctx, registryURL, domain, name, certificateID, did, func(payload []byte, _ string) (string, []byte, error) {
		return KeySigner(signingKey)(payload)
	})
}

// FetchTeamCertificateWithSigner preserves member-signed registry authentication
// while allowing the member key to remain in interactive custody.
func (c *RegistryClient) FetchTeamCertificateWithSigner(ctx context.Context, registryURL, domain, name, certificateID, did string, sign InteractiveSigner) (*TeamCertificate, error) {
	cert, _, _, err := c.fetchTeamCertificateStanding(ctx, registryURL, domain, name, certificateID, did, sign)
	return cert, err
}

// FetchTeamCertificateHeaderWithSigner is FetchTeamCertificateWithSigner that
// also returns the certificate exactly as the registry served it: the
// registered bytes a holder hands on, which the parsed certificate cannot
// reproduce.
func (c *RegistryClient) FetchTeamCertificateHeaderWithSigner(ctx context.Context, registryURL, domain, name, certificateID, did string, sign InteractiveSigner) (*TeamCertificate, string, error) {
	cert, header, _, err := c.fetchTeamCertificateStanding(ctx, registryURL, domain, name, certificateID, did, sign)
	return cert, header, err
}

// FetchTeamCertificateStandingWithSigner is FetchTeamCertificateStanding
// for a holder whose key signs through an interactive signer as did.
func (c *RegistryClient) FetchTeamCertificateStandingWithSigner(ctx context.Context, registryURL, domain, name, certificateID, did string, sign InteractiveSigner) (*TeamCertificate, json.RawMessage, error) {
	cert, _, standing, err := c.fetchTeamCertificateStanding(ctx, registryURL, domain, name, certificateID, did, sign)
	return cert, standing, err
}

// FetchTeamCertificateStanding keeps the optional statement from the same
// holder-authenticated read that fetches and verifies the exact certificate.
func (c *RegistryClient) FetchTeamCertificateStanding(ctx context.Context, registryURL, domain, name, certificateID string, key ed25519.PrivateKey) (*TeamCertificate, json.RawMessage, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("signing key is required")
	}
	did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	cert, _, standing, err := c.fetchTeamCertificateStanding(ctx, registryURL, domain, name, certificateID, did, func(payload []byte, _ string) (string, []byte, error) { return KeySigner(key)(payload) })
	return cert, standing, err
}

func (c *RegistryClient) fetchTeamCertificateStanding(ctx context.Context, registryURL, domain, name, certificateID, did string, sign InteractiveSigner) (*TeamCertificate, string, json.RawMessage, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	certificateID = strings.TrimSpace(certificateID)
	if domain == "" {
		return nil, "", nil, fmt.Errorf("domain is required")
	}
	if name == "" {
		return nil, "", nil, fmt.Errorf("team name is required")
	}
	if certificateID == "" {
		return nil, "", nil, fmt.Errorf("certificate_id is required")
	}
	if sign == nil {
		return nil, "", nil, fmt.Errorf("signer is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/certificates/" + urlPathEscape(certificateID)
	var out registryCertificateFetchResponse
	timestamp := time.Now().UTC().Format(time.RFC3339)
	signature, err := checkedInteractiveSignature(did, sign, []byte(timestamp+"\nGET\n"+path), "fetch team certificate "+domain+"/"+name+" "+certificateID)
	if err != nil {
		return nil, "", nil, err
	}
	headers := map[string]string{"Authorization": fmt.Sprintf("DIDKey %s %s", did, signature), "X-AWEB-Timestamp": timestamp}
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, headers, nil, &out); err != nil {
		return nil, "", nil, err
	}
	cert, err := DecodeTeamCertificateHeader(strings.TrimSpace(out.Certificate))
	if err != nil {
		return nil, "", nil, fmt.Errorf("decode fetched certificate: %w", err)
	}
	if strings.TrimSpace(cert.CertificateID) != certificateID {
		return nil, "", nil, fmt.Errorf("fetched certificate_id %q does not match requested %q", cert.CertificateID, certificateID)
	}
	if strings.TrimSpace(out.TeamID) != "" && strings.TrimSpace(cert.Team) != strings.TrimSpace(out.TeamID) {
		return nil, "", nil, fmt.Errorf("fetched certificate team_id %q does not match response team_id %q", cert.Team, out.TeamID)
	}
	if strings.TrimSpace(cert.MemberDIDKey) != did {
		return nil, "", nil, fmt.Errorf("fetched certificate member_did_key %q does not match local signing key %q", cert.MemberDIDKey, did)
	}
	if _, err := ExtractPublicKey(strings.TrimSpace(cert.TeamDIDKey)); err != nil {
		return nil, "", nil, fmt.Errorf("decode fetched certificate team_did_key: %w", err)
	}
	if cert.Team != BuildTeamID(domain, name) {
		return nil, "", nil, fmt.Errorf("fetched certificate names another team; retry with the intended team")
	}
	if err := c.CheckCurrentTeamCertificate(ctx, CurrentTeamCertificateCheck{RegistryURL: registryURL, Certificate: cert}); err != nil {
		return nil, "", nil, fmt.Errorf("verify current fetched certificate: %w; ask the team controller for a current certificate", err)
	}
	return cert, out.Certificate, out.Standing, nil
}

// ListCertificates lists every certificate for a team, following the registry's
// pagination to the end. Callers read the result as a complete roster, so a
// listing that cannot be completed is returned as an error rather than as a
// short list that reads like the whole team.
//
// signingKey is optional; see GetTeam. Each page request is signed separately
// so a long walk never rides on a stale timestamp.
func (c *RegistryClient) ListCertificates(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	activeOnly bool,
	signingKey ed25519.PrivateKey,
) ([]RegistryCertificate, error) {
	return c.listCertificates(ctx, registryURL, domain, name, activeOnly, func(path string) (map[string]string, error) {
		return optionalSignedPathHeaders(http.MethodGet, path, signingKey), nil
	})
}

// ListCertificatesWithSigner is ListCertificates signed by a member whose key
// stays in interactive custody, as GetTeamWithSigner signs the team's read.
func (c *RegistryClient) ListCertificatesWithSigner(ctx context.Context, registryURL, domain, name string, activeOnly bool, did string, sign InteractiveSigner) ([]RegistryCertificate, error) {
	return c.listCertificates(ctx, registryURL, domain, name, activeOnly, func(path string) (map[string]string, error) {
		return interactiveSignedPathHeaders(http.MethodGet, path, did, sign, "list the members of "+strings.TrimSpace(name)+":"+canonicalizeDomain(domain))
	})
}

func (c *RegistryClient) listCertificates(ctx context.Context, registryURL, domain, name string, activeOnly bool, headers func(path string) (map[string]string, error)) ([]RegistryCertificate, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) +
		"/certificates?limit=" + itoa(listPageLimit)
	if activeOnly {
		path += "&active_only=true"
	}
	return listPages(ctx, c, registryURL, path, "certificate listing for "+BuildTeamID(domain, name), headers, func(page certificateListResponse) ([]RegistryCertificate, bool, string) {
		return page.Certificates, page.HasMore, page.NextCursor
	})
}

// ListTeams is every team of domain that the holder of signingKey may read:
// the public ones, and each private one they are a member of or whose key it
// is. Like a roster, it is complete or an error.
func (c *RegistryClient) ListTeams(ctx context.Context, registryURL, domain string, signingKey ed25519.PrivateKey) ([]RegistryTeam, error) {
	domain = canonicalizeDomain(domain)
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams?limit=" + itoa(listPageLimit)
	headers := func(path string) (map[string]string, error) {
		return optionalSignedPathHeaders(http.MethodGet, path, signingKey), nil
	}
	return listPages(ctx, c, registryURL, path, "team listing for "+domain, headers, func(page teamListResponse) ([]RegistryTeam, bool, string) {
		return page.Teams, page.HasMore, page.NextCursor
	})
}

// listPages reads the listing at path, page by page to its end, and names it
// listing in what it refuses. Each page is signed separately.
func listPages[Page, Row any](ctx context.Context, c *RegistryClient, registryURL, path, listing string, headers func(path string) (map[string]string, error), read func(Page) (rows []Row, hasMore bool, next string)) ([]Row, error) {
	var rows []Row
	cursor := ""
	for range listPageCap {
		at := path
		if cursor != "" {
			at += "&cursor=" + urlQueryEscape(cursor)
		}
		signed, err := headers(at)
		if err != nil {
			return nil, err
		}
		var page Page
		if err := c.requestJSON(ctx, http.MethodGet, registryURL, at, signed, nil, &page); err != nil {
			return nil, err
		}
		found, more, next := read(page)
		rows = append(rows, found...)
		if !more {
			return rows, nil
		}
		next = strings.TrimSpace(next)
		if next == "" {
			return nil, fmt.Errorf(
				"%s is truncated at %d: registry reports more but returned no cursor to reach them",
				listing, len(rows))
		}
		if next == cursor {
			return nil, fmt.Errorf(
				"%s is truncated at %d: registry repeated cursor %q instead of advancing",
				listing, len(rows), next)
		}
		cursor = next
	}
	return nil, fmt.Errorf(
		"%s is truncated at %d: registry still reports more after %d pages",
		listing, len(rows), listPageCap)
}

// TeamCertificateStatus is the registry's public status of one team
// certificate: its team, the team's current key, and whether the certificate
// is revoked.
type TeamCertificateStatus struct {
	TeamID     string  `json:"team_id"`
	TeamDIDKey string  `json:"team_did_key"`
	Status     string  `json:"status"`
	RevokedAt  *string `json:"revoked_at"`
}

// GetTeamCertificateStatus reads certificateID's status in the team. The read
// is anonymous for public and private teams alike and needs no member
// authority; an unknown team or certificate answers 404.
func (c *RegistryClient) GetTeamCertificateStatus(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	certificateID string,
) (*TeamCertificateStatus, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) +
		"/certificates/" + urlPathEscape(strings.TrimSpace(certificateID)) + "/status"
	var out TeamCertificateStatus
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResolveTeamMember resolves an active (team_id, alias) team-member reference.
//
// signingKey is optional; see GetTeam.
func (c *RegistryClient) ResolveTeamMember(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	alias string,
	signingKey ed25519.PrivateKey,
) (*TeamMemberReference, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	alias = strings.TrimSpace(alias)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if name == "" {
		return nil, fmt.Errorf("team name is required")
	}
	if alias == "" {
		return nil, fmt.Errorf("alias is required")
	}
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/members/" + urlPathEscape(alias)
	return c.resolveTeamMember(ctx, registryURL, path, optionalSignedPathHeaders(http.MethodGet, path, signingKey))
}

// ResolveTeamMemberWithSigner is ResolveTeamMember for a member whose key
// signs through an interactive signer as did, as a self-held person's does:
// a private team's member read needs the member's signature.
func (c *RegistryClient) ResolveTeamMemberWithSigner(ctx context.Context, registryURL, domain, name, alias, did string, sign InteractiveSigner) (*TeamMemberReference, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	alias = strings.TrimSpace(alias)
	if domain == "" || name == "" || alias == "" {
		return nil, fmt.Errorf("domain, team name and alias are required")
	}
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/members/" + urlPathEscape(alias)
	headers, err := interactiveSignedPathHeaders(http.MethodGet, path, did, sign, "read member "+alias+" of "+name+":"+domain)
	if err != nil {
		return nil, err
	}
	return c.resolveTeamMember(ctx, registryURL, path, headers)
}

func (c *RegistryClient) resolveTeamMember(ctx context.Context, registryURL, path string, headers map[string]string) (*TeamMemberReference, error) {
	var out TeamMemberReference
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, headers, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeCertificate revokes a team membership certificate at awid.
// Auth: team controller DIDKey signature (using the team private key).
func (c *RegistryClient) RevokeCertificate(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	certificateID string,
	teamKey ed25519.PrivateKey,
) error {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	certificateID = strings.TrimSpace(certificateID)
	if certificateID == "" {
		return fmt.Errorf("certificate_id is required")
	}
	if teamKey == nil {
		return fmt.Errorf("team signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/certificates/revoke"
	return c.controllerWrite(
		ctx,
		http.MethodPost,
		registryURL,
		path,
		domain, "revoke_certificate", map[string]any{"team_name": name, "certificate_id": certificateID},
		certificateRevokeRequest{
			CertificateID: certificateID,
		},
		KeySigner(teamKey), nil,
		nil,
	)
}
