package awid

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// signedFields holds the identity fields attached to outgoing messages
// when the client has a signing key.
type signedFields struct {
	FromDID       string
	ToDID         string
	ToStableID    string
	FromStableID  string
	Signature     string
	SigningKeyID  string
	Timestamp     string
	MessageID     string
	SignedPayload string
}

func (c *Client) canSignMessages() bool {
	return c != nil && (c.signingKey != nil || c.interactiveSigner != nil) && !c.disableMessageSigning
}

// SignsThreadLines reports whether this identity signs its own plain mail,
// and so can send a thread line: a custody host signs only the fields it
// knows, and a mail without a signature carries no field.
func (c *Client) SignsThreadLines() bool {
	return c.canSignMessages()
}

func (c *Client) canAttachPlainMessageSignature() bool {
	return c.canSignMessages() || (c != nil && c.plainMessageSigner != nil && strings.TrimSpace(c.grantID) != "")
}

// RecipientResolutionError means a signed message could not bind its direct
// recipient to a current did:key, so sending must stop before posting.
type RecipientResolutionError struct {
	Target      string
	MessageType string
	Err         error
}

// Error describes the unresolved recipient and retains the underlying failure.
func (e *RecipientResolutionError) Error() string {
	if e == nil {
		return ""
	}
	msgType := strings.TrimSpace(e.MessageType)
	if msgType == "" {
		msgType = "message"
	}
	if e.Err == nil {
		return fmt.Sprintf("resolve recipient %q for signed %s", e.Target, msgType)
	}
	var crossErr *CrossRegistryNotFoundError
	if errors.As(e.Err, &crossErr) {
		if crossErr.NotFound {
			return NoOneHasAddressText(crossErr)
		}
		return fmt.Sprintf("resolve recipient %q for signed %s: %s. Nothing was sent", e.Target, msgType, crossErr.Error())
	}
	if code, ok := HTTPStatusCode(e.Err); ok && code == http.StatusNotFound && isRoutableAddressTarget(e.Target) {
		return fmt.Sprintf("resolve recipient %q for signed %s: %s (%v)", e.Target, msgType, UnreachableAddressText(e.Target), e.Err)
	}
	return fmt.Sprintf("resolve recipient %q for signed %s: %v. Nothing was sent: a %s is signed with its recipient's key, which could not be looked up; send it again when the registry answers", e.Target, msgType, e.Err, msgType)
}

// NoOneHasAddressText is the refusal of a send to an address no registry
// holds, with the registries asked. A person has no address outside the
// teams that admit them (spec Appendix F), so it says how to write to one
// instead (Protocol 8ac4283a).
func NoOneHasAddressText(e *CrossRegistryNotFoundError) string {
	asked := "none"
	if len(e.Registries) > 0 {
		asked = strings.Join(e.Registries, ", ")
	}
	return fmt.Sprintf("No one has the address %q (asked: %s). A person has no address outside the teams that admit them: to write to them, be in a team with them (aweb team invite). Nothing was sent", e.Address, asked)
}

// UnreachableAddressText says that an address has no registered identity and
// how local and global identities are reached.
func UnreachableAddressText(address string) string {
	return fmt.Sprintf("%s is not a registered address. A local identity has no address and is reachable only from inside its own team, by alias; a global identity is reachable by address once one is assigned", address)
}

// Unwrap exposes the recipient resolution failure for errors.Is and errors.As.
func (e *RecipientResolutionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// signEnvelope signs a MessageEnvelope and returns the fields to embed
// in the request. When the client has no signing key (legacy/custodial),
// returns a zero signedFields. Callers stamp the returned fields onto
// the request struct before posting.
func (c *Client) signEnvelope(ctx context.Context, env *MessageEnvelope) (signedFields, error) {
	if c == nil || (!c.canSignMessages() && c.plainMessageSigner == nil) {
		return signedFields{}, nil
	}
	if strings.TrimSpace(env.From) == "" {
		env.From = c.address
	}
	env.Timestamp = time.Now().UTC().Format(time.RFC3339)
	msgID := strings.TrimSpace(env.ChosenMessageID)
	if msgID == "" {
		var err error
		if msgID, err = GenerateUUID4(); err != nil {
			return signedFields{}, err
		}
	}
	env.MessageID = msgID

	// Stable did:aw targets belong in to_stable_id; to_did is reserved for the
	// recipient's current did:key binding.
	if strings.HasPrefix(strings.TrimSpace(env.ToDID), "did:aw:") && !strings.Contains(strings.TrimSpace(env.ToDID), ",") {
		env.ToStableID = strings.TrimSpace(env.ToDID)
		env.ToDID = ""
	}
	if strings.TrimSpace(env.ToStableID) == "" && strings.HasPrefix(strings.TrimSpace(env.To), "did:aw:") && !strings.Contains(strings.TrimSpace(env.To), ",") {
		env.ToStableID = strings.TrimSpace(env.To)
	}

	// Resolve recipient DID for recipient binding when we have a stable
	// identity target or an explicit routable address. Bare aliases are
	// team-scoped selectors; the server resolves them under the authenticated
	// team certificate.
	bindingTarget := ""
	if env.ToDID == "" {
		bindingTarget = strings.TrimSpace(env.ToStableID)
		if bindingTarget == "" && env.Type == "mail" && isRoutableAddressTarget(env.To) {
			bindingTarget = c.canonicalTrustAddress(env.To)
		} else if bindingTarget == "" && env.Type == "chat" && !strings.Contains(env.To, ",") && isRoutableAddressTarget(env.To) {
			bindingTarget = c.canonicalTrustAddress(env.To)
		}
	}
	globalStableTarget := strings.HasPrefix(strings.TrimSpace(env.ToStableID), "did:aw:")
	storedRouteGlobalTarget := globalStableTarget && env.AllowStoredRouteGlobalBinding
	bindingRequired := env.RequireRecipientBinding || (globalStableTarget && !env.AllowStoredRouteGlobalBinding)
	// A lookup that fails refuses only a send that requires the recipient
	// binding. Otherwise the send is signed without it and the server
	// resolves the address, as released aw does, so a local seat does not
	// depend on the registry answering.
	if c.resolver != nil && env.ToDID == "" && bindingTarget != "" && !storedRouteGlobalTarget {
		var identity *ResolvedIdentity
		var err error
		// Mail continuation already selected its route from the conversation.
		storedMailRoute := env.Type == "mail" && env.AllowStoredRouteGlobalBinding
		if rr, ok := c.resolver.(RecipientIdentityResolver); ok && !storedMailRoute {
			identity, err = rr.ResolveRecipient(ctx, bindingTarget)
		} else {
			identity, err = c.resolver.Resolve(ctx, bindingTarget)
		}
		if err != nil {
			// A cross-registry miss refuses even when the binding is
			// optional (#17): no registry holds the address, so nothing
			// is sent. Upstream (5d7290e2) routes such a mail by the
			// server instead; this fork keeps the refusal until that is
			// decided.
			var crossErr *CrossRegistryNotFoundError
			if bindingRequired || errors.As(err, &crossErr) {
				return signedFields{}, &RecipientResolutionError{Target: bindingTarget, MessageType: env.Type, Err: err}
			}
			identity = nil
		}
		if identity != nil {
			if strings.TrimSpace(identity.DID) == "" {
				return signedFields{}, &RecipientResolutionError{Target: bindingTarget, MessageType: env.Type, Err: errors.New("missing current did:key")}
			}
			env.ToDID = strings.TrimSpace(identity.DID)
			if strings.TrimSpace(env.ToStableID) == "" && strings.TrimSpace(identity.StableID) != "" {
				env.ToStableID = strings.TrimSpace(identity.StableID)
			}
		}
	}
	if bindingRequired && env.ToDID == "" && bindingTarget != "" {
		return signedFields{}, &RecipientResolutionError{Target: bindingTarget, MessageType: env.Type, Err: errors.New("missing current did:key")}
	}

	if c.canSignMessages() {
		env.FromDID = c.did
		env.FromStableID = c.stableID
		var sig string
		var err error
		if c.interactiveSigner != nil {
			if env.Type != "mail" {
				return signedFields{}, fmt.Errorf("human_mail_only: use mail instead of chat")
			}
			c.interactiveMailContext = c.interactiveMailDescription(env)
			sig, err = checkedInteractiveSignature(c.did, c.interactiveSigner, []byte(CanonicalJSON(env)), c.interactiveMailContext+"; sign message envelope")
		} else {
			sig, err = SignMessage(c.signingKey, env)
		}
		if err != nil {
			return signedFields{}, fmt.Errorf("sign message: %w", err)
		}
		return signedFields{
			FromDID:       c.did,
			ToDID:         env.ToDID,
			ToStableID:    env.ToStableID,
			FromStableID:  c.stableID,
			Signature:     sig,
			SigningKeyID:  c.did,
			Timestamp:     env.Timestamp,
			MessageID:     env.MessageID,
			SignedPayload: CanonicalJSON(env),
		}, nil
	}
	if c.plainMessageSigner == nil || strings.TrimSpace(c.grantID) == "" {
		return signedFields{}, nil
	}
	// Grant session keys are request-auth keys only.  A local custody signer may
	// build and sign an ordinary message envelope with the resident subject key.
	audience := "local-resident-custody"
	if provider, ok := c.plainMessageSigner.(interface {
		ServiceAudience(context.Context) (string, error)
	}); ok {
		got, err := provider.ServiceAudience(ctx)
		if err != nil {
			return signedFields{}, err
		}
		audience = got
	}
	custodyEnvelope := *env
	custodyEnvelope.FromDID = ""
	custodyEnvelope.FromStableID = ""
	custodyEnvelope.Signature = ""
	custodyEnvelope.SigningKeyID = ""
	req := &PlainMessageSignRequest{
		Version:       1,
		Operation:     "sign_plain_message",
		GrantID:       strings.TrimSpace(c.grantID),
		SessionDIDKey: strings.TrimSpace(c.did),
		TeamID:        firstNonEmptyString(c.custodySubject.TeamID, c.teamID),
		SubjectDIDAW:  firstNonEmptyString(c.custodySubject.DIDAW, c.stableID),
		SubjectDIDKey: strings.TrimSpace(c.custodySubject.DIDKey),
		Audience:      audience,
		Envelope:      custodyEnvelope,
	}
	if err := SignCustodyProof(c.signingKey, req); err != nil {
		return signedFields{}, err
	}
	out, err := c.plainMessageSigner.SignPlainMessage(ctx, req)
	if err != nil {
		return signedFields{}, err
	}
	return signedFields{
		FromDID:       strings.TrimSpace(out.FromDID),
		ToDID:         strings.TrimSpace(out.ToDID),
		ToStableID:    strings.TrimSpace(out.ToStableID),
		FromStableID:  strings.TrimSpace(out.FromStableID),
		Signature:     strings.TrimSpace(out.Signature),
		SigningKeyID:  strings.TrimSpace(out.SigningKeyID),
		Timestamp:     strings.TrimSpace(out.Timestamp),
		MessageID:     strings.TrimSpace(out.MessageID),
		SignedPayload: strings.TrimSpace(out.SignedPayload),
	}, nil
}

func isRoutableAddressTarget(target string) bool {
	target = strings.TrimSpace(target)
	return strings.Contains(target, "/") || strings.Contains(target, "~")
}

const (
	// DefaultTimeout is the default HTTP timeout used by the client.
	// 30s leaves headroom for venue WiFi or mobile links where large request
	// bodies plus TLS setup and header wait can exceed shorter ceilings against
	// a healthy server. Override per-process with AWEB_HTTP_TIMEOUT.
	DefaultTimeout = 30 * time.Second

	MaxResponseSize = 10 * 1024 * 1024

	apiTransientMaxRetries = 3
)

var apiTransientRetryBaseDelay = 100 * time.Millisecond

// agentMeta holds cached metadata about a resolved agent.
type agentMeta struct {
	DID           string
	StableID      string
	IdentityScope string // "local" or "global"
	Custody       string // "self" or "custodial"
	Resolved      bool
	// Authoritative says the answer came from the authority for the address,
	// the registry or the reader's own team roster, and not from a pin or
	// from the key alone.
	Authoritative bool
	// RegistryAddressMissing says the registry answered that the address does
	// not exist and the identity came from this client's pin.
	RegistryAddressMissing bool
	// ResolutionError says why an address was not resolved: "not_found" when
	// the authority answered that it does not exist, "unavailable" when it
	// could not be asked now, "no_resolver" when the client has none to ask.
	ResolutionError string
}

// names reports whether the authority for the address named this key and,
// when the sender claims a stable identity, that identity.
func (m *agentMeta) names(did, stableID string) bool {
	return m.Resolved && m.Authoritative && m.DID != "" && m.DID == did &&
		(stableID == "" || m.StableID == stableID)
}

// registrySaysNoSuchAddress reports a definite answer from the registry that
// the address does not exist: answered from this client's pin after the
// registry's 404, or left unresolved as not_found.
func (m *agentMeta) registrySaysNoSuchAddress() bool {
	return m.RegistryAddressMissing || (!m.Resolved && m.ResolutionError == "not_found")
}

// namesPin reports whether the identity this metadata names is the one pin
// holds under pinKey: its stable ID, or its did:key.
func (m *agentMeta) namesPin(pinKey string, pin *Pin) bool {
	if m.StableID != "" {
		return m.StableID == pinKey || m.StableID == strings.TrimSpace(pin.StableID)
	}
	return m.DID != "" && (m.DID == pinKey || m.DID == strings.TrimSpace(pin.DIDKey))
}

// Client is an aweb HTTP client.
//
// It is designed to be easy to extract into a standalone repo and to be used by:
// - the `aw` CLI
// - higher-level coordination products built on the same transport
type Client struct {
	standingSource          MemberStandingSource
	standingOnConnect       bool
	idChainHeader           string // optional adjacent public proof, outside signed message formats
	baseURL                 string
	httpClient              *http.Client
	sseClient               *http.Client // No response timeout; SSE connections are long-lived.
	interactiveSigner       InteractiveSigner
	interactiveMailContext  string
	signingKey              ed25519.PrivateKey // nil for legacy/custodial
	did                     string             // empty for legacy/custodial
	teamCertMu              sync.RWMutex
	teamCertHeader          string // base64-encoded team certificate for X-AWID-Team-Certificate; under teamCertMu
	teamCertRefresh         TeamCertificateRefresh
	teamID                  string             // team identifier from certificate, used in auth signature
	grantID                 string             // identity-grant id; non-empty selects grant auth with the session signing key
	disableMessageSigning   bool               // true for grant auth: the session key may sign requests, never root message envelopes
	plainMessageSigner      PlainMessageSigner // optional local custody signer for grant-backed plaintext mail/chat
	custodySubject          custodySubject     // durable subject metadata for custody proof construction
	certAlias               string             // certificate alias, used for signed payloads in cert-auth mode
	certIdentityScope       string             // certificate identity scope ("local" or "global"), normalised
	certMemberDIDAW         string             // certificate member did:aw, empty for a local identity
	address                 string             // namespace/alias, used in signed envelopes
	e2eeSenderAddress       string             // explicit address for E2EE envelopes; empty for addressless local/team identities
	e2eeSenderAddressSet    bool
	stableID                string // did:aw:..., set on outgoing signed envelopes as from_stable_id
	e2eeEncryptionKey       *EncryptionKeyAssertion
	e2eePrivateKey          *ecdh.PrivateKey
	e2eeArchivedKey         E2EEArchivedKeyLoader // optional; opens wraps addressed to an archived encryption key
	requireRecipientBinding bool
	resolver                IdentityResolver // optional; resolves recipient DID for to_did binding
	pinStore                *PinStore        // optional; TOFU pin store for sender identity verification
	pinStorePath            string           // disk path for persisting pin store
	userAgent               string           // optional User-Agent for transport identification (e.g. the beads delegate)
	pinStorePersistMu       sync.Mutex
	pinStoreBaseline        []byte
	pinStoreBaselineErr     error
	pinStorePersister       func(path string, expectedYAML, desiredYAML []byte) error
	pinMigrationObserver    func(PinMigrationDecline)
	metaCache               sync.Map     // address → *agentMeta; cached resolver results
	latestClientVersion     atomic.Value // last seen X-Latest-Client-Version header (string)
	memberLookupUnsupported atomic.Bool  // the server lacks the member lookup routes (aweb-aegq.4.9)
}

// WarmRequestCompression asks this client's server now, without waiting,
// whether it takes gzip (WarmServerCompression).
func (c *Client) WarmRequestCompression(ctx context.Context) {
	WarmServerCompression(ctx, c.httpClient, c.baseURL)
}

// New creates a new client.
func New(baseURL string) (*Client, error) {
	if _, err := url.Parse(baseURL); err != nil {
		return nil, err
	}
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout:   APITimeout(),
			Transport: NewAPITransport(),
		},
		// No Timeout: SSE streams are long-lived. The transport still
		// bounds dial/TLS/header waits.
		sseClient: &http.Client{Transport: NewSSETransport()},
	}, nil
}

// NewWithIdentity creates an authenticated client with signing capability.
func NewWithIdentity(baseURL string, signingKey ed25519.PrivateKey, did string) (*Client, error) {
	if signingKey == nil {
		return nil, fmt.Errorf("signingKey must not be nil")
	}
	if did == "" {
		return nil, fmt.Errorf("did must not be empty")
	}
	expected := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	if did != expected {
		return nil, fmt.Errorf("did does not match signingKey")
	}
	c, err := New(baseURL)
	if err != nil {
		return nil, err
	}
	c.signingKey = signingKey
	c.did = did
	return c, nil
}

// TeamCertificateKeyMismatchError reports a certificate that names a different
// member signing key than the one supplied to NewWithCertificate.
type TeamCertificateKeyMismatchError struct {
	SigningDIDKey string
	MemberDIDKey  string
	MemberDIDAW   string
}

func (e *TeamCertificateKeyMismatchError) Error() string {
	return fmt.Sprintf("signing key did:key %s does not match certificate member_did_key %s", e.SigningDIDKey, e.MemberDIDKey)
}

// NewWithCertificate creates an authenticated client that uses DIDKey signatures
// and a team certificate instead of API key authentication.
func NewWithCertificate(baseURL string, signingKey ed25519.PrivateKey, cert *TeamCertificate) (*Client, error) {
	if signingKey == nil {
		return nil, fmt.Errorf("signingKey must not be nil")
	}
	if cert == nil {
		return nil, fmt.Errorf("certificate must not be nil")
	}
	did := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	if did != cert.MemberDIDKey {
		return nil, &TeamCertificateKeyMismatchError{SigningDIDKey: did, MemberDIDKey: cert.MemberDIDKey, MemberDIDAW: cert.MemberDIDAW}
	}
	certHeader, err := EncodeTeamCertificateHeader(cert)
	if err != nil {
		return nil, fmt.Errorf("encode team certificate: %w", err)
	}
	c, err := New(baseURL)
	if err != nil {
		return nil, err
	}
	c.signingKey = signingKey
	c.did = did
	c.teamCertHeader = certHeader
	c.teamID = cert.Team
	c.certAlias = strings.TrimSpace(cert.Alias)
	c.certIdentityScope = NormalizeIdentityScope(cert.IdentityScope)
	c.certMemberDIDAW = strings.TrimSpace(cert.MemberDIDAW)
	return c, nil
}

// NewWithGrant creates a client authenticated as an identity-grant session.
// The session key signs every request; the subject identity's root keys are
// never involved.
func NewWithGrant(baseURL string, sessionKey ed25519.PrivateKey, grantID string) (*Client, error) {
	if sessionKey == nil {
		return nil, fmt.Errorf("sessionKey must not be nil")
	}
	grantID = strings.TrimSpace(grantID)
	if grantID == "" {
		return nil, fmt.Errorf("grantID must not be empty")
	}
	c, err := New(baseURL)
	if err != nil {
		return nil, err
	}
	c.signingKey = sessionKey
	c.did = ComputeDIDKey(sessionKey.Public().(ed25519.PublicKey))
	c.grantID = grantID
	c.disableMessageSigning = true
	return c, nil
}

// GrantID returns the identity-grant id, or empty for non-grant clients.
func (c *Client) GrantID() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.grantID)
}

// TeamID returns the service team selected for this client.
func (c *Client) TeamID() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.teamID)
}

// SetHTTPClient replaces the client's HTTP client used for normal API calls.
// A nil client is ignored.
func (c *Client) SetHTTPClient(httpClient *http.Client) {
	if httpClient == nil {
		return
	}
	c.httpClient = httpClient
}

// SetSSEClient replaces the client's HTTP client used for SSE requests.
// A nil client is ignored.
func (c *Client) SetSSEClient(httpClient *http.Client) {
	if httpClient == nil {
		return
	}
	c.sseClient = httpClient
}

// HTTPClient returns the HTTP client used for standard JSON API calls.
func (c *Client) HTTPClient() *http.Client { return c.httpClient }

// SSEClient returns the HTTP client used for SSE requests.
func (c *Client) SSEClient() *http.Client { return c.sseClient }

// SigningKey returns the client's signing key, or nil for legacy/custodial clients.
func (c *Client) SigningKey() ed25519.PrivateKey { return c.signingKey }

// InteractiveSigner is the signer of a client whose key signs through one,
// nil for a client holding its key.
func (c *Client) InteractiveSigner() InteractiveSigner { return c.interactiveSigner }

// DID returns the client's DID, or empty for legacy/custodial clients.
func (c *Client) DID() string { return c.did }

// ParticipantDID returns the represented identity for conversation matching.
// Grant request authentication still uses DID(), the session signing identity.
func (c *Client) ParticipantDID() string {
	if strings.TrimSpace(c.grantID) != "" {
		return strings.TrimSpace(c.custodySubject.DIDKey)
	}
	return c.did
}

// Address returns the client's address, if configured.
func (c *Client) Address() string { return c.address }

// SetAddress sets the client's agent address (namespace/alias) for use in
// signed message envelopes.
func (c *Client) SetAddress(address string) { c.address = address }

// SetUserAgent identifies this client's transport on every request (e.g. the
// beads mail delegate announces itself so operators can count usage without
// ever marking message content).
func (c *Client) SetUserAgent(userAgent string) { c.userAgent = strings.TrimSpace(userAgent) }

// SetE2EESenderAddress sets the address to place in E2EE sender metadata.
// Use an explicit address from identity/certificate state, not a display
// fallback derived from domain + alias.
func (c *Client) SetE2EESenderAddress(address string) {
	c.e2eeSenderAddress = strings.TrimSpace(address)
	c.e2eeSenderAddressSet = true
}

func (c *Client) e2eeAddress() string {
	if c.e2eeSenderAddressSet {
		return strings.TrimSpace(c.e2eeSenderAddress)
	}
	return strings.TrimSpace(c.address)
}

func (c *Client) addressAlias() string {
	parts := strings.SplitN(c.address, "/", 2)
	if len(parts) == 2 && parts[1] != "" {
		return parts[1]
	}
	return ""
}

func (c *Client) signedPayloadFrom(identityTarget, preferAlias bool) string {
	from := strings.TrimSpace(c.address)
	if c.signingKey == nil && c.interactiveSigner == nil {
		return from
	}
	if identityTarget {
		if from == "" {
			return strings.TrimSpace(c.did)
		}
		return from
	}
	if preferAlias {
		if c.teamCertificateHeader() != "" {
			if alias := c.certAlias; alias != "" {
				return alias
			}
		}
		if alias := c.addressAlias(); alias != "" {
			return alias
		}
	}
	if from == "" {
		return strings.TrimSpace(c.did)
	}
	return from
}

// teamAddressOutsideNamespace is the sender address that a mail to `to`
// signs in its `from` when `to` is an address in another namespace (another
// organisation) and this client is a team member with no address of its own.
// Otherwise it is empty, and the mail signs what signedPayloadFrom gives.
//
// The service names such a sender by its team address, `<team domain>/<alias>`
// (server/src/aweb/messaging/sender_address.py, sender_address), and a mail
// that leaves the service by federation must sign exactly that name
// (server/src/aweb/federation/envelope.py, _enforce_signed_payload_binding).
// A mail that stays on the service accepts it too: the service allows the
// sender's alias, address, did:key or did:aw
// (server/src/aweb/messaging/mail_send.py, _validate_signed_mail_payload).
// A mail inside the team's own namespace is not touched, so its signed bytes
// stay as they are. A global identity with a did:aw and no address is not
// touched either: the service names it by no address at all.
func (c *Client) teamAddressOutsideNamespace(to string) string {
	if c == nil || strings.TrimSpace(c.address) != "" || c.certAlias == "" || c.teamCertificateHeader() == "" {
		return ""
	}
	if c.certIdentityScope == IdentityModeGlobal && (c.certMemberDIDAW != "" || strings.TrimSpace(c.stableID) != "") {
		return ""
	}
	teamDomain, _, err := ParseTeamID(c.teamID)
	if err != nil {
		return ""
	}
	to = strings.TrimSpace(to)
	if _, _, member := splitTeamMemberReference(to); member {
		return ""
	}
	domain, _, ok := splitRegistryAddress(to)
	if !ok || domain == teamDomain {
		return ""
	}
	return teamDomain + "/" + c.certAlias
}

// SetStableID sets the client's stable identifier (did:aw:...) for use
// as from_stable_id in outgoing signed envelopes.
func (c *Client) SetStableID(id string) {
	c.stableID = id
	if strings.TrimSpace(id) != "" {
		c.requireRecipientBinding = true
	}
}

// SetIDChain sets the optional public proof presented on authenticated requests.
// Encoding checks shape, limits and signatures, never ancestry authority.
func (c *Client) SetIDChain(bundle map[string]any) error {
	if bundle == nil {
		c.idChainHeader = ""
		return nil
	}
	header, err := EncodeIDChainHeader(bundle)
	if err != nil {
		return err
	}
	c.idChainHeader = header
	return nil
}

// StableID returns the client's stable identifier, if configured.
func (c *Client) StableID() string { return c.stableID }

// SetRequireRecipientBindingForDirectAddresses controls whether signed direct
// address sends must bind the recipient address to a current did:key before
// posting. Global identity clients should enable this so private or hidden
// registry addresses fail closed instead of falling through to local routing.
func (c *Client) SetRequireRecipientBindingForDirectAddresses(required bool) {
	c.requireRecipientBinding = required
}

// SetResolver sets the identity resolver used to resolve recipient DIDs
// for to_did binding in signed envelopes.
func (c *Client) SetResolver(r IdentityResolver) { c.resolver = r }

// Resolver returns the configured identity resolver, if any.
func (c *Client) Resolver() IdentityResolver { return c.resolver }

// TeamKeyNotCurrent is the refusal of a team certificate under a key the
// team no longer holds.
const TeamKeyNotCurrent = "team_key_not_current"

// TeamCertificateRefresh installs the certificate now recorded for the
// client's member and returns its X-AWID-Team-Certificate header, or "" when
// there is none newer than the one presented.
type TeamCertificateRefresh func(ctx context.Context) (string, error)

// SetTeamCertificateRefresh makes a request the server refuses as
// team_key_not_current refresh the team certificate once and be sent again.
func (c *Client) SetTeamCertificateRefresh(refresh TeamCertificateRefresh) {
	c.teamCertRefresh = refresh
}

func (c *Client) teamCertificateHeader() string {
	c.teamCertMu.RLock()
	defer c.teamCertMu.RUnlock()
	return c.teamCertHeader
}

// refreshSupersededTeamCertificate reports whether resp refuses the client's
// team certificate as team_key_not_current and a newer certificate is now
// installed, so the request is to be sent again with it. Otherwise resp's
// body is left readable.
func (c *Client) refreshSupersededTeamCertificate(ctx context.Context, resp *http.Response) (bool, error) {
	if resp.StatusCode != http.StatusUnauthorized || c.teamCertRefresh == nil || c.teamCertificateHeader() == "" {
		return false, nil
	}
	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	var refusal struct {
		Detail struct {
			Code string `json:"code"`
		} `json:"detail"`
	}
	if json.Unmarshal(data, &refusal) != nil || refusal.Detail.Code != TeamKeyNotCurrent {
		return false, nil
	}
	header, err := c.teamCertRefresh(ctx)
	if err != nil {
		return false, fmt.Errorf("the server refused the team certificate as under a superseded team key, and installing the certificate now recorded for this member failed: %w", err)
	}
	if header == "" {
		return false, nil
	}
	c.teamCertMu.Lock()
	c.teamCertHeader = header
	c.teamCertMu.Unlock()
	return true, nil
}

// HasTeamCertificateAuth reports whether this client can authenticate with a
// team certificate — the credential TeamRosterResolver requires for
// certificate-authenticated roster reads.
func (c *Client) HasTeamCertificateAuth() bool {
	return c != nil && strings.TrimSpace(c.teamCertificateHeader()) != "" && len(c.signingKey) != 0
}

func (c *Client) custodyAudience(ctx context.Context) (string, error) {
	audience := "local-resident-custody"
	if c != nil && c.plainMessageSigner != nil {
		if provider, ok := c.plainMessageSigner.(interface {
			ServiceAudience(context.Context) (string, error)
		}); ok {
			got, err := provider.ServiceAudience(ctx)
			if err != nil {
				return "", err
			}
			audience = got
		}
	}
	return audience, nil
}

// E2EESendUnavailable says why this client cannot encrypt a message end to
// end, or is empty when it can.
func (c *Client) E2EESendUnavailable() string {
	reason, _ := c.e2eeSenderGap()
	return reason
}

// e2eeSenderGap is why this client cannot encrypt a message: a reason for a
// continuation's notice, and the refusal an encrypted send returns. Both are
// empty when it can encrypt.
func (c *Client) e2eeSenderGap() (string, error) {
	if c == nil || c.signingKey == nil || strings.TrimSpace(c.did) == "" {
		return "this identity has no local self-custodial signing key", errors.New("E2E messaging requires a local self-custodial signing key")
	}
	if c.e2eeCustody() != nil {
		return "", nil
	}
	if !c.canSignMessages() {
		return "this identity grant has no custody socket to sign encrypted envelopes", errors.New("E2E messaging requires the subject identity signing key; identity grants cannot sign encrypted message envelopes")
	}
	if c.e2eeEncryptionKey == nil {
		return "this identity has no local encryption key (`aw id encryption-key setup` creates one)", errors.New("E2E messaging requires a local encryption key; upgrade aw and run `aw id encryption-key setup`, or pass --plaintext only for explicit server-readable messaging")
	}
	return "", nil
}

func (c *Client) e2eeCustody() E2EECustodyClient {
	if c == nil || c.plainMessageSigner == nil || strings.TrimSpace(c.grantID) == "" {
		return nil
	}
	custody, supported := c.plainMessageSigner.(E2EECustodyClient)
	if !supported {
		return nil
	}
	return custody
}

type custodyMessageKind string

const custodyChatMessage custodyMessageKind = "chat"

type custodyEnvelopeMessage struct {
	Kind                custodyMessageKind
	Subject             string
	Body                string
	MessageID           string
	ConversationID      string
	ReplyTo             string
	Recipients          []E2EERecipientKey
	DeliveryOrigin      string
	ObservedInboundMode string
}

func (c *Client) createCustodyE2EEEnvelope(ctx context.Context, custody E2EECustodyClient, message custodyEnvelopeMessage) (*E2EEMessageEnvelope, error) {
	if c == nil || custody == nil {
		return nil, errors.New("custody_unavailable")
	}
	audience, err := c.custodyAudience(ctx)
	if err != nil {
		return nil, err
	}
	req := &E2EEEnvelopeCreateRequest{
		Version:             1,
		Operation:           string(custodyCreateEnvelope),
		GrantID:             strings.TrimSpace(c.grantID),
		SessionDIDKey:       strings.TrimSpace(c.did),
		TeamID:              firstNonEmptyString(c.custodySubject.TeamID, c.teamID),
		SubjectDIDAW:        firstNonEmptyString(c.custodySubject.DIDAW, c.stableID),
		SubjectDIDKey:       strings.TrimSpace(c.custodySubject.DIDKey),
		Audience:            audience,
		Kind:                string(message.Kind),
		Subject:             message.Subject,
		Body:                message.Body,
		MessageID:           message.MessageID,
		ConversationID:      message.ConversationID,
		ReplyToMessageID:    message.ReplyTo,
		Recipients:          message.Recipients,
		DeliveryOrigin:      message.DeliveryOrigin,
		ObservedInboundMode: message.ObservedInboundMode,
	}
	if err := SignE2EECreateCustodyProof(c.signingKey, req); err != nil {
		return nil, err
	}
	out, err := custody.CreateE2EEEnvelope(ctx, req)
	if err != nil {
		return nil, err
	}
	if out == nil || out.EncryptedEnvelope == nil {
		return nil, errors.New("custody returned no encrypted envelope")
	}
	return out.EncryptedEnvelope, nil
}

// SetE2EEKey installs the encryption assertion and private key used to decrypt incoming envelopes.
func (c *Client) SetE2EEKey(assertion *EncryptionKeyAssertion, privateKey *ecdh.PrivateKey) {
	if c == nil {
		return
	}
	c.e2eeEncryptionKey = assertion
	c.e2eePrivateKey = privateKey
}

// E2EEArchivedKeyLoader returns this identity's archived encryption private key
// for keyID, the key a received wrap names when it is not the active one.
type E2EEArchivedKeyLoader func(keyID string) (*ecdh.PrivateKey, error)

// SetE2EEArchivedKeyLoader installs the lookup used to read messages wrapped to
// an encryption key this identity has since rotated away from.
func (c *Client) SetE2EEArchivedKeyLoader(loader E2EEArchivedKeyLoader) {
	if c == nil {
		return
	}
	c.e2eeArchivedKey = loader
}

// ResolveIdentity resolves an alias, address or DID through the configured resolver.
func (c *Client) ResolveIdentity(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	if c == nil || c.resolver == nil {
		return nil, errors.New("aweb: no identity resolver configured")
	}
	return c.resolver.Resolve(ctx, identifier)
}

// PinMigrationOutcome names why an upgrade-on-first-sight migration was
// declined. The action is the same in every case — both pins are kept — but the
// operator situations differ: a same-identity decline is expected, a conflict is
// a different identity holding the stable id, and an unclassifiable one is
// repairable by recording the occupant's did:key.
type PinMigrationOutcome string

const (
	PinMigrationSameIdentity   PinMigrationOutcome = "same_identity"
	PinMigrationConflict       PinMigrationOutcome = "conflict"
	PinMigrationUnclassifiable PinMigrationOutcome = "unclassifiable"
	// PinMigrationTeamUnconfirmed: a pin under a member name's earlier
	// namespace/name key was kept, because the team roster does not name its
	// identity for that name.
	PinMigrationTeamUnconfirmed PinMigrationOutcome = "team_unconfirmed"
)

// PinMigrationDecline reports a migration that did not happen.
type PinMigrationDecline struct {
	Outcome     PinMigrationOutcome
	StableID    string
	Address     string
	OccupantDID string
	IncomingDID string
}

// SetPinMigrationObserver registers a callback invoked when a stable-id
// migration is declined because the stable-id key already holds another pin.
func (c *Client) SetPinMigrationObserver(observe func(PinMigrationDecline)) {
	c.pinMigrationObserver = observe
}

// reportPinMigrationDecline classifies a declined migration by whether the
// occupant of the stable-id key can be shown to be the same identity. An
// occupant with no recorded did:key cannot be classified either way, and an
// absent field must never be read as proof of sameness.
func (c *Client) reportPinMigrationDecline(occupant *Pin, incomingDID, stableID, address string) {
	if c.pinMigrationObserver == nil {
		return
	}
	outcome := PinMigrationConflict
	switch {
	case strings.TrimSpace(occupant.DIDKey) == "":
		outcome = PinMigrationUnclassifiable
	case occupant.DIDKey == incomingDID:
		outcome = PinMigrationSameIdentity
	}
	c.pinMigrationObserver(PinMigrationDecline{
		Outcome:     outcome,
		StableID:    stableID,
		Address:     address,
		OccupantDID: occupant.DIDKey,
		IncomingDID: incomingDID,
	})
}

// SetPinStore sets the TOFU pin store for sender identity verification.
// If path is non-empty, the store is persisted to disk after updates.
func (c *Client) SetPinStore(ps *PinStore, path string) {
	c.pinStore = ps
	c.pinStorePath = path
	c.pinStoreBaseline = nil
	c.pinStoreBaselineErr = nil
	if ps != nil {
		c.pinStoreBaseline, c.pinStoreBaselineErr = ps.Encode()
	}
}

// SetPinStorePersister installs the cross-process compare-and-set writer used by
// aw. The callback must lock, reload, verify expectedYAML, and refuse a stale
// mutation before writing desiredYAML.
func (c *Client) SetPinStorePersister(persist func(path string, expectedYAML, desiredYAML []byte) error) {
	c.pinStorePersister = persist
}

// LatestClientVersion returns the most recent X-Latest-Client-Version header
// value seen in any API response, or empty if no header was received.
func (c *Client) LatestClientVersion() string {
	if v, ok := c.latestClientVersion.Load().(string); ok {
		return v
	}
	return ""
}

func (c *Client) canonicalTrustAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if strings.Contains(address, "/") || strings.Contains(address, "~") {
		return address
	}
	// A member name is team-scoped (docs/identity.md:93-107): a sender known
	// only by name is looked up and pinned as team/name in the authenticated
	// team, never as an address.
	if team := strings.TrimSpace(c.teamID); team != "" {
		if _, _, err := ParseTeamID(team); err == nil {
			return team + "/" + address
		}
	}
	if namespace := c.namespaceSlug(); namespace != "" {
		return namespace + "/" + address
	}
	return address
}

// namespaceMemberNameKey is the namespace/name key a bare member name is
// pinned under by clients that predate team/name; "" when address is not a bare name or the
// client has no team.
func (c *Client) namespaceMemberNameKey(address string) string {
	address = strings.TrimSpace(address)
	if address == "" || strings.Contains(address, "/") || strings.Contains(address, "~") {
		return ""
	}
	if _, _, err := ParseTeamID(strings.TrimSpace(c.teamID)); err != nil {
		return ""
	}
	if namespace := c.namespaceSlug(); namespace != "" {
		return namespace + "/" + address
	}
	domain, _, _ := ParseTeamID(strings.TrimSpace(c.teamID))
	return domain + "/" + address
}

// migrateMemberNamePin moves a pin from a member name's earlier
// namespace/name key to its team/name key when the team roster names that
// pin's identity for the name. Otherwise the pin is kept where it is and
// reported: it is never dropped. The caller holds the pin store lock.
func (c *Client) migrateMemberNamePin(rawAddress, trustAddress string, meta *agentMeta) {
	namespaceKey := c.namespaceMemberNameKey(rawAddress)
	if namespaceKey == "" || namespaceKey == trustAddress {
		return
	}
	pinKey, pinned := c.pinStore.Addresses[namespaceKey]
	if !pinned {
		return
	}
	if _, taken := c.pinStore.Addresses[trustAddress]; taken {
		return
	}
	pin := c.pinStore.Pins[pinKey]
	if pin != nil && meta != nil && meta.Resolved && meta.Authoritative && meta.namesPin(pinKey, pin) {
		delete(c.pinStore.Addresses, namespaceKey)
		c.pinStore.Addresses[trustAddress] = pinKey
		pin.Address = trustAddress
		return
	}
	if c.pinMigrationObserver == nil {
		return
	}
	occupantDID := ""
	if pin != nil {
		occupantDID = pin.DIDKey
	}
	incomingDID := ""
	if meta != nil {
		incomingDID = meta.DID
	}
	c.pinMigrationObserver(PinMigrationDecline{
		Outcome:     PinMigrationTeamUnconfirmed,
		StableID:    pinKey,
		Address:     namespaceKey,
		OccupantDID: occupantDID,
		IncomingDID: incomingDID,
	})
}

func (c *Client) isCurrentTeamRosterReference(address string) bool {
	if _, _, ok := splitTeamMemberReference(address); ok {
		return true
	}
	chain, ok := c.resolver.(*ChainResolver)
	if !ok || chain.Team == nil {
		return false
	}
	_, _, ok = chain.Team.reference(address)
	return ok
}

// resolveAgentMeta returns cached identity-scope/custody metadata for a sender address.
// On first contact, resolves via the client's IdentityResolver and caches the result.
// Returns an unresolved marker if no resolver is set or resolution fails.
func (c *Client) resolveAgentMeta(ctx context.Context, address string) *agentMeta {
	return c.resolveAgentMetaFresh(ctx, address, false)
}

func (c *Client) resolveAgentMetaFresh(ctx context.Context, address string, forceRefresh bool) *agentMeta {
	rawAddress := strings.TrimSpace(address)
	trustAddress := c.canonicalTrustAddress(rawAddress)
	if trustAddress == "" {
		return &agentMeta{}
	}
	if !forceRefresh {
		if v, ok := c.metaCache.Load(trustAddress); ok {
			return v.(*agentMeta)
		}
	}
	resolutionError := "no_resolver"
	if c.resolver != nil {
		resolve := c.resolver.Resolve
		if forceRefresh {
			fresh, ok := c.resolver.(FreshIdentityResolver)
			if !ok {
				return &agentMeta{ResolutionError: "unavailable"}
			}
			resolve = fresh.ResolveFresh
		}
		if identity, err := resolve(ctx, trustAddress); err == nil {
			meta := &agentMeta{
				DID:                    strings.TrimSpace(identity.DID),
				StableID:               strings.TrimSpace(identity.StableID),
				IdentityScope:          IdentityModeGlobal,
				Custody:                CustodySelf,
				Resolved:               true,
				Authoritative:          identity.ResolvedVia == "registry" || identity.ResolvedVia == "team_roster",
				RegistryAddressMissing: identity.ResolvedVia == ResolvedViaPinAfterRegistryMiss,
			}
			if identity.IdentityScope != "" {
				meta.IdentityScope = NormalizeIdentityScope(identity.IdentityScope)
			}
			if identity.Custody != "" {
				meta.Custody = identity.Custody
			}
			c.metaCache.Store(trustAddress, meta)
			return meta
		} else {
			resolutionError = "unavailable"
			if code, ok := HTTPStatusCode(err); ok && code == http.StatusNotFound {
				resolutionError = "not_found"
			}
		}
	}
	// A bare alias is a display name, not an address the sender claims, so
	// there is no address-to-key binding to report on.
	if !forceRefresh && rawAddress != trustAddress {
		return &agentMeta{}
	}
	// Not cached, so a failure is asked again on the next message.
	return &agentMeta{ResolutionError: resolutionError}
}

// NormalizeSenderTrust applies sender-specific trust normalization after
// signature verification. It suppresses contact tags for local senders and
// then applies continuity pinning using shared resolver metadata.
func (c *Client) NormalizeSenderTrust(ctx context.Context, status VerificationStatus, rawAddress, fromDID, fromStableID string, ra *RotationAnnouncement, repl *ReplacementAnnouncement, isContact *bool) (VerificationStatus, *bool) {
	return checkedAsVerified(status, func(status VerificationStatus) (VerificationStatus, *bool) {
		return c.normalizeSenderTrust(ctx, status, rawAddress, fromDID, fromStableID, "", ra, repl, isContact)
	})
}

// receivedAt is a mail row's own created_at, empty for anything else.
func (c *Client) normalizeSenderTrust(ctx context.Context, status VerificationStatus, rawAddress, fromDID, fromStableID, receivedAt string, ra *RotationAnnouncement, repl *ReplacementAnnouncement, isContact *bool) (VerificationStatus, *bool) {
	// Mail applies recipient binding before sender continuity normalization.
	// Never let local-sender cache reconciliation weaken that authoritative
	// recipient mismatch to verification_stale.
	recipientBindingMismatch := status == IdentityMismatch
	if strings.TrimSpace(rawAddress) == "" {
		return status, isContact
	}
	trustAddress := c.canonicalTrustAddress(rawAddress)
	localTeamReference := c.isCurrentTeamRosterReference(trustAddress)
	if !status.Trusted() &&
		localTeamReference && strings.TrimSpace(fromStableID) == "" {
		return status, isContact
	}
	var meta *agentMeta
	acceptedSignature := status.Trusted()
	// A local sender is verified only through the live team roster. A bare
	// alias that cannot be formed into a roster reference fails closed.
	if acceptedSignature && !recipientBindingMismatch && !localTeamReference && strings.TrimSpace(fromStableID) == "" &&
		!strings.ContainsAny(trustAddress, "/~") {
		return VerificationStale, nil
	}
	if acceptedSignature && !recipientBindingMismatch && localTeamReference && strings.TrimSpace(fromDID) != "" {
		fresh := c.resolveAgentMetaFresh(ctx, rawAddress, true)
		if fresh == nil || !fresh.Resolved {
			if fresh != nil && fresh.ResolutionError == "not_found" {
				return IdentityMismatch, nil
			}
			return VerificationStale, nil
		}
		if fresh.IdentityScope == IdentityModeLocal {
			return c.verifyResolvedLocalSender(fresh, strings.TrimSpace(rawAddress), trustAddress, fromDID, status), nil
		}
		if strings.TrimSpace(fromStableID) == "" {
			return IdentityMismatch, nil
		}
		meta = fresh
	}
	if meta == nil {
		meta = c.resolveAgentMeta(ctx, rawAddress)
	}
	if strings.TrimSpace(fromStableID) == "" || (meta.Resolved && meta.IdentityScope == IdentityModeLocal) {
		isContact = nil
	}
	evidence := c.checkStableIdentityRegistry(ctx, status, trustAddress, fromDID, fromStableID, receivedAt)
	status = c.checkResolvedSenderPin(ctx, resolvedSenderPinCheck{Status: evidence.status, RawAddress: strings.TrimSpace(rawAddress), TrustAddress: trustAddress, FromDID: fromDID, FromStableID: fromStableID, Rotation: ra, Replacement: repl, Metadata: meta, Registry: evidence})
	// The registry's verified head is recorded whatever the message's own
	// status: it is what this client has now seen of that registry's log. An
	// advanced anti-rollback checkpoint that is not durable would let the next
	// process accept a log head we have already moved past (default-aajc.8),
	// so a failure to commit it must not be reported as verified.
	if evidence.head != nil && evidence.registryURL != "" {
		if err := c.saveIdentityCheckpoint(identityCheckpointWrite{RegistryURL: evidence.registryURL, StableID: fromStableID, Head: evidence.head, CarriesPinAnchor: evidence.pinAnchorSeed}); err != nil {
			if status == Verified || status == VerifiedCustodial {
				status = VerificationStale
			}
		}
	}
	if status == IdentityMismatch && !recipientBindingMismatch && localTeamReference && strings.TrimSpace(fromDID) != "" && !strings.HasPrefix(strings.TrimSpace(fromStableID), "did:aw:") {
		status = c.verifyLocalSenderAgainstCurrentRoster(ctx, strings.TrimSpace(rawAddress), trustAddress, fromDID)
	}
	return status, isContact
}

func (c *Client) verifyLocalSenderAgainstCurrentRoster(ctx context.Context, rawAddress, trustAddress, fromDID string) VerificationStatus {
	fresh := c.resolveAgentMetaFresh(ctx, rawAddress, true)
	if fresh == nil || !fresh.Resolved {
		if fresh != nil && fresh.ResolutionError == "not_found" {
			return IdentityMismatch
		}
		return VerificationStale
	}
	if fresh.IdentityScope != IdentityModeLocal {
		return IdentityMismatch
	}
	return c.verifyResolvedLocalSender(fresh, rawAddress, trustAddress, fromDID, Verified)
}

func (c *Client) verifyResolvedLocalSender(fresh *agentMeta, rawAddress, trustAddress, fromDID string, acceptedStatus VerificationStatus) VerificationStatus {
	if strings.TrimSpace(fresh.DID) == "" {
		return VerificationStale
	}
	if strings.TrimSpace(fresh.DID) != strings.TrimSpace(fromDID) {
		return IdentityMismatch
	}
	c.releaseTeamNamePin(rawAddress, trustAddress)
	return acceptedStatus
}

// releaseTeamNamePin frees a team-scoped member name the roster now gives to
// a local identity: the previous holder's pin moves to a retired key that
// keeps its record and anti-rollback anchor (Antares 2e8881d7, the delivering
// server never deletes a pin). A real domain/name address is not a team
// name: its pin is never touched here.
func (c *Client) releaseTeamNamePin(rawAddress, trustAddress string) {
	if c.pinStore == nil || !teamScopedName(rawAddress) {
		return
	}
	retiredAt := time.Now().UTC().Format(time.RFC3339)
	c.pinStore.mu.Lock()
	moved := false
	for _, key := range []string{trustAddress, strings.TrimSpace(rawAddress)} {
		if key != "" {
			moved = c.pinStore.RetireAddress(key, "retired:"+key+"@"+retiredAt) || moved
		}
	}
	c.pinStore.mu.Unlock()
	if moved {
		// A move that does not persist leaves the old binding on disk, so the
		// next process is stricter, not laxer. Not a continuity claim.
		c.persistPinMaintenance()
	}
}

// teamScopedName reports a sender reference that is a member name: bare, or
// qualified by its team (team:domain/name), never a domain/name address.
func teamScopedName(reference string) bool {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return false
	}
	if !strings.Contains(reference, "/") && !strings.Contains(reference, "~") {
		return true
	}
	_, _, ok := splitTeamMemberReference(reference)
	return ok
}

// NormalizeRecipientBinding applies the local recipient-binding check after
// signature verification and any sender-side trust normalization.
func (c *Client) NormalizeRecipientBinding(status VerificationStatus, toDID string, toStableID string) VerificationStatus {
	return c.checkRecipientBinding(status, toDID, toStableID)
}

// registryEvidence is what the registry pass established for one message.
type registryEvidence struct {
	status VerificationStatus
	// currentKeyConfirmed: the registry's verified current key is the
	// signing key.
	currentKeyConfirmed bool
	// retiredKey: the signing key is not the current one, and the registry's
	// log shows it was the identity's when the service received the mail.
	// Such a message never creates, moves or refreshes a pin.
	retiredKey bool
	// movedRegistry: the answering registry had no checkpoint for this
	// identity while another registry has one. Across a move only the pin's
	// key binding protects, so the pin does not follow a key change.
	movedRegistry bool
	head          *VerifiedLogHead
	registryURL   string
	// pinAnchorSeed: the verification was seeded from the pin's legacy
	// anchor, which the new checkpoint then carries.
	pinAnchorSeed bool
}

func (c *Client) checkStableIdentityRegistry(ctx context.Context, status VerificationStatus, trustAddress, fromDID, fromStableID, receivedAt string) registryEvidence {
	evidence := registryEvidence{status: status}
	if status != Verified || strings.TrimSpace(fromStableID) == "" || strings.TrimSpace(fromDID) == "" {
		return evidence
	}
	if !strings.HasPrefix(strings.TrimSpace(fromStableID), "did:aw:") {
		return evidence
	}
	verifier, ok := c.resolver.(StableIdentityVerifier)
	if !ok {
		return evidence
	}
	// The resolver's in-memory head cache refuses a sequence regression or a
	// split view, but is forgotten on restart; the persisted checkpoint for
	// the answering registry seeds it, so a registry cannot serve a valid
	// truncated prefix and roll a rotated identity back (default-aajc.8).
	var result *StableIdentityVerification
	if checkpointed, ok := c.resolver.(CheckpointedStableIdentityVerifier); ok {
		result = checkpointed.VerifyStableIdentityCheckpointed(ctx, trustAddress, fromStableID, fromDID, func(registryURL string) *VerifiedLogHead {
			head, fromPin := c.identityCheckpointOrPinAnchor(registryURL, fromStableID)
			evidence.pinAnchorSeed = fromPin
			return head
		})
	} else if currentVerifier, ok := c.resolver.(CurrentStableIdentityVerifier); ok {
		result = currentVerifier.VerifyStableIdentityCurrent(ctx, trustAddress, fromStableID, fromDID)
	} else {
		result = verifier.VerifyStableIdentity(ctx, trustAddress, fromStableID)
	}
	if result == nil {
		return evidence
	}
	switch result.Outcome {
	case StableIdentityStaleCache:
		evidence.status = VerificationStale
	case StableIdentityVerified:
		currentDIDKey := strings.TrimSpace(result.CurrentDIDKey)
		if currentDIDKey != "" && currentDIDKey != fromDID {
			// A key the owner has rotated away keeps the mail the service
			// received while it was theirs (aweb-aeif).
			evidence.status = IdentityMismatch
			if registry := c.addressRegistry(); registry != nil && result.RegistryURL != "" {
				evidence.status = registry.retiredKeyStatus(ctx, result.RegistryURL, fromStableID, currentDIDKey, fromDID, receivedAt)
			}
			if evidence.status != Verified {
				return evidence
			}
			evidence.status = status
			evidence.retiredKey = true
			evidence.head = result.VerifiedHead
			evidence.registryURL = result.RegistryURL
			return evidence
		}
		evidence.currentKeyConfirmed = currentDIDKey == fromDID
		evidence.head = result.VerifiedHead
		evidence.registryURL = result.RegistryURL
		evidence.movedRegistry = result.NewCheckpoint && c.identityCheckpointedElsewhere(result.RegistryURL, fromStableID)
	case StableIdentityHardError:
		evidence.status = IdentityMismatch
	}
	return evidence
}

// CheckTOFUPin checks a verified message against the TOFU pin store.
// On first contact, creates a pin. On subsequent contact with matching DID,
// updates last_seen. On DID mismatch, checks for a valid rotation announcement
// before returning IdentityMismatch.
// Returns the status unchanged if no pin store is set, the message is not
// verified, or from_did/from_address is empty.
// Uses the resolver to determine the sender's identity scope (local identities
// skip pinning) and custody (custodial agents return VerifiedCustodial).
//
// When fromStableID is present, pins are keyed by stable_id instead of did:key.
// The pin stores the last observed did:key for that stable identity, so a
// stable_id can survive key rotation while still enforcing continuity.
func (c *Client) CheckTOFUPin(ctx context.Context, status VerificationStatus, fromAddress, fromDID, fromStableID string, ra *RotationAnnouncement, repl *ReplacementAnnouncement) VerificationStatus {
	if c.pinStore == nil || (status != Verified && status != VerifiedCustodial) || fromDID == "" || fromAddress == "" {
		return status
	}

	// Validate stable_id prefix before using it as a pin key.
	if fromStableID != "" && !strings.HasPrefix(fromStableID, "did:aw:") {
		fromStableID = "" // Treat invalid prefix as absent.
	}

	trustAddress := c.canonicalTrustAddress(fromAddress)
	meta := c.resolveAgentMeta(ctx, trustAddress)
	return c.checkResolvedSenderPin(ctx, resolvedSenderPinCheck{Status: status, RawAddress: strings.TrimSpace(fromAddress), TrustAddress: trustAddress, FromDID: fromDID, FromStableID: fromStableID, Rotation: ra, Replacement: repl, Metadata: meta, Registry: registryEvidence{status: status}})
}

type resolvedSenderPinCheck struct {
	Status       VerificationStatus
	RawAddress   string
	TrustAddress string
	FromDID      string
	FromStableID string
	Rotation     *RotationAnnouncement
	Replacement  *ReplacementAnnouncement
	Metadata     *agentMeta
	// Registry is what the registry pass established for this message.
	Registry registryEvidence
}

func (c *Client) checkResolvedSenderPin(ctx context.Context, check resolvedSenderPinCheck) VerificationStatus {
	status := check.Status
	rawAddress := check.RawAddress
	trustAddress := check.TrustAddress
	fromDID := check.FromDID
	fromStableID := check.FromStableID
	ra := check.Rotation
	repl := check.Replacement
	meta := check.Metadata
	evidence := check.Registry
	registryConfirmedCurrentKey := evidence.currentKeyConfirmed
	if (status != Verified && status != VerifiedCustodial) || fromDID == "" || trustAddress == "" || meta == nil {
		return status
	}
	if !meta.Resolved && meta.ResolutionError == "" {
		return status
	}
	if evidence.retiredKey {
		return c.retiredKeySenderStatus(status, trustAddress, fromStableID, meta)
	}
	// The address belongs to this sender when the registry confirmed the
	// stable identity's current key, or the authority for the address named
	// the signing key and the stable identity the sender claims.
	confirmed := registryConfirmedCurrentKey || meta.names(fromDID, fromStableID)
	if c.pinStore == nil {
		if meta.Resolved && meta.IdentityScope == IdentityModeLocal {
			return status
		}
		if !confirmed {
			return unconfirmedSenderStatus(meta, fromStableID)
		}
		if meta.Custody == CustodyCustodial && status == Verified {
			return VerifiedCustodial
		}
		return status
	}
	if meta.Resolved && meta.IdentityScope == IdentityModeLocal {
		c.releaseTeamNamePin(rawAddress, trustAddress)
		return status
	}

	if meta.Custody == CustodyCustodial && status == Verified {
		status = VerifiedCustodial
	}

	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()

	c.migrateMemberNamePin(rawAddress, trustAddress, meta)

	pinKey := fromDID
	if fromStableID != "" {
		pinKey = fromStableID

		// Upgrade-on-first-sight: if we have a did:key pin for this address
		// and the did:key matches, migrate to stable_id pin before the check.
		if existingDID, ok := c.pinStore.Addresses[trustAddress]; ok && existingDID == fromDID {
			if existingPin, hasDIDPin := c.pinStore.Pins[fromDID]; hasDIDPin {
				// A stable id is one key and a pin carries one address, so an
				// identity already pinned at another address cannot also move
				// onto that key here. Migrating anyway would overwrite the pin
				// holding the other address and produce a store ParsePinStore
				// refuses, so keep both pins and stay on the did:key for this
				// address. The occupant decides only what gets reported.
				if occupant, occupied := c.pinStore.Pins[fromStableID]; occupied && occupant != existingPin {
					pinKey = fromDID
					c.reportPinMigrationDecline(occupant, fromDID, fromStableID, trustAddress)
				} else {
					delete(c.pinStore.Pins, fromDID)
					existingPin.StableID = fromStableID
					c.pinStore.Pins[fromStableID] = existingPin
					c.pinStore.Addresses[trustAddress] = fromStableID
				}
			}
		}
	}

	pinResult := c.pinStore.CheckPin(trustAddress, pinKey, meta.IdentityScope)
	switch pinResult {
	case PinNew:
		// A pin is written only for a sender the registry confirmed.
		if !confirmed {
			return unconfirmedSenderStatus(meta, fromStableID)
		}
		c.pinStore.StorePin(pinKey, trustAddress, "", "")
		c.pinStore.Pins[pinKey].ConfirmedBy = "registry"
		if fromStableID != "" {
			c.pinStore.Pins[pinKey].StableID = fromStableID
			c.pinStore.Pins[pinKey].DIDKey = fromDID
		}
		status = c.commitContinuity(status)
	case PinOK:
		// A pin does not outlast the authority's own answer: the address now
		// belongs to another key.
		if fromStableID == "" && meta.Resolved && meta.Authoritative && meta.DID != "" && meta.DID != fromDID {
			return IdentityMismatch
		}
		// The message is signed by the key this client pinned, and the registry
		// no longer has the address: not a forgery, not current either
		// (docs/trust-model.md; Antares 2e8881d7).
		if meta.registrySaysNoSuchAddress() {
			if pin, ok := c.pinStore.Pins[pinKey]; !ok || strings.TrimSpace(pin.DIDKey) == "" || pin.DIDKey == fromDID {
				return VerificationStale
			}
		}
		if fromStableID != "" {
			if pin, ok := c.pinStore.Pins[pinKey]; ok && strings.TrimSpace(pin.DIDKey) != "" && pin.DIDKey != fromDID {
				// Same stable identity, different did:key: this is key rotation,
				// which the DID log DOES prove (did:aw -> did:key), so a verified
				// registry chain is sufficient here. It says nothing about address
				// ownership — that is enforced in the mismatch branch below.
				// Across a registry move the new registry's chain has no
				// checkpoint behind it: the pin's key binding decides, and a key
				// other than the pinned one is a mismatch (docs/trust-model.md).
				if registryConfirmedCurrentKey && !evidence.movedRegistry {
					c.pinStore.StorePin(pinKey, trustAddress, "", "")
					c.pinStore.Pins[pinKey].StableID = fromStableID
					c.pinStore.Pins[pinKey].DIDKey = fromDID
					return c.commitContinuity(status)
				}
				if (ra == nil || !c.verifyRotationAnnouncement(ra, fromDID, pin.DIDKey)) &&
					(repl == nil || !c.verifyReplacementAnnouncement(ctx, trustAddress, repl, fromDID, pin.DIDKey)) {
					return IdentityMismatch
				}
			}
		}
		c.pinStore.StorePin(pinKey, trustAddress, "", "")
		if fromStableID != "" {
			c.pinStore.Pins[pinKey].StableID = fromStableID
			c.pinStore.Pins[pinKey].DIDKey = fromDID
		}
		status = c.commitRefresh(status)
	case PinMismatch:
		pinnedKey := c.pinStore.Addresses[trustAddress]
		// A verified DID log proves did:aw -> did:key. It proves NOTHING about
		// which address that identity may claim, so it is not authority to take
		// over an address pinned to a different stable identity: an attacker who
		// legitimately owns did:aw:attacker can have a wholly valid log. Only the
		// address authority can authorize the transfer, via a replacement
		// announcement signed by the namespace controller named in the address's
		// _awid DNS TXT record. Absent that proof the pin stands and the mismatch
		// is reported to the caller.
		if fromStableID != "" && pinnedKey == fromStableID {
			if pin, ok := c.pinStore.Pins[pinnedKey]; ok {
				if strings.TrimSpace(pin.DIDKey) != "" && pin.DIDKey == fromDID {
					c.pinStore.StorePin(pinnedKey, trustAddress, "", "")
					c.pinStore.Pins[pinnedKey].StableID = fromStableID
					return c.commitContinuity(status)
				}
				if strings.TrimSpace(pin.DIDKey) != "" &&
					((ra != nil && c.verifyRotationAnnouncement(ra, fromDID, pin.DIDKey)) ||
						(repl != nil && c.verifyReplacementAnnouncement(ctx, trustAddress, repl, fromDID, pin.DIDKey))) {
					c.pinStore.StorePin(pinnedKey, trustAddress, "", "")
					c.pinStore.Pins[pinnedKey].StableID = fromStableID
					c.pinStore.Pins[pinnedKey].DIDKey = fromDID
					return c.commitContinuity(status)
				}
			}
		}
		if (ra != nil && c.verifyRotationAnnouncement(ra, fromDID, pinnedKey)) ||
			(repl != nil && c.verifyReplacementAnnouncement(ctx, trustAddress, repl, fromDID, pinnedKey)) {
			delete(c.pinStore.Pins, pinnedKey)
			c.pinStore.StorePin(pinKey, trustAddress, "", "")
			if fromStableID != "" {
				c.pinStore.Pins[pinKey].StableID = fromStableID
				c.pinStore.Pins[pinKey].DIDKey = fromDID
			}
			return c.commitContinuity(status)
		}
		return IdentityMismatch
	}
	return status
}

// unconfirmedSenderStatus is what a reader reports for a signed message whose
// sender has no pin and whose address the registry did not confirm.
func unconfirmedSenderStatus(meta *agentMeta, fromStableID string) VerificationStatus {
	switch {
	case meta.ResolutionError == "no_resolver":
		// Nothing was checked and a retry would not help.
		return Unverified
	case meta.ResolutionError == "not_found":
		return IdentityMismatch
	case !meta.Resolved || !meta.Authoritative:
		return VerificationStale
	case meta.DID == "" && fromStableID != "":
		// The authority knows the address and reported no current key for the
		// stable identity, so the signing key could not be checked.
		return VerificationStale
	default:
		// The authority answered and the address is not this sender's.
		return IdentityMismatch
	}
}

// verifyRotationAnnouncement checks that a rotation announcement is valid:
// the old key signed the transition from old_did to new_did, the message's
// from_did matches the announcement's new_did, and the announcement's old_did
// matches the currently pinned DID.
func (c *Client) verifyRotationAnnouncement(ra *RotationAnnouncement, messageDID, pinnedDID string) bool {
	if ra.OldDID == "" || ra.NewDID == "" || ra.OldKeySignature == "" || ra.Timestamp == "" {
		return false
	}
	if !isTimestampFresh(ra.Timestamp) {
		return false
	}
	if ra.NewDID != messageDID {
		return false
	}
	if ra.OldDID != pinnedDID {
		return false
	}
	oldPub, err := ExtractPublicKey(ra.OldDID)
	if err != nil {
		return false
	}
	ok, err := VerifyRotationSignature(oldPub, ra.OldDID, ra.NewDID, ra.Timestamp, ra.OldKeySignature)
	return err == nil && ok
}

func (c *Client) verifyReplacementAnnouncement(ctx context.Context, address string, repl *ReplacementAnnouncement, messageDID, pinnedDID string) bool {
	if repl == nil {
		return false
	}
	if repl.Address == "" || repl.OldDID == "" || repl.NewDID == "" || repl.ControllerDID == "" || repl.Timestamp == "" || repl.ControllerSignature == "" {
		return false
	}
	if !isTimestampFresh(repl.Timestamp) {
		return false
	}
	if repl.Address != address || repl.NewDID != messageDID || repl.OldDID != pinnedDID {
		return false
	}
	if c.resolver == nil {
		return false
	}
	identity, err := c.resolver.Resolve(ctx, address)
	if err != nil {
		return false
	}
	if identity.ControllerDID == "" || identity.ControllerDID != repl.ControllerDID {
		return false
	}
	controllerPub, err := ExtractPublicKey(repl.ControllerDID)
	if err != nil {
		return false
	}
	ok, err := VerifyReplacementSignature(controllerPub, repl.Address, repl.ControllerDID, repl.OldDID, repl.NewDID, repl.Timestamp, repl.ControllerSignature)
	return err == nil && ok
}

// savePinStore commits the trust database. Atomic write via temp+rename.
// Callers that established or rotated a continuity record MUST NOT report the
// message verified when this fails — see commitContinuity.
func (c *Client) savePinStore() error {
	if c.pinStorePath == "" {
		return nil
	}
	if c.pinStorePersister == nil {
		return c.pinStore.Save(c.pinStorePath)
	}

	c.pinStorePersistMu.Lock()
	defer c.pinStorePersistMu.Unlock()
	if c.pinStoreBaselineErr != nil {
		return fmt.Errorf("encode pin-store precondition: %w", c.pinStoreBaselineErr)
	}
	desired, err := c.pinStore.Encode()
	if err != nil {
		return fmt.Errorf("encode desired pin store: %w", err)
	}
	if err := c.pinStorePersister(c.pinStorePath, c.pinStoreBaseline, desired); err != nil {
		return err
	}
	c.pinStoreBaseline = append(c.pinStoreBaseline[:0], desired...)
	return nil
}

// persistPinMaintenance reports failed removal or last-seen maintenance without
// changing trust: a failed removal leaves the stricter old pin on disk, and a
// failed refresh leaves an already-durable continuity record intact.
func (c *Client) persistPinMaintenance() {
	if err := c.savePinStore(); err != nil {
		log.Printf("aweb: could not persist pin-store maintenance: %v. Check the pin-store path and permissions, then retry the command.", err)
	}
}

// commitContinuity persists a newly established or rotated pin and downgrades
// the status when it cannot be made durable. A pin that never reaches disk is
// not continuity: the next process sees no pin, treats the sender as first
// contact, and trusts whoever answers to that address. Reporting "verified" for
// a record we failed to keep would be a claim we cannot honour.
//
// This applies to records that are new or changed. A save that only loses a
// last_seen refresh leaves the durable pin intact and is deliberately not
// downgraded, so a full disk cannot make every already-pinned sender unverifiable.
func (c *Client) commitContinuity(status VerificationStatus) VerificationStatus {
	if err := c.savePinStore(); err != nil {
		c.pinStore.undurable.Store(true)
		return VerificationStale
	}
	c.pinStore.undurable.Store(false)
	return status
}

// commitRefresh persists a change that is NOT itself a continuity claim — a
// last_seen touch on a pin that already matched. Normally a failure here is an
// availability problem and the status stands, because the durable pin is
// unchanged.
//
// It stops standing once a continuity commit has already failed. The mutated pin
// is still in memory, so the next message from that sender takes this path and
// would be reported verified against a record that is not on disk at all. While
// the store is undurable we retry and keep the sender unverified until it lands.
func (c *Client) commitRefresh(status VerificationStatus) VerificationStatus {
	if !c.pinStore.undurable.Load() {
		c.persistPinMaintenance()
		return status
	}
	if err := c.savePinStore(); err != nil {
		return VerificationStale
	}
	c.pinStore.undurable.Store(false)
	return status
}

// checkRecipientBinding downgrades a Verified status to IdentityMismatch
// if the message's recipient binding doesn't match the client's identity.
// A matching stable binding is sufficient across local key rotation; otherwise
// we fall back to the current did:key binding.
func (c *Client) checkRecipientBinding(status VerificationStatus, toDID string, toStableID string) VerificationStatus {
	if !status.Trusted() {
		return status
	}
	if stableID := strings.TrimSpace(c.stableID); stableID != "" && strings.TrimSpace(toStableID) != "" {
		if strings.EqualFold(strings.TrimSpace(toStableID), stableID) {
			return status
		}
		return IdentityMismatch
	}
	if toDID == "" || c.ParticipantDID() == "" {
		return status
	}
	if strings.HasPrefix(strings.TrimSpace(toDID), "did:aw:") {
		if strings.TrimSpace(toStableID) != "" {
			return status
		}
		stableID := strings.TrimSpace(c.stableID)
		if stableID != "" {
			if strings.EqualFold(strings.TrimSpace(toDID), stableID) {
				return status
			}
			return IdentityMismatch
		}
		return status
	}
	if toDID != c.ParticipantDID() {
		return IdentityMismatch
	}
	return status
}

// APIError represents an HTTP error from the aweb API.
type APIError struct {
	StatusCode  int
	Body        string
	RequestID   string
	CfRay       string
	CfMitigated string
	// RetryAfter is the answer's Retry-After header as the server sent it:
	// delta-seconds or an HTTP-date. It is empty when the header is absent.
	RetryAfter      string
	responseSummary string
	// answeringMount is the API base on the request's origin that the client
	// found answering when the configured one answered 404. It is empty
	// otherwise.
	answeringMount string
}

// Error describes the HTTP failure, preserving its structured body and request ID.
func (e *APIError) Error() string {
	text := e.responseText()
	if e.answeringMount != "" {
		text += "\n" + answeringMountAdvice(e.answeringMount)
	}
	return text
}

func (e *APIError) responseText() string {
	var metadata []string
	for _, header := range []struct{ name, value string }{
		{"x-request-id", e.RequestID}, {"cf-ray", e.CfRay}, {"cf-mitigated", e.CfMitigated},
	} {
		if value := errorHeaderValue(header.value); value != "" {
			metadata = append(metadata, header.name+": "+value)
		}
	}
	suffix := ""
	if len(metadata) > 0 {
		suffix = " (" + strings.Join(metadata, ", ") + ")"
	}
	if sentence := refusalSentence(e.StatusCode, e.Body); sentence != "" {
		return sentence + " (" + strings.Join(append([]string{fmt.Sprintf("http %d", e.StatusCode)}, metadata...), ", ") + ")"
	}
	if e.responseSummary != "" {
		return fmt.Sprintf("aweb: http %d%s: %s", e.StatusCode, suffix, e.responseSummary)
	}
	if e.Body == "" {
		return fmt.Sprintf("aweb: http %d%s", e.StatusCode, suffix)
	}
	if e.StatusCode == http.StatusServiceUnavailable && isTransientServiceUnavailableBody(e.Body) {
		return fmt.Sprintf("aweb: service temporarily unavailable (http %d%s): %s", e.StatusCode, suffix, e.Body)
	}
	return fmt.Sprintf("aweb: http %d%s: %s", e.StatusCode, suffix, e.Body)
}

// HTTPStatusCode returns the HTTP status code for API errors.
func HTTPStatusCode(err error) (int, bool) {
	var e *APIError
	if errors.As(err, &e) {
		return e.StatusCode, true
	}
	var registryErr *RegistryError
	if errors.As(err, &registryErr) {
		return registryErr.StatusCode, true
	}
	return 0, false
}

// HTTPRetryAfter returns the Retry-After header of an API error, unparsed, and
// whether the answer carried one.
func HTTPRetryAfter(err error) (string, bool) {
	var e *APIError
	if errors.As(err, &e) && e.RetryAfter != "" {
		return e.RetryAfter, true
	}
	return "", false
}

// HTTPErrorBody returns the response body for API errors.
func HTTPErrorBody(err error) (string, bool) {
	var e *APIError
	if errors.As(err, &e) {
		return e.Body, true
	}
	var registryErr *RegistryError
	if errors.As(err, &registryErr) {
		return registryErr.Detail, true
	}
	return "", false
}

// Get performs an HTTP GET request and decodes the JSON response.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.Do(ctx, http.MethodGet, path, nil, out)
}

// Post performs an HTTP POST request with a JSON body and decodes the JSON response.
func (c *Client) Post(ctx context.Context, path string, in any, out any) error {
	return c.Do(ctx, http.MethodPost, path, in, out)
}

// PostWithHeaders performs an HTTP POST with additional request headers.
func (c *Client) PostWithHeaders(ctx context.Context, path string, in any, out any, extraHeaders map[string]string) error {
	return c.DoWithHeaders(ctx, http.MethodPost, path, in, out, extraHeaders)
}

// Patch performs an HTTP PATCH request with a JSON body and decodes the JSON response.
func (c *Client) Patch(ctx context.Context, path string, in any, out any) error {
	return c.Do(ctx, http.MethodPatch, path, in, out)
}

// Put performs an HTTP PUT request with a JSON body and decodes the JSON response.
func (c *Client) Put(ctx context.Context, path string, in any, out any) error {
	return c.Do(ctx, http.MethodPut, path, in, out)
}

// Delete performs an HTTP DELETE request.
func (c *Client) Delete(ctx context.Context, path string) error {
	return c.Do(ctx, http.MethodDelete, path, nil, nil)
}

// Do performs an HTTP request with optional JSON body and response decoding.
func (c *Client) Do(ctx context.Context, method, path string, in any, out any) error {
	return c.DoWithHeaders(ctx, method, path, in, out, nil)
}

// DoWithHeaders performs an HTTP request with optional JSON body, response
// decoding, and additional request headers.
func (c *Client) DoWithHeaders(ctx context.Context, method, path string, in any, out any, extraHeaders map[string]string) error {
	resp, err := c.DoRawWithHeaders(ctx, method, path, "application/json", in, extraHeaders)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return newAPIError(resp, ReadErrorExcerpt(resp.Body))
	}
	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return err
	}
	return nil
}

// DoRaw performs an HTTP request and returns the raw response.
func (c *Client) DoRaw(ctx context.Context, method, path, accept string, in any) (*http.Response, error) {
	return c.DoRawWithHeaders(ctx, method, path, accept, in, nil)
}

// DoRawWithHeaders performs an HTTP request and returns the raw response.
func (c *Client) DoRawWithHeaders(ctx context.Context, method, path, accept string, in any, extraHeaders map[string]string) (*http.Response, error) {
	var bodyBytes []byte
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		bodyBytes = data
	}

	if strings.HasSuffix(c.baseURL, "/api") && strings.HasPrefix(path, "/api/") {
		path = strings.TrimPrefix(path, "/api")
	}
	buildRequest := func() (*http.Request, error) {
		var reqBody io.Reader
		if bodyBytes != nil {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
		if err != nil {
			return nil, err
		}
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", accept)
		setUserAgent(req, c.userAgent)
		for key, value := range extraHeaders {
			key = strings.TrimSpace(key)
			value = strings.TrimSpace(value)
			if key != "" && value != "" {
				req.Header.Set(key, value)
			}
		}
		if err := c.signRequest(req, bodyBytes); err != nil {
			return nil, err
		}
		return req, nil
	}

	certificateRefreshed := false
	standingRenewed := false
	for attempt := 0; ; attempt++ {
		req, err := buildRequest()
		if err != nil {
			return nil, err
		}
		TraceHTTPRequest(req, bodyBytes)
		resp, err := DoServerRequestWithTimeout(c.httpClient, req, c.baseURL, APITimeout())
		if err != nil {
			decorated := decorateTimeoutError(method, err)
			if shouldRetryAPITransportError(ctx, method, path, bodyBytes, attempt, err) {
				if sleepErr := reportAndSleepAPIRetry(ctx, attempt, method, path); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, decorated
		}
		if resp.Request == nil && isAttachmentFetchPath(req.URL.Path) {
			resp.Request = req
		}
		if err := TraceHTTPResponse(resp); err != nil {
			_ = resp.Body.Close()
			return nil, err
		}
		if v := resp.Header.Get("X-Latest-Client-Version"); v != "" {
			c.latestClientVersion.Store(v)
		}
		if !certificateRefreshed {
			refreshed, err := c.refreshSupersededTeamCertificate(ctx, resp)
			if err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
			if refreshed {
				certificateRefreshed = true
				_ = resp.Body.Close()
				continue
			}
		}
		if !standingRenewed {
			retry, err := c.refreshMemberStanding(req, resp)
			if err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
			if retry {
				standingRenewed = true
				_ = resp.Body.Close()
				continue
			}
		}
		if retry, err := shouldRetryAPIResponse(ctx, method, path, bodyBytes, attempt, resp); err != nil {
			_ = resp.Body.Close()
			return nil, err
		} else if retry {
			_ = resp.Body.Close()
			if sleepErr := reportAndSleepAPIRetry(ctx, attempt, method, path); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		return resp, nil
	}
}

func shouldRetryAPITransportError(ctx context.Context, method, path string, body []byte, attempt int, err error) bool {
	if attempt >= apiTransientMaxRetries || err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return isSafeHTTPMethod(method) || isIdempotentSendRequest(method, path, body)
}

// shouldRetryAPIResponse retries a bare 503 a few times, briefly. A 503 that
// carries Retry-After is returned at once: the service has said when to come
// back, a blind retry before then cannot succeed, and the caller decides
// whether to wait.
func shouldRetryAPIResponse(ctx context.Context, method, path string, body []byte, attempt int, resp *http.Response) (bool, error) {
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable || attempt >= apiTransientMaxRetries || ctx.Err() != nil {
		return false, nil
	}
	if strings.TrimSpace(resp.Header.Get("Retry-After")) != "" {
		return false, nil
	}
	if isSafeHTTPMethod(method) || isIdempotentSendRequest(method, path, body) {
		return true, nil
	}
	return false, nil
}

func reportAndSleepAPIRetry(ctx context.Context, attempt int, method, path string) error {
	retry := attempt + 1
	fmt.Fprintf(os.Stderr, "service temporarily unavailable, retrying %d/%d (%s %s)\n", retry, apiTransientMaxRetries, strings.ToUpper(strings.TrimSpace(method)), path)
	delay := apiTransientBackoffDelay(attempt)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func apiTransientBackoffDelay(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	delay := apiTransientRetryBaseDelay
	for i := 0; i < attempt; i++ {
		delay *= 2
	}
	return delay
}

func isSafeHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func isIdempotentSendRequest(method, path string, body []byte) bool {
	if strings.ToUpper(strings.TrimSpace(method)) != http.MethodPost || !requestBodyHasMessageID(body) {
		return false
	}
	path = strings.TrimSpace(path)
	if path == "/v1/messages" {
		var request struct {
			NewConversation bool `json:"new_conversation"`
		}
		// A successful first attempt makes this ID ineligible for another fresh
		// send. A lost response must not trigger a second delivery attempt.
		if json.Unmarshal(body, &request) == nil && request.NewConversation {
			return false
		}
	}
	if path == "/v1/messages" || path == "/v1/chat/sessions" {
		return true
	}
	return strings.HasPrefix(path, "/v1/chat/sessions/") && strings.HasSuffix(path, "/messages")
}

func requestBodyHasMessageID(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return false
	}
	messageID, _ := raw["message_id"].(string)
	return strings.TrimSpace(messageID) != ""
}

func isTransientServiceUnavailableBody(body string) bool {
	body = strings.ToLower(strings.TrimSpace(body))
	return strings.Contains(body, "awid registry unavailable") || strings.Contains(body, "temporarily unavailable")
}

// TraceHTTPRequest writes redacted request detail when AW_TRACE is enabled.
func TraceHTTPRequest(req *http.Request, body []byte) {
	if !TraceEnabled() || req == nil {
		return
	}
	if isAttachmentFetchPath(req.URL.Path) {
		fmt.Fprintln(os.Stderr, "AW TRACE attachment request: GET <participant-scoped attachment>")
		return
	}
	fmt.Fprintf(os.Stderr, "AW TRACE request: %s %s\n", req.Method, req.URL.String())
	traceHeaders("AW TRACE request header", req.Header, true)
	if req.URL != nil && strings.HasSuffix(req.URL.Path, "/v1/spawn/accept-invite") {
		fmt.Fprintln(os.Stderr, "AW TRACE request body: <redacted: invite acceptance>")
	} else {
		fmt.Fprintf(os.Stderr, "AW TRACE request body: %s\n", string(body))
	}
}

// TraceHTTPResponse writes redacted response detail when AW_TRACE is enabled.
func TraceHTTPResponse(resp *http.Response) error {
	if !TraceEnabled() || resp == nil {
		return nil
	}
	if resp.Request != nil && resp.Request.URL != nil && isAttachmentFetchPath(resp.Request.URL.Path) {
		fmt.Fprintf(os.Stderr, "AW TRACE attachment response: HTTP %d, bytes %d <content redacted>\n", resp.StatusCode, resp.ContentLength)
		return nil
	}
	fmt.Fprintf(os.Stderr, "AW TRACE response: HTTP %d\n", resp.StatusCode)
	traceHeaders("AW TRACE response header", resp.Header, true)
	if resp.Body == nil {
		fmt.Fprintln(os.Stderr, "AW TRACE response body:")
		return nil
	}
	// Accept errors may echo the submitted token; suppress the whole body.
	if resp.Request != nil && resp.Request.URL != nil && strings.HasSuffix(resp.Request.URL.Path, "/v1/spawn/accept-invite") {
		fmt.Fprintln(os.Stderr, "AW TRACE response body: <redacted: invite acceptance>")
		return nil
	}
	// Sibling creation returns a secret invite. Never copy its body to traces,
	// including malformed/error responses; decoding still reads the original body.
	if resp.Request != nil && resp.Request.URL != nil && strings.HasSuffix(resp.Request.URL.Path, "/v1/teams/sibling") {
		fmt.Fprintln(os.Stderr, "AW TRACE response body: <redacted: sibling invite>")
		return nil
	}
	originalBody := resp.Body
	data, err := ReadAllBounded(originalBody, MaxResponseSize)
	if err != nil {
		return err
	}
	if err := originalBody.Close(); err != nil {
		resp.Body = http.NoBody
		return fmt.Errorf("close traced HTTP response body: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	traceBody := string(data)
	if resp.StatusCode >= 300 {
		if summary := nonJSONErrorSummary(traceBody, resp.Header.Get("Content-Type"), resp.Header.Get("Cf-Mitigated")); summary != "" {
			traceBody = summary
		}
	}
	fmt.Fprintf(os.Stderr, "AW TRACE response body: %s\n", traceBody)
	return nil
}

func traceHeaders(prefix string, headers http.Header, redact bool) {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values := headers.Values(key)
		if redact && shouldRedactTraceHeader(key) {
			values = []string{"<redacted>"}
		}
		for _, value := range values {
			fmt.Fprintf(os.Stderr, "%s: %s: %s\n", prefix, key, value)
		}
	}
}

func shouldRedactTraceHeader(key string) bool {
	switch http.CanonicalHeaderKey(strings.TrimSpace(key)) {
	case "Authorization", "X-Aweb-Didkey-Signature", "Cookie", "Set-Cookie", "X-Aweb-Signed-Payload", "X-Awid-Team-Certificate", "X-Aweb-Grant-Id", "X-AWEB-Signed-Payload", "X-AWID-Team-Certificate", "X-AWEB-Grant-ID":
		return true
	default:
		return false
	}
}

// decorateTimeoutError marks timed-out mutating requests as ambiguous: the
// request may have reached the server and applied before the response was
// lost, so blind retries risk duplicate writes. Reads stay undecorated —
// retrying a timed-out read is always safe.
func decorateTimeoutError(method string, err error) error {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return err
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		return err
	}
	return &OutcomeUnknownError{err: err}
}

// OutcomeUnknownError is a mutating request whose response never arrived: it
// may or may not have applied. A registry controller write names the write
// and a command that reads the state it changes.
type OutcomeUnknownError struct {
	err   error
	write string
	check string
}

// Error reports a transport failure whose remote write outcome is unknown.
func (e *OutcomeUnknownError) Error() string {
	if e.write != "" {
		return e.err.Error() + "\nThe registry may have applied this " + e.write + "; check its state (for example `" + e.check + "`) before retrying."
	}
	return e.err.Error() + "\nRequest timed out before a response was received; it may have applied. Check current state before retrying."
}

// Unwrap exposes the transport error without implying that the remote write failed.
func (e *OutcomeUnknownError) Unwrap() error { return e.err }

// requestAuthPayload binds the final external URL and decoded body bytes.
// Identity-only requests bind did_aw; certificate requests bind team_id.
func requestAuthPayload(method string, target *url.URL, claim, value, timestamp string, body []byte, custom map[string]any) ([]byte, error) {
	if target == nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("target URL is required")
	}
	if claim != "team_id" && claim != "did_aw" {
		return nil, fmt.Errorf("unsupported request identity claim")
	}
	h := sha256.Sum256(body)
	fields := map[string]any{
		"v":           2,
		"aud":         target.Scheme + "://" + target.Host,
		"method":      strings.ToUpper(method),
		"path":        appEmitRequestTargetPath(target),
		"body_sha256": hex.EncodeToString(h[:]),
		"timestamp":   timestamp,
		claim:         value,
	}
	for name, value := range custom {
		switch name {
		case "v", "aud", "method", "path", "body_sha256", "timestamp", "team_id", "did_aw":
			return nil, fmt.Errorf("request signing field %q is reserved", name)
		}
		fields[name] = value
	}
	payload, err := CanonicalJSONValue(fields)
	return []byte(payload), err
}

// SignRequestCredential signs only a target-bound v2 certificate or identity
// envelope. Optional operation claims cannot replace the authoritative fields.
func SignRequestCredential(key ed25519.PrivateKey, method string, target *url.URL, claim, value, timestamp string, body []byte, custom map[string]any) (didKey, signature, canonical string, err error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", "", "", fmt.Errorf("valid signing key is required")
	}
	payload, err := requestAuthPayload(method, target, claim, value, timestamp, body, custom)
	if err != nil {
		return "", "", "", err
	}
	didKey = ComputeDIDKey(key.Public().(ed25519.PublicKey))
	return didKey, signaturewire.SignStd(key, payload), string(payload), nil
}

// signRequest is shared by JSON/raw, event SSE and chat SSE requests. Grant
// credentials keep their already target-bound protocol; root credentials use v2.
func (c *Client) signRequest(req *http.Request, body []byte) error {
	if c.idChainHeader != "" {
		req.Header.Set(HeaderIDChain, c.idChainHeader)
	}
	if c.signingKey == nil && c.interactiveSigner == nil {
		return nil
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	if c.grantID != "" {
		credential, err := SignIdentityGrantCredential(c.signingKey, req.Method, req.URL, c.grantID, body, timestamp)
		if err != nil {
			return err
		}
		for key := range credential.Headers {
			req.Header.Set(key, credential.Headers.Get(key))
		}
		return nil
	}
	teamCertHeader := c.teamCertificateHeader()
	claim, value := "did_aw", c.stableID
	if teamCertHeader != "" {
		claim, value = "team_id", c.teamID
	}
	var didKey, signature, canonical string
	var err error
	var custom map[string]any
	if source := c.standingSourceForRequest(req); teamCertHeader != "" && source != nil {
		if custom, err = StandingClaims(req.Context(), source); err != nil {
			return err
		}
	}
	// Acquisition can wait on the registry; timestamp the request at signing,
	// without changing the statement's original producer expiry.
	timestamp = time.Now().UTC().Format(time.RFC3339)
	if c.interactiveSigner != nil {
		didKey = c.did
		description := c.interactiveMailContext + "; " + req.Method + " " + req.URL.String()
		signature, canonical, err = SignRequestCredentialWithSigner(c.did, c.interactiveSigner, req.Method, req.URL, claim, value, timestamp, body, custom, description)
	} else {
		didKey, signature, canonical, err = SignRequestCredential(c.signingKey, req.Method, req.URL, claim, value, timestamp, body, custom)
	}
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", fmt.Sprintf("DIDKey %s %s", didKey, signature))
	req.Header.Set(HeaderRequestTimestamp, timestamp)
	req.Header.Set(HeaderSignedPayload, base64.RawURLEncoding.EncodeToString([]byte(canonical)))
	if teamCertHeader != "" {
		req.Header.Set(HeaderTeamCertificate, teamCertHeader)
	} else if c.stableID != "" {
		req.Header.Set(HeaderIdentityID, c.stableID)
	}
	return nil
}

// verifiedHeadSeeder is implemented by resolvers that keep an anti-rollback
// anchor, so the client can restore it from the persisted pin checkpoint.
