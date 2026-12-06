package awid

// The parent side of the issue file exchange (docs/id-certificates.md §6).
// The parent fixes an invitation privately before any request exists; the
// first valid child request binds to it, and the parent signs only on
// approve. Callers hold the parent's transaction lock across receive,
// approve and refuse, and fetch status evidence before taking it.
import (
	"fmt"
	"reflect"
	"strings"
	"time"
)

// IDInvitation is a parent's private record of one child it intends to
// issue: the fixed recipient, domain, parent and kind, and the one request
// bound to it. A void invitation signs nothing more.
type IDInvitation struct {
	Purpose      string           `json:"purpose,omitempty"`
	InvitationID string           `json:"invitation_id"`
	Mode         string           `json:"mode"`
	Parent       map[string]any   `json:"parent"`
	Domain       string           `json:"domain"`
	Kind         string           `json:"kind"`
	Recipient    string           `json:"recipient"`
	ExpiresAt    string           `json:"expires_at"`
	Void         bool             `json:"void,omitempty"`
	Request      *IDRequestRecord `json:"request,omitempty"`
	// Subject, when set, fixes the one registered ID and key this
	// invitation is for: a person's invitation for their registered
	// machine. A request for another ID or key binds nothing.
	Subject *IDInvitationSubject `json:"subject,omitempty"`
	// Effects, when set, names the guarded seat-binding attempt each of
	// this invitation's effects was made for, kept in the write that made
	// the effect.
	Effects *IDInvitationEffects `json:"effects,omitempty"`
}

// IDEffectStamp names the guarded seat-binding attempt an exchange effect
// was made for: the binding, the attempt and the sha256 of its exact
// expected-binding file.
type IDEffectStamp struct {
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
}

// IDExchangeOption adjusts one exchange effect.
type IDExchangeOption func(*idExchangeOptions)

type idExchangeOptions struct {
	stamp *IDEffectStamp
}

// WithEffectStamp keeps stamp with the effect, in the write that first keeps
// the effect.
func WithEffectStamp(stamp *IDEffectStamp) IDExchangeOption {
	return func(o *idExchangeOptions) { o.stamp = stamp }
}

func idExchangeOptionsOf(options []IDExchangeOption) idExchangeOptions {
	var o idExchangeOptions
	for _, option := range options {
		option(&o)
	}
	return o
}

// IDInvitationEffects are the guarded attempts of an invitation's own
// effects: fixing it, receiving its request and approving that request.
type IDInvitationEffects struct {
	Invite  *IDEffectStamp `json:"invite,omitempty"`
	Receive *IDEffectStamp `json:"receive,omitempty"`
	Approve *IDEffectStamp `json:"approve,omitempty"`
}

// IDInvitationSubject is the registered ID and current did:key an invitation
// is fixed to, as the registry mapped them when the invitation was made.
type IDInvitationSubject struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

const (
	IDInvitationSelfCustodial = "self_custodial"
	IDInvitationHostManaged   = "host_managed"
)

// IDInvitationStore persists a parent's invitations durably.
type IDInvitationStore interface {
	Invitation(invitationID string) (*IDInvitation, error)
	PutInvitation(invitation *IDInvitation) error
	Invitations() ([]*IDInvitation, error)
}

// IDHumanApproval is what the approving command observed while the human
// approved a kind=human child: Confirmed is an affirmative answer, at a
// terminal, that the shown fingerprint matches what the recipient told the
// approver over a separate trusted channel.
type IDHumanApproval struct {
	Interactive bool
	AgentRun    bool
	AutoApprove bool
	Confirmed   bool
}

// IDChildRequest is a listed request with the public fields of its
// invitation. The recipient, child key and request bytes stay private. A
// did:aw id is derived from the child key, so the key's fingerprint can be
// computed from it: human approval rests on the approver comparing it with
// what the recipient said, not on the fingerprint being secret. An issued
// request names its certificate, so the inviter of a void invitation can
// decide on revocation.
type IDChildRequest struct {
	RequestID      string         `json:"request_id"`
	Operation      string         `json:"operation"`
	InvitationID   string         `json:"invitation_id"`
	InvitationVoid bool           `json:"invitation_void"`
	State          string         `json:"state"`
	CertificateID  string         `json:"certificate_id,omitempty"`
	ID             string         `json:"id"`
	Domain         string         `json:"domain"`
	Parent         map[string]any `json:"parent"`
	Kind           string         `json:"kind"`
}

// ReceiveIDChildRequest verifies an issue request's shape and key proof and
// binds it, pending, to the issuer's own invitation it names. A
// byte-identical retry changes nothing; a request proving a different key
// voids the invitation.
func ReceiveIDChildRequest(store IDInvitationStore, issuer map[string]any, raw []byte, options ...IDExchangeOption) (*IDInvitation, error) {
	opts := idExchangeOptionsOf(options)
	request, err := DecodeIDCertificateRequest(raw)
	if err != nil {
		return nil, err
	}
	if request.Operation() != IDCertificateRequestIssue {
		return nil, idCertificateRefusal(IDRefusalInvalidShape)
	}
	if !idNewChildIDIsSubjectKeys(request.ID(), request.SubjectKey()) {
		return nil, idCertificateRefusal(IDRefusalSubjectMismatch)
	}
	mismatch := idCertificateRefusal(IDRefusalRequestBindingMismatch)
	inv, err := store.Invitation(request.InvitationID())
	if err != nil {
		return nil, err
	}
	if inv == nil || !reflect.DeepEqual(inv.Parent, issuer) {
		return nil, mismatch
	}
	if inv.Mode != IDInvitationSelfCustodial {
		return nil, idCertificateRefusal(IDRefusalInvitationModeMismatch)
	}
	requestID := request.RequestID()
	if inv.Request != nil && inv.Request.RequestID == requestID {
		if inv.Request.Request == string(raw) {
			return inv, nil
		}
		return nil, idCertificateRefusal(IDRefusalRequestConflict)
	}
	if !reflect.DeepEqual(request.Parent().Fields(), inv.Parent) || request.Domain() != inv.Domain || string(request.Kind()) != inv.Kind {
		return nil, mismatch
	}
	if inv.Subject != nil && (request.ID() != inv.Subject.ID || request.SubjectKey() != inv.Subject.Key) {
		return nil, idCertificateRefusal(IDRefusalSubjectMismatch)
	}
	// A request id names one request for the whole issuer, so approve and
	// refuse by request id are never ambiguous.
	other, err := FindIDInvitationForRequest(store, requestID)
	if err != nil {
		return nil, err
	}
	if other != nil && other.InvitationID != inv.InvitationID {
		return nil, idCertificateRefusal(IDRefusalRequestConflict)
	}
	if inv.Void {
		return nil, idCertificateRefusal(IDRefusalInvitationConflict)
	}
	if inv.Request != nil {
		prior, err := DecodeIDCertificateRequest([]byte(inv.Request.Request))
		if err != nil {
			return nil, err
		}
		if prior.SubjectKey() == request.SubjectKey() {
			return nil, idCertificateRefusal(IDRefusalRequestConflict)
		}
		// A released response cannot be unsent: voiding blocks further signing,
		// and an issued request stays issued with its response.
		inv.Void = true
		if inv.Request.State == IDRequestPending {
			inv.Request.State = IDRequestFailed
		}
		if err := store.PutInvitation(inv); err != nil {
			return nil, err
		}
		return nil, idCertificateRefusal(IDRefusalInvitationConflict)
	}
	inv.Request = &IDRequestRecord{RequestID: requestID, Request: string(raw), State: IDRequestPending}
	if opts.stamp != nil {
		if inv.Effects == nil {
			inv.Effects = &IDInvitationEffects{}
		}
		inv.Effects.Receive = opts.stamp
	}
	if err := store.PutInvitation(inv); err != nil {
		return nil, err
	}
	return inv, nil
}

// ApproveIDChildRequest signs the certificate for a pending issue request and
// returns its exact response. A kind=human child needs the human approval,
// whoever the parent; an agent child needs the invitation and key proof
// alone. The invitation records the response before the issuance log, and
// both before anything is returned, so a retry returns the same bytes
// without signing again. parentChain is an identity parent's own current
// chain, ending in the parent; a namespace parent has none.
func ApproveIDChildRequest(invitations IDInvitationStore, issuance IDIssuanceStore, requestID string, approval IDHumanApproval, parentChain []any, evidence *IDChainEvidence, sign IDCertificateSigner, now time.Time, options ...IDExchangeOption) ([]byte, error) {
	opts := idExchangeOptionsOf(options)
	inv, err := idInvitationForRequest(invitations, requestID)
	if err != nil {
		return nil, err
	}
	switch {
	case inv.Request.State == IDRequestIssued:
		return idIssuedResponse(issuance, inv.Request, now)
	case inv.Void:
		return nil, idCertificateRefusal(IDRefusalInvitationConflict)
	case inv.Request.State == IDRequestFailed:
		return nil, fmt.Errorf("child request %s was refused", requestID)
	}
	expires, err := time.Parse(time.RFC3339, inv.ExpiresAt)
	if err != nil || !now.Before(expires) {
		return nil, idCertificateRefusal(IDRefusalInvitationConflict)
	}
	request, err := DecodeIDCertificateRequest([]byte(inv.Request.Request))
	if err != nil {
		return nil, err
	}
	current, err := idIssuingKey(inv.Parent, inv.Domain, inv.Kind, parentChain, evidence)
	if err != nil {
		return nil, err
	}
	if inv.Kind == "human" {
		if !idHumanApproved(approval) {
			return nil, idCertificateRefusal(IDRefusalHumanApprovalRequired)
		}
	}
	certificate := map[string]any{
		"v": 1, "type": "aweb.id-certificate",
		"id": request.ID(), "domain": request.Domain(), "parent": request.Parent().Fields(), "kind": string(request.Kind()),
		"issuer_key": current, "issued_at": idRecordTime(now),
	}
	var response []byte
	_, err = issueIDCertificate(certificate, current, sign, func(child map[string]any, id string) error {
		certificates := append(append([]any{}, parentChain...), child)
		encoded, err := EncodeIDCertificateResponse(requestID, map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": certificates})
		if err != nil {
			return err
		}
		inv.Request.State = IDRequestIssued
		inv.Request.Response = string(encoded)
		inv.Request.NewCertificateID = id
		if opts.stamp != nil {
			if inv.Effects == nil {
				inv.Effects = &IDInvitationEffects{}
			}
			inv.Effects.Approve = opts.stamp
		}
		if err := invitations.PutInvitation(inv); err != nil {
			return err
		}
		if err := recordIssued(issuance, now)(child, id); err != nil {
			return err
		}
		response = encoded
		return nil
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// idIssuingKey is the key parent signs a kind child in domain with now: an
// identity parent's current key once its chain verifies, or the namespace's
// open epoch key. An agent parent never issues a human (R1), and a parent
// whose chain is already at the maximum depth issues nothing: its child's
// chain could never verify.
func idIssuingKey(parent map[string]any, domain, childKind string, parentChain []any, evidence *IDChainEvidence) (string, error) {
	switch parent["kind"] {
	case "identity":
		parentID, _ := parent["id"].(string)
		var current, kind string
		if strings.HasPrefix(parentID, "did:key:") {
			// A local parent has no registry identity row. Its own verified
			// chain establishes kind and issuance authority for this exact key.
			bundle := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": parentChain}
			verdict := VerifyIDChain(bundle, IDChainSubject{ID: parentID, DIDKey: parentID}, evidence, domain)
			if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.Kind == nil {
				return "", idCertificateRefusal(IDRefusal(verdict.Reason))
			}
			current, kind = parentID, *verdict.Kind
		} else {
			_, key, parentKind, err := idSigningParent(parentID, evidence, domain)
			if err != nil {
				return "", err
			}
			current, kind = key, parentKind
		}
		if kind != "human" && childKind == "human" {
			return "", idCertificateRefusal(IDRefusalHumanIssuerIsAgent)
		}
		if !idChainEndsIn(parentChain, parentID) {
			return "", fmt.Errorf("the parent chain does not end in %s", parentID)
		}
		if len(parentChain) >= IDChainMaxDepth {
			return "", idCertificateRefusal(IDRefusalDepthExceeded)
		}
		if err := idParentChainVerified(parentChain, parentID, current, evidence, domain); err != nil {
			return "", err
		}
		return current, nil
	case "namespace":
		if parent["id"] != domain {
			return "", idCertificateRefusal(IDRefusalDomainMismatch)
		}
		if len(parentChain) != 0 {
			return "", idCertificateRefusal(IDRefusalRequestBindingMismatch)
		}
		if evidence == nil {
			return "", idCertificateRefusal(IDRefusalEvidenceUnavailable)
		}
		if err := idEvidenceUsable(evidence); err != nil {
			return "", err
		}
		status, err := parseIDStatus(evidence, domain)
		if err != nil {
			return "", err
		}
		epochs := status.Namespace.Epochs
		return epochs[len(epochs)-1].DIDKey, nil
	}
	return "", idCertificateRefusal(IDRefusalInvalidShape)
}

// idHumanApproved holds only for an affirmative confirmation a human gave at
// a terminal, never for an agent run or an automatic approval. A declined
// confirmation leaves the request pending and the invitation live.
func idHumanApproved(approval IDHumanApproval) bool {
	return approval.Interactive && !approval.AgentRun && !approval.AutoApprove && approval.Confirmed
}

// idNewChildIDIsSubjectKeys checks that a new did:aw child's id is the
// stable id of its own subject_key; the request codec already holds a did:key
// child's id to subject_key. An existing child presented under a later key
// (§6: "for did:aw the receiver independently resolves and checks the current
// key and continuity") needs resolved evidence and belongs to re-parenting.
func idNewChildIDIsSubjectKeys(id, subjectKey string) bool {
	if !strings.HasPrefix(id, "did:aw:") {
		return true
	}
	key, err := ExtractPublicKey(subjectKey)
	return err == nil && id == ComputeStableID(key)
}

// idParentChainVerified checks the parent chain a response will carry
// against the same evidence the signing decision used. A response is
// recorded as final and replayed on every retry, so a stale or wrong chain
// must never be signed into one.
func idParentChainVerified(parentChain []any, parentID, current string, evidence *IDChainEvidence, domain string) error {
	bundle := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": parentChain}
	verdict := VerifyIDChain(bundle, IDChainSubject{ID: parentID, DIDKey: current}, evidence, domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return idCertificateRefusal(IDRefusal(verdict.Reason))
	}
	return nil
}

func idChainEndsIn(chain []any, id string) bool {
	if len(chain) == 0 {
		return false
	}
	last, ok := chain[len(chain)-1].(map[string]any)
	if !ok {
		return false
	}
	certificate, ok := last["certificate"].(map[string]any)
	return ok && certificate["id"] == id
}

// RefuseIDChildRequest fails a pending issue request without signing.
func RefuseIDChildRequest(invitations IDInvitationStore, requestID string) error {
	inv, err := idInvitationForRequest(invitations, requestID)
	if err != nil {
		return err
	}
	switch inv.Request.State {
	case IDRequestIssued:
		return fmt.Errorf("child request %s was already issued", requestID)
	case IDRequestFailed:
		return nil
	}
	inv.Request.State = IDRequestFailed
	return invitations.PutInvitation(inv)
}

// IDChildRequests lists the requests bound to the issuer's invitations.
func IDChildRequests(invitations IDInvitationStore) ([]IDChildRequest, error) {
	all, err := invitations.Invitations()
	if err != nil {
		return nil, err
	}
	out := []IDChildRequest{}
	for _, inv := range all {
		if inv.Request == nil {
			continue
		}
		request, err := DecodeIDCertificateRequest([]byte(inv.Request.Request))
		if err != nil {
			return nil, err
		}
		out = append(out, IDChildRequest{RequestID: inv.Request.RequestID, Operation: "issue", InvitationID: inv.InvitationID, InvitationVoid: inv.Void, State: inv.Request.State, CertificateID: inv.Request.NewCertificateID, ID: request.ID(), Domain: inv.Domain, Parent: inv.Parent, Kind: inv.Kind})
	}
	return out, nil
}

func idInvitationForRequest(invitations IDInvitationStore, requestID string) (*IDInvitation, error) {
	inv, err := FindIDInvitationForRequest(invitations, requestID)
	if err != nil {
		return nil, err
	}
	if inv != nil {
		return inv, nil
	}
	return nil, fmt.Errorf("no child request %s", requestID)
}
