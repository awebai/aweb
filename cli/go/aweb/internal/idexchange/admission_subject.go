package idexchange

import (
	"crypto/sha256"

	"github.com/awebai/aw/aweb/awid"
)

// AdmissionSubject is a snapshot of public identity preparation, not membership
// or permission to publish a token. A later caller must independently verify
// the starter's current same-team authority and recheck current evidence.
type AdmissionSubject struct {
	subject                   awid.IDChainSubject
	chain                     awid.IDChain
	creator, domain           string
	requestHash, responseHash [32]byte
}

func (s AdmissionSubject) Subject() awid.IDChainSubject { return s.subject }
func (s AdmissionSubject) Chain() map[string]any        { return s.chain.Bundle() }
func (s AdmissionSubject) Creator() string              { return s.creator }
func (s AdmissionSubject) Domain() string               { return s.domain }

// PreparationHashes identify the exact canonical public files. They grant no
// authority and are not an invitation slot or admission idempotency key.
func (s AdmissionSubject) PreparationHashes() ([32]byte, [32]byte) {
	return s.requestHash, s.responseHash
}

// PrepareAdmissionSubject prepares the already intended agent, before mint.
// creator is independently selected by the caller; evidence must come from the
// pinned registry/DNS owner, never either public artifact. This is the native
// adapter for the fixed-at-mint subject (CB:322,744; aweb27de6fd3), with the
// existing request/import/current-verifier owners, not a new artifact format.
func PrepareAdmissionSubject(requestRaw, responseRaw []byte, creator string, evidence *awid.IDChainEvidence) (AdmissionSubject, error) {
	request, err := agentRequest(requestRaw, creator)
	if err != nil {
		return AdmissionSubject{}, err
	}
	// Canonical parsing alone does not bind a response to the proved request.
	// This owner checks correlation, subject/domain/parent/kind and current
	// creator authority. Its global result may still be pre-registration.
	imported, err := awid.ImportIDCertificateResponse(request.Signed(), responseRaw, evidence, request.Domain())
	if err != nil {
		return AdmissionSubject{}, err
	}
	subject := awid.IDChainSubject{ID: request.ID(), DIDKey: request.SubjectKey()}
	// Admission requires a positively verified CURRENT subject. In particular,
	// do not apply ordinary request policy's advisory local-chain fallback,
	// or treat a global pre-registration import as current authority.
	verdict := awid.CheckIDChain(imported.Chain, subject, evidence, request.Domain())
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return AdmissionSubject{}, &awid.IDCertificateError{Code: string(verdict.Refusal)}
	}
	chain, err := awid.IDChainFromBundle(imported.Chain)
	if err != nil {
		return AdmissionSubject{}, err
	}
	return AdmissionSubject{
		subject: subject,
		chain:   chain, creator: request.Parent().ID(), domain: request.Domain(),
		requestHash: sha256.Sum256(requestRaw), responseHash: sha256.Sum256(responseRaw),
	}, nil
}

// agentRequest is the agent's certificate request in raw, made to creator.
func agentRequest(raw []byte, creator string) (awid.IDCertificateRequestView, error) {
	request, err := awid.DecodeIDCertificateRequest(raw)
	if err != nil {
		return request, err
	}
	if request.Kind() != awid.IDCertificateKindAgent || request.Parent().Kind() != awid.IDParentKindIdentity {
		return request, &awid.IDCertificateError{Code: string(awid.IDRefusalInvalidShape)}
	}
	if creator == "" || request.Parent().ID() != creator {
		return request, &awid.IDCertificateError{Code: string(awid.IDRefusalRequestBindingMismatch)}
	}
	return request, nil
}

// OfferedAdmissionSubject is the subject PrepareAdmissionSubject prepares,
// checked against the two files alone: the response answers the request, and
// its chain is well formed and signed for the requested key. It reads no
// registry, so it does not say that the subject is current; whoever admits
// the subject checks that.
func OfferedAdmissionSubject(requestRaw, responseRaw []byte, creator string) (AdmissionSubject, error) {
	request, err := agentRequest(requestRaw, creator)
	if err != nil {
		return AdmissionSubject{}, err
	}
	response, err := awid.DecodeIDCertificateResponse(responseRaw)
	if err != nil {
		return AdmissionSubject{}, err
	}
	leaf := response.Chain().Leaf()
	if response.RequestID() != request.RequestID() || leaf.ID() != request.ID() || leaf.Domain() != request.Domain() ||
		leaf.Kind() != request.Kind() || leaf.Parent().Kind() != request.Parent().Kind() || leaf.Parent().ID() != creator {
		return AdmissionSubject{}, &awid.IDCertificateError{Code: string(awid.IDRefusalRequestBindingMismatch)}
	}
	// Decoding has verified each signature against the key its certificate
	// names. With no evidence the verifier checks the chain's structure and
	// subject, then stops for want of it.
	subject := awid.IDChainSubject{ID: request.ID(), DIDKey: request.SubjectKey()}
	if verdict := awid.CheckIDChain(response.Chain().Bundle(), subject, nil, request.Domain()); verdict.Refusal != awid.IDRefusalEvidenceUnavailable {
		return AdmissionSubject{}, &awid.IDCertificateError{Code: string(verdict.Refusal)}
	}
	return AdmissionSubject{
		subject: subject,
		chain:   response.Chain(), creator: creator, domain: request.Domain(),
		requestHash: sha256.Sum256(requestRaw), responseHash: sha256.Sum256(responseRaw),
	}, nil
}
