package awid

import (
	"crypto/sha256"
	"encoding/hex"
)

// RegisteredIdentity is the nearest registered identity in a verified chain,
// the identity an ID standing statement attests (docs/awid-sot.md, "Member
// standing statements"). CertificateSHA256 is the lowercase SHA-256 hex of
// its complete signed ID certificate's canonical JSON, signature included;
// DIDKey is its current verified key.
type RegisteredIdentity struct {
	ID                string
	CertificateSHA256 string
	DIDKey            string
}

// NearestRegisteredIdentity names the member itself when registered, else its
// nearest registered ancestor, such as a local seat's machine. Pass exactly
// the inputs VerifyIDChain accepted: the certificate and key come from that
// evidence. It reports false when the chain has no registered identity or the
// evidence cannot name it.
func NearestRegisteredIdentity(bundle map[string]any, subject IDChainSubject, evidence *IDChainEvidence, domain string) (RegisteredIdentity, bool) {
	plan, err := planIDStatusRequest(bundle, subject, domain)
	if err != nil || plan == nil || len(plan.ids) == 0 || evidence == nil {
		return RegisteredIdentity{}, false
	}
	status, err := parseIDStatus(evidence, plan.domain)
	if err != nil {
		return RegisteredIdentity{}, false
	}
	id := plan.ids[len(plan.ids)-1]
	revision, err := status.revision(id, status.now)
	if err != nil {
		return RegisteredIdentity{}, false
	}
	key, err := status.currentKey(id)
	if err != nil {
		return RegisteredIdentity{}, false
	}
	digest, err := IDCertificateSHA256(revision.Signed)
	if err != nil {
		return RegisteredIdentity{}, false
	}
	return RegisteredIdentity{ID: id, CertificateSHA256: digest, DIDKey: key}, true
}

// IDCertificateSHA256 is the digest an ID standing statement binds: the
// lowercase SHA-256 hex of the complete signed ID certificate's canonical
// JSON, signature included (docs/awid-sot.md, "Member standing statements").
func IDCertificateSHA256(signed map[string]any) (string, error) {
	canonical, err := CanonicalJSONValue(signed)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(digest[:]), nil
}
