package awid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// MembershipHandback is a team certificate as its holder handed it
// on: the exact bytes the team's registry serves for it, with the registry
// they came from, their team, their certificate ID and their SHA-256. It is
// public: it proves membership to a reader, and grants no authority to act as
// its subject.
type MembershipHandback struct {
	RegistryURL       string
	TeamID            string
	CertificateID     string
	CertificateSHA256 string
	Certificate       string
}

// ExpectedMembership is what a handback must prove at use: membership of the
// bound person, at the person's current key, in the bound team, at the bound
// team's registry. The person's DID and key come from the person's own
// verified current registered identity, never from the handback.
type ExpectedMembership struct {
	RegistryURL  string
	TeamID       string
	PersonDIDAW  string
	PersonDIDKey string
}

// ExpectedAgentMembership names a registered agent's verified current key
// and the exact certificate selected for its team. The caller separately
// verifies the agent's current identity, address and responsible owner.
type ExpectedAgentMembership struct {
	RegistryURL, TeamID, CertificateID string
	AgentDIDAW, AgentDIDKey            string
}

// MembershipHandbackCode identifies why a handback proves no membership
// before the registry is read.
type MembershipHandbackCode string

const (
	MembershipRegistryRequired       MembershipHandbackCode = "registry_required"
	MembershipHandbackDigestMismatch MembershipHandbackCode = "handback_digest_mismatch"
	MembershipHandbackInvalid        MembershipHandbackCode = "handback_invalid"
	MembershipHandbackMismatch       MembershipHandbackCode = "handback_mismatch"
	MembershipMemberMismatch         MembershipHandbackCode = "member_mismatch"
)

// MembershipHandbackError is a handback refused before the registry is read.
type MembershipHandbackError struct {
	Code  MembershipHandbackCode
	cause error
}

func (e *MembershipHandbackError) Error() string { return e.cause.Error() }

func (e *MembershipHandbackError) Unwrap() error { return e.cause }

func membershipRefusal(code MembershipHandbackCode, format string, args ...any) error {
	return &MembershipHandbackError{Code: code, cause: fmt.Errorf(format, args...)}
}

// CheckMembershipHandback returns the handed-back certificate when it is the
// expected person's current membership of the expected team. Everything the
// handback and the expected membership can settle is compared first, with no
// read. Only then is the certificate checked current, by its anonymous
// status read at the expected registry: registered, unrevoked and signed by
// the team's current key. No key is loaded and nothing is written.
func (c *RegistryClient) CheckMembershipHandback(ctx context.Context, handback MembershipHandback, expected ExpectedMembership) (*TeamCertificate, error) {
	cert, err := handback.Check(expected)
	if err != nil {
		return nil, err
	}
	if err := c.CheckCurrentTeamCertificate(ctx, CurrentTeamCertificateCheck{RegistryURL: expected.RegistryURL, Certificate: cert}); err != nil {
		var current *CurrentTeamCertificateError
		if errors.As(err, &current) {
			return nil, err
		}
		return nil, fmt.Errorf("check membership of %s in %s: %w", expected.PersonDIDAW, expected.TeamID, err)
	}
	return cert, nil
}

// CheckAgentMembershipHandback verifies the exact current certificate for
// the selected agent. It performs only the ordinary certificate status read.
func (c *RegistryClient) CheckAgentMembershipHandback(ctx context.Context, handback MembershipHandback, expected ExpectedAgentMembership) (*TeamCertificate, error) {
	cert, err := handback.CheckAgent(expected)
	if err != nil {
		return nil, err
	}
	if err := c.CheckCurrentTeamCertificate(ctx, CurrentTeamCertificateCheck{RegistryURL: expected.RegistryURL, Certificate: cert}); err != nil {
		return nil, err
	}
	return cert, nil
}

// CheckAgent checks the handback's exact signed membership without I/O.
func (handback MembershipHandback) CheckAgent(expected ExpectedAgentMembership) (*TeamCertificate, error) {
	cert, err := handback.checkCertificate(expected.RegistryURL, expected.TeamID)
	if err != nil {
		return nil, err
	}
	if cert.CertificateID != expected.CertificateID {
		return nil, membershipRefusal(MembershipHandbackMismatch, "the handed-back certificate does not match the selected agent certificate")
	}
	if !RegisteredIDValid(expected.AgentDIDAW) || expected.AgentDIDKey == "" ||
		cert.MemberDIDAW != expected.AgentDIDAW || cert.MemberDIDKey != expected.AgentDIDKey ||
		NormalizeIdentityScope(cert.IdentityScope) != IdentityModeGlobal {
		return nil, membershipRefusal(MembershipMemberMismatch, "the certificate does not name the selected global agent and current key")
	}
	return cert, nil
}

// Check is CheckMembershipHandback's reading of the handback alone, with no
// registry read: the certificate it carries, when it is expected's.
func (handback MembershipHandback) Check(expected ExpectedMembership) (*TeamCertificate, error) {
	cert, err := handback.checkCertificate(expected.RegistryURL, expected.TeamID)
	if err != nil {
		return nil, err
	}
	if cert.MemberDIDAW != expected.PersonDIDAW || cert.MemberDIDKey != expected.PersonDIDKey || NormalizeIdentityScope(cert.IdentityScope) != IdentityModeGlobal {
		return nil, membershipRefusal(MembershipMemberMismatch, "the certificate names member %s %s (%s), not the bound person %s at current key %s (%s)",
			cert.MemberDIDAW, cert.MemberDIDKey, cert.IdentityScope, expected.PersonDIDAW, expected.PersonDIDKey, IdentityModeGlobal)
	}
	return cert, nil
}

func (handback MembershipHandback) checkCertificate(registryURL, teamID string) (*TeamCertificate, error) {
	if strings.TrimSpace(registryURL) == "" {
		return nil, membershipRefusal(MembershipRegistryRequired, "no registry is bound for team %s; membership is read only at the bound registry", teamID)
	}
	sum := sha256.Sum256([]byte(handback.Certificate))
	if hex.EncodeToString(sum[:]) != handback.CertificateSHA256 {
		return nil, membershipRefusal(MembershipHandbackDigestMismatch, "the handed-back certificate's bytes do not match their SHA-256 %s", handback.CertificateSHA256)
	}
	if handback.RegistryURL != registryURL || handback.TeamID != teamID {
		return nil, membershipRefusal(MembershipHandbackMismatch, "the handback is for team %s at %s, not the bound team %s at %s", handback.TeamID, handback.RegistryURL, teamID, registryURL)
	}
	cert, err := DecodeTeamCertificateHeader(strings.TrimSpace(handback.Certificate))
	if err != nil {
		return nil, membershipRefusal(MembershipHandbackInvalid, "the handed-back certificate is not a team certificate: %v", err)
	}
	if strings.TrimSpace(cert.CertificateID) == "" || strings.TrimSpace(cert.Team) == "" {
		return nil, membershipRefusal(MembershipHandbackInvalid, "the handed-back certificate is not a team certificate: it names no certificate ID or team")
	}
	if cert.Team != teamID || cert.CertificateID != handback.CertificateID {
		return nil, membershipRefusal(MembershipHandbackMismatch, "the handed-back certificate is %s of %s, not %s of the bound team %s", cert.CertificateID, cert.Team, handback.CertificateID, teamID)
	}
	return cert, nil
}
