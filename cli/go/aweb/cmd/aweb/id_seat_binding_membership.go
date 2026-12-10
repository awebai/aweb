package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// membershipHandbackMaxBytes bounds the membership artifact; its certificate
// is at most awid.MaxTeamCertificateHeaderBytes.
const membershipHandbackMaxBytes = 16384

// seatBindingPersonFacts is the bound person as this read verified them: a
// registered human whose current key and current certificate the person's
// own ID authority states.
type seatBindingPersonFacts struct {
	ID            string `json:"id"`
	DIDKey        string `json:"did_key"`
	Kind          string `json:"kind"`
	CertificateID string `json:"certificate_id"`
	Verified      bool   `json:"verified"`
}

// seatBindingMembershipFacts is the G5 proof as this read verified it.
type seatBindingMembershipFacts struct {
	TeamID            string `json:"team_id"`
	CertificateID     string `json:"certificate_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Verified          bool   `json:"verified"`
	// TeamDIDKey is the team key the membership certificate was verified
	// current under at this read; it is not part of the answer.
	TeamDIDKey string `json:"-"`
}

// membershipHandbackFile is the artifact's one form: these five members, in
// this order.
type membershipHandbackFile struct {
	RegistryURL       string `json:"registry_url"`
	TeamID            string `json:"team_id"`
	CertificateID     string `json:"certificate_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Certificate       string `json:"certificate"`
}

// encodeMembershipHandback is the membership artifact: one JSON object of
// the five members, in their order, followed by one LF.
func encodeMembershipHandback(h awid.MembershipHandback) []byte {
	raw, _ := json.Marshal(membershipHandbackFile(h)) // five strings always encode
	return append(raw, '\n')
}

// parseMembershipHandback reads a membership artifact, accepting only the
// exact bytes encodeMembershipHandback writes for its members.
func parseMembershipHandback(raw []byte) (awid.MembershipHandback, error) {
	object, err := parseSeatBindingObject(raw, "the membership artifact")
	if err != nil {
		return awid.MembershipHandback{}, err
	}
	f := newSeatBindingFields(object, "membership artifact", "registry_url", "team_id", "certificate_id", "certificate_sha256", "certificate")
	h := awid.MembershipHandback{
		RegistryURL:       f.registryURL("registry_url"),
		TeamID:            f.text("team_id", seatBindingMaxIDBytes),
		CertificateID:     f.text("certificate_id", seatBindingMaxIDBytes),
		CertificateSHA256: f.hash("certificate_sha256"),
		Certificate:       f.text("certificate", awid.MaxTeamCertificateHeaderBytes),
	}
	if f.err != nil {
		return awid.MembershipHandback{}, f.err
	}
	if !bytes.Equal(encodeMembershipHandback(h), raw) {
		return awid.MembershipHandback{}, seatBindingInputRefusal("the membership artifact is not in its exact form: its five members in order, with no whitespace, then one LF")
	}
	return h, nil
}

// checkSeatBindingPerson holds person, at didKey, to the registry's status:
// a registered human whose current key is didKey, by the registered chain
// that status holds (VerifyIDChain's nil-bundle plan), with the current
// certificate it commits to. The person's identity authority is the
// issuer's, never the team's registry.
func checkSeatBindingPerson(domain, person, didKey string, status *awid.IDChainEvidence) (seatBindingPersonFacts, error) {
	subject := awid.IDChainSubject{ID: person, DIDKey: didKey}
	verdict := awid.VerifyIDChain(nil, subject, status, domain)
	if verdict.IdentityValid == nil {
		return seatBindingPersonFacts{}, seatBindingUnavailable("person %s could not be verified: %s", person, verdict.Reason)
	}
	if !*verdict.IdentityValid {
		return seatBindingPersonFacts{}, seatBindingMismatch("person %s does not verify at key %s: %s", person, didKey, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "human" || verdict.HumanID == nil || *verdict.HumanID != person {
		return seatBindingPersonFacts{}, seatBindingMismatch("%s is not a registered human", person)
	}
	head, err := awid.RegisteredIDHead(status, domain, person)
	if err != nil {
		return seatBindingPersonFacts{}, seatBindingUnavailable("person %s's registered head could not be read: %v", person, err)
	}
	return seatBindingPersonFacts{ID: person, DIDKey: didKey, Kind: "human", CertificateID: head, Verified: true}, nil
}

// boundMembership is a membership artifact read as the bound person's in the
// bound team, with no network read: the person's current key and the
// certificate's currency are still to be checked.
type boundMembership struct {
	handback awid.MembershipHandback
	cert     *awid.TeamCertificate
}

// readMembership reads the membership Ref's file, under the input's file
// policy and at its digest, as b's membership.
func readMembership(ref seatBindingRef, b seatBinding) (boundMembership, error) {
	raw, err := readSeatBindingFileBytes(ref.Path, membershipHandbackMaxBytes)
	if err != nil {
		return boundMembership{}, seatBindingInputRefusal("read the membership artifact: %v", err)
	}
	return readMembershipBytes(raw, "the membership artifact "+ref.Path, ref.SHA256, b)
}

// readMembershipBytes reads the membership artifact's bytes, raw, named name:
// the referenced digest, holding the person's handed-back certificate, which
// names the bound person globally in the bound team. The seat reads them
// from its Ref; a hand-off carries them to the team key's holder.
func readMembershipBytes(raw []byte, name, digest string, b seatBinding) (boundMembership, error) {
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return boundMembership{}, seatBindingInputRefusal("%s is not the referenced digest %s", name, digest)
	}
	handback, err := parseMembershipHandback(raw)
	if err != nil {
		return boundMembership{}, err
	}
	claimed, err := awid.DecodeTeamCertificateHeader(strings.TrimSpace(handback.Certificate))
	if err != nil {
		return boundMembership{}, seatBindingInputRefusal("the handed-back certificate is not a team certificate: %v", err)
	}
	// The member key is read only to be checked as the person's current key.
	cert, err := handback.Check(awid.ExpectedMembership{
		RegistryURL: b.Team.RegistryURL, TeamID: b.Team.ID, PersonDIDAW: b.Person, PersonDIDKey: claimed.MemberDIDKey,
	})
	if err != nil {
		return boundMembership{}, membershipRefusal(err)
	}
	return boundMembership{handback: handback, cert: cert}, nil
}

// check is G5 on what the registry says: the certificate's member key is the
// bound person's current key, and the certificate is current.
func (m boundMembership) check(b seatBinding, read seatEvidence) (seatBindingMembershipFacts, seatBindingPersonFacts, error) {
	person, err := checkSeatBindingPerson(b.Issuer.Domain, b.Person, m.cert.MemberDIDKey, read.status)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, err
	}
	if err := awid.CheckTeamCertificateStatus(awid.CurrentTeamCertificateCheck{RegistryURL: b.Team.RegistryURL, Certificate: m.cert}, read.membership, read.membershipErr); err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, membershipRefusal(err)
	}
	return seatBindingMembershipFacts{TeamID: m.cert.Team, CertificateID: m.cert.CertificateID, CertificateSHA256: m.handback.CertificateSHA256, Verified: true, TeamDIDKey: m.cert.TeamDIDKey}, person, nil
}

// membershipRefusal maps a handback refusal to the preflight's: what the
// artifact alone settles is input, a verified disagreement is a mismatch,
// and a registry that could not answer is unavailable.
func membershipRefusal(err error) *refusal {
	var handback *awid.MembershipHandbackError
	if errors.As(err, &handback) {
		switch handback.Code {
		case awid.MembershipHandbackMismatch, awid.MembershipMemberMismatch:
			return seatBindingMismatch("%v", err)
		default:
			return seatBindingInputRefusal("%v", err)
		}
	}
	var current *awid.CurrentTeamCertificateError
	if errors.As(err, &current) && current.Code != awid.CurrentCertificateUnavailable {
		return seatBindingMismatch("%v", err)
	}
	return seatBindingUnavailable("%v", err)
}

// checkSeatHomeFresh requires the seat home to be one only a create may use:
// absent or empty, as standinghome classifies it, read without writing.
func checkSeatHomeFresh(seatHome string) error {
	home, err := standinghome.Resolve("", &seatHome)
	if err != nil {
		return seatBindingMismatch("seat home %s: %v", seatHome, err)
	}
	if home.State != standinghome.StateFresh {
		return seatBindingMismatch("seat home %s is not fresh: it already holds an identity home", seatHome)
	}
	return nil
}
