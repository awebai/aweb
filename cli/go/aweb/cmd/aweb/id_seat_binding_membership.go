package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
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

// checkSeatBindingPerson verifies person as a registered human whose current
// key is didKey, at the issuer's pin checked against the domain's _awid
// record: the person's registered chain, read from status and verified
// against that same status (VerifyIDChain's nil-bundle plan, whose subject
// key must be the key status holds current), then the person's current
// certificate as status commits to it. The person's identity authority is
// the issuer's, never the team's registry.
func checkSeatBindingPerson(ctx context.Context, issuer seatBindingIssuer, person, didKey string, resolver awid.TXTResolver) (seatBindingPersonFacts, error) {
	status, err := pinnedStatus(ctx, resolver, issuer.Domain, issuer.RegistryURL)
	if err != nil {
		return seatBindingPersonFacts{}, seatBindingUnavailable("read person %s's status at %s: %v", person, issuer.RegistryURL, err)
	}
	subject := awid.IDChainSubject{ID: person, DIDKey: didKey}
	evidence := status.IDChainEvidence(ctx, nil, subject, issuer.Domain)
	verdict := awid.VerifyIDChain(nil, subject, evidence, issuer.Domain)
	if verdict.IdentityValid == nil {
		return seatBindingPersonFacts{}, seatBindingUnavailable("person %s could not be verified: %s", person, verdict.Reason)
	}
	if !*verdict.IdentityValid {
		return seatBindingPersonFacts{}, seatBindingMismatch("person %s does not verify at key %s: %s", person, didKey, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "human" || verdict.HumanID == nil || *verdict.HumanID != person {
		return seatBindingPersonFacts{}, seatBindingMismatch("%s is not a registered human", person)
	}
	head, err := awid.RegisteredIDHead(evidence, issuer.Domain, person)
	if err != nil {
		return seatBindingPersonFacts{}, seatBindingUnavailable("person %s's registered head could not be read: %v", person, err)
	}
	return seatBindingPersonFacts{ID: person, DIDKey: didKey, Kind: "human", CertificateID: head, Verified: true}, nil
}

// checkSeatBindingMembership is G5 at before_create: the membership Ref's
// file, under the input's file policy and at its digest, holds the person's
// handed-back certificate, which names the bound person at their verified
// current key, globally, in the bound team, and is current at the team's
// pin, checked against its namespace's _awid record. The certificate's
// member key is read only to be verified as the person's current key.
func checkSeatBindingMembership(ctx context.Context, ref seatBindingRef, b seatBinding, resolver awid.TXTResolver) (seatBindingMembershipFacts, seatBindingPersonFacts, error) {
	raw, err := readSeatBindingFileBytes(ref.Path, membershipHandbackMaxBytes)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, seatBindingInputRefusal("read the membership artifact: %v", err)
	}
	return checkSeatBindingMembershipBytes(ctx, raw, "the membership artifact "+ref.Path, ref.SHA256, b, resolver)
}

// checkSeatBindingMembershipBytes is G5 on the membership artifact's bytes,
// raw, named name: they are the referenced digest, then everything
// checkSeatBindingMembership checks of them. The seat reads them from its
// Ref; a hand-off carries them to the team key's holder.
func checkSeatBindingMembershipBytes(ctx context.Context, raw []byte, name, digest string, b seatBinding, resolver awid.TXTResolver) (seatBindingMembershipFacts, seatBindingPersonFacts, error) {
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, seatBindingInputRefusal("%s is not the referenced digest %s", name, digest)
	}
	handback, err := parseMembershipHandback(raw)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, err
	}
	claimed, err := awid.DecodeTeamCertificateHeader(strings.TrimSpace(handback.Certificate))
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, seatBindingInputRefusal("the handed-back certificate is not a team certificate: %v", err)
	}
	person, err := checkSeatBindingPerson(ctx, b.Issuer, b.Person, claimed.MemberDIDKey, resolver)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, err
	}

	if _, err := registrysel.CheckPin(ctx, resolver, b.Team.Namespace, b.Team.RegistryURL); err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, seatBindingUnavailable("check team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	registry, err := registrysel.Client(resolver, b.Team.RegistryURL)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, seatBindingUnavailable("team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	cert, err := registry.CheckMembershipHandback(ctx, handback, awid.ExpectedMembership{
		RegistryURL: b.Team.RegistryURL, TeamID: b.Team.ID, PersonDIDAW: person.ID, PersonDIDKey: person.DIDKey,
	})
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, membershipRefusal(err)
	}
	return seatBindingMembershipFacts{TeamID: cert.Team, CertificateID: cert.CertificateID, CertificateSHA256: handback.CertificateSHA256, Verified: true, TeamDIDKey: cert.TeamDIDKey}, person, nil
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
