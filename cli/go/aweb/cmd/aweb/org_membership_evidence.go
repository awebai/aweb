package main

import (
	"bytes"
	"io"

	"github.com/awebai/aw/aweb/awid"
)

type orgMembershipKey struct {
	teamID, subjectID string
}

type orgMembershipEvidence map[orgMembershipKey]awid.MembershipHandback

// readMembershipEvidence reads the existing newline-terminated handback
// format. It selects only evidence for participants already verified in the
// plan. The protected caller owns delivery and subject authorization.
func (p *orgPlan) readMembershipEvidence(input io.Reader) (orgMembershipEvidence, error) {
	if input == nil {
		return nil, nil
	}
	raw, err := readAllBounded(input, awid.MaxResponseSize)
	if err != nil {
		return nil, refuse("membership_evidence_invalid", "Could not read the bounded membership evidence stream.")
	}
	expected := make(map[orgMembershipKey]bool)
	for _, check := range p.permanent {
		expected[orgMembershipKey{check.teamID, check.identity.agent.ID}] = true
		if check.identity.owner.ID != "" {
			expected[orgMembershipKey{check.teamID, check.identity.owner.ID}] = true
		}
	}
	evidence := make(orgMembershipEvidence)
	seenCertificates := make(map[[2]string]bool)
	for line := 1; len(raw) > 0; line++ {
		end := bytes.IndexByte(raw, '\n')
		if end < 0 || end >= membershipHandbackMaxBytes {
			return nil, refuse("membership_evidence_invalid", "Invalid membership handback on line %d.", line)
		}
		handback, err := parseMembershipHandback(raw[:end+1])
		raw = raw[end+1:]
		if err != nil {
			return nil, refuse("membership_evidence_invalid", "Invalid membership handback on line %d.", line)
		}
		cert, err := awid.DecodeTeamCertificateHeader(handback.Certificate)
		if err != nil {
			return nil, refuse("membership_evidence_invalid", "Invalid signed certificate on membership evidence line %d.", line)
		}
		key := orgMembershipKey{handback.TeamID, cert.MemberDIDAW}
		if !expected[key] {
			return nil, refuse("membership_conflict", "Membership evidence line %d matches no declared agent or owner in that team.", line)
		}
		certificate := [2]string{handback.TeamID, handback.CertificateID}
		if _, duplicate := evidence[key]; duplicate || seenCertificates[certificate] {
			return nil, refuse("membership_evidence_duplicate", "Duplicate membership handback on line %d.", line)
		}
		evidence[key], seenCertificates[certificate] = handback, true
	}
	return evidence, nil
}
