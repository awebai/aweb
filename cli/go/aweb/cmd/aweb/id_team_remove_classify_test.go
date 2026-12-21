package main

import (
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// A registered member is attributed to a person only on a verified chain.
// A member whose ID is in no ID tree, or whose tree cannot be read, has no
// evidence of whom it answers to: like a local member it is listed, which
// makes the removal partial (aweb-aegm.23, Protocol b0df83dc). A verified
// chain with no human answers to nobody and is left as it is.
func TestRemovalAttributesOnlyAVerifiedChain(t *testing.T) {
	domain, human := "example.com", "did:aw:person"
	for name, c := range map[string]struct {
		tree       awid.IDTreeEnrollmentResult
		wantDomain string
		wantListed bool
	}{
		"in a tree":      {tree: awid.IDTreeEnrollmentResult{State: "enrolled", Domain: &domain}, wantDomain: domain},
		"in no tree":     {tree: awid.IDTreeEnrollmentResult{State: "not_enrolled"}, wantListed: true},
		"tree unknown":   {tree: awid.IDTreeEnrollmentResult{State: "unknown"}, wantListed: true},
		"tree malformed": {tree: awid.IDTreeEnrollmentResult{State: "malformed"}, wantListed: true},
	} {
		got, reason := treeDomain(c.tree)
		if got != c.wantDomain || (reason != "") != c.wantListed {
			t.Errorf("%s: domain %q, reason %q", name, got, reason)
		}
	}
	for name, c := range map[string]struct {
		verdict    awid.IDChainResult
		wantHuman  string
		wantListed bool
	}{
		"a person's":  {verdict: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNearestHuman), HumanID: &human}, wantHuman: human},
		"nobody's":    {verdict: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNoHuman)}},
		"unknown":     {verdict: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeUnknown), Reason: "unregistered_parent"}, wantListed: true},
		"unavailable": {verdict: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeUnavailable)}, wantListed: true},
		"no human id": {verdict: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNearestHuman)}, wantListed: true},
	} {
		got, reason := answersTo(c.verdict)
		if got != c.wantHuman || (reason != "") != c.wantListed {
			t.Errorf("%s: human %q, reason %q", name, got, reason)
		}
	}
}
