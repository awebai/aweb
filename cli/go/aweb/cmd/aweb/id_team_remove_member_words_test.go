package main

import (
	"strings"
	"testing"
)

// A person's removal lists the members the registry cannot tie to anyone,
// whose certificates stay active. It says what the team does with them: one
// that answers to the removed person is no longer accepted, as the service
// refuses it (aweb-adyx.43.16), and one that answers to someone else, such
// as a teammate's agent, is not said to be. Each keeps its cleanup command
// (aweb-aejn).
func TestARemovalSaysWhichListedMembersTheTeamNoLongerAccepts(t *testing.T) {
	text := formatTeamRemoveMember(teamRemoveMemberOutput{
		Status: "revoked", TeamID: "main:awebai.org", CertificateID: "cert-bob",
		Unattributed: []teamRemovedMember{{Alias: "aweb-agent-1", CertificateID: "cert-seat", Reason: "a local member: its certificate names no ID"}},
		Removal:      removalPartial,
	})
	for _, want := range []string{
		"These members' certificates stay active, as the registry does not tie them to this person. Any of them that answers to this person is no longer accepted by the team: its requests are refused once the team's service sees the removal. Once you have confirmed one is theirs, remove it from the same home, with the --founder-home or --registry you gave here, if any:\n",
		"  aweb-agent-1 (cert-seat): a local member: its certificate names no ID\n    aweb id team remove-member --team main --namespace awebai.org --cert-id cert-seat\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("the removal's text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Still in the team") {
		t.Fatalf("the removal says the listed members are still in the team:\n%s", text)
	}
}
