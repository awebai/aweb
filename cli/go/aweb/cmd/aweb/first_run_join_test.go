package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/personlocal"
)

// What a join says when the invitation is missing, is not one, is of a kind
// this aweb does not read, or is an email invitation with no address (the
// first-run analysis, J25, J26, J27, J28).
func TestTheInvitationRefusalsInWords(t *testing.T) {
	hostedJoinHome(t)
	const none = "No invitation was given. Run the same command again, and paste the invitation you were sent when it asks: the whole line that starts with aw_inv_v1_ or aweb_team_invitation_v1_."
	for name, c := range map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"J25, nothing given":                {"", nil, none},
		"J25, nothing given, an email join": {"", []string{"--hosted", "--address", "bob@example.com"}, none},
		"J28, no address": {hostedToken(t, "https://app.example.test/api") + "\n", []string{"--hosted"},
			"This invitation is for an email address, and aweb needs to know which. Run the same command again with --address and the address it was sent to added, and paste the invitation again."},
	} {
		_, err := runJoin(t, c.stdin, c.args...)
		var not *refusal
		if !errors.As(err, &not) || not.message != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
			continue
		}
		keepsTheStandard(t, not.message)
	}

	const again = ". Run the same command again and paste the whole line you were sent; if it was cut, ask the person who invited you to send it again."
	encoded := func(body string) string {
		return teamInvitationPrefix + base64.RawURLEncoding.EncodeToString([]byte(body))
	}
	for given, want := range map[string]string{
		"hello":                             "That is not an aweb invitation: it does not start with aw_inv_v1_ or aweb_team_invitation_v1_" + again,
		teamInvitationPrefix + "not*base64": "That is not an aweb invitation: it was cut short or changed" + again,
		encoded(`{"v":1`):                   "That is not an aweb invitation: it was cut short or changed" + again,
		encoded(`{"v":2,"team_id":"x"}`):    "That is not an aweb invitation: it is of version 2, which this aweb does not read" + again,
		"aw_inv_v2_abc":                     "This invitation is of a newer kind than this aweb reads. Update aweb, then run the same command again.",
	} {
		_, err := decodeTeamInvitation(given)
		var not *refusal
		if !errors.As(err, &not) || not.message != want {
			t.Errorf("%q: %v, want %q", given, err, want)
			continue
		}
		keepsTheStandard(t, not.message)
	}
}

// A refused join is said once: who refused, then why, in words, with no code
// (the first-run analysis, J31).
func TestARefusedJoinIsSaidOnce(t *testing.T) {
	for _, c := range []struct {
		admission hostedJoinAdmission
		want      string
	}{
		{hostedJoinAdmission{Status: "refused", Code: "name_taken", TeamID: "crew:example.test", reason: "It has a member named bob."}, "You were not let in to crew:example.test.\nIt has a member named bob.\n"},
		{hostedJoinAdmission{Status: "refused", Code: "admission_failed", reason: "The service could not be reached."}, "You were not let in.\nThe service could not be reached.\n"},
	} {
		if got := formatHostedJoin(hostedJoinOutput{Admission: c.admission}); got != c.want || strings.Contains(got, c.admission.Code) {
			t.Errorf("said %q, want %q", got, c.want)
		}
	}
}

// A join whose new ID cannot be let in while another person is in use gives
// the exact command that switches to the join's sign-in: the invitation's
// service, and the join's own home and registry, quoted (the first-run
// analysis, J33). One whose ID is not signed yet says so.
func TestANewcomersJoinSaysWhatIsLeft(t *testing.T) {
	identity := hostedJoinIdentity{Status: "registered", ID: "did:aw:bob", signIn: personlocal.Selection{Version: 1, Kind: "hosted", ID: "did:aw:bob", Domain: "acme.aweb.ai",
		Origin: "https://cloud.example.test", Home: "/tmp/a home", Registry: "https://registry.example.test", Address: "-bob@example.test"}}
	const want = "This machine is set up for another person. To join as -bob@example.test, switch to them with this, then run the same join again:\n\n" +
		"  aweb auth select --service https://cloud.example.test --auth-home '/tmp/a home' --registry https://registry.example.test -- -bob@example.test"
	var not *refusal
	if err := identity.anotherSelected(nil); !errors.As(err, &not) || not.code != "selected_person_conflict" || not.message != want {
		t.Fatalf("said %v, want %q", err, want)
	}
	keepsTheStandard(t, not.message)
	waiting := formatHostedJoin(hostedJoinOutput{Identity: hostedJoinIdentity{Status: "pending"}, Admission: hostedJoinAdmission{Status: "pending", TeamID: "builders:acme.aweb.ai"}})
	if waiting != "acme.aweb.ai has not signed your ID yet. In a minute, run the same command again, with the same invitation.\n" {
		t.Fatalf("a join whose ID is not signed yet says %q", waiting)
	}
	keepsTheStandard(t, waiting)
}
