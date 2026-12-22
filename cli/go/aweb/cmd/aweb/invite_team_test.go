package main

import (
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
)

// An invitation that names no team goes into the one ordinary team the
// person is in, where they can invite; the admin team is never chosen.
func TestAnInvitationWithoutATeam(t *testing.T) {
	for name, test := range map[string]struct {
		teams     []string
		named     string
		admission string
		want, err string
	}{
		"a founder":                  {teams: []string{"admin:acme.example", "main:acme.example"}, want: "main:acme.example"},
		"besides another's team":     {teams: []string{"admin:acme.example", "main:acme.example", "main:other.example"}, want: "main:acme.example"},
		"another admission team":     {teams: []string{"crew:acme.example", "main:acme.example", "main:other.example"}, admission: "crew:acme.example", want: "main:acme.example"},
		"several":                    {teams: []string{"admin:acme.example", "main:acme.example", "crew:acme.example"}, err: "crew:acme.example, main:acme.example"},
		"only the admin team":        {teams: []string{"admin:acme.example"}, err: "--team TEAM:DOMAIN"},
		"a member who admits none":   {teams: []string{"main:other.example"}, err: "--team TEAM:DOMAIN"},
		"a team by its name":         {teams: []string{"admin:acme.example", "main:acme.example", "main:other.example"}, named: "work", want: "work:acme.example"},
		"the admin team by its name": {teams: []string{"admin:acme.example", "main:acme.example"}, named: "admin", want: "admin:acme.example"},
		"a name in several":          {teams: []string{"admin:acme.example", "admin:other.example"}, named: "work", err: "work:DOMAIN, where DOMAIN is one of: acme.example, other.example"},
		"a name in the admission's":  {teams: []string{"crew:acme.example", "admin:other.example"}, named: "work", admission: "crew:acme.example", want: "work:acme.example"},
		"a name where none admit":    {teams: []string{"main:acme.example"}, named: "work", err: "ask somebody in its admin team"},
		"no team":                    {err: "you are in no team yet"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := canonicalDir(t)
			if len(test.teams) > 0 {
				var state awconfig.TeamState
				for _, team := range test.teams {
					state.Memberships = append(state.Memberships, awconfig.TeamMembership{TeamID: team, Alias: "ada", CertPath: "team-certs/" + strings.ReplaceAll(team, ":", "-") + ".pem", JoinedAt: "2026-12-09T00:00:00Z"})
				}
				state.ActiveTeam = test.teams[0]
				if err := awconfig.SaveTeamStateToIdentityHome(dir, &state); err != nil {
					t.Fatal(err)
				}
			}
			got, err := invitedTeam(&humanParent{dir: dir}, test.named, test.admission)
			if test.err == "" {
				if err != nil || got != test.want {
					t.Fatalf("%q, %v; want %q", got, err, test.want)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.err) {
				t.Fatalf("%q, %v; want %q", got, err, test.err)
			}
		})
	}
}
