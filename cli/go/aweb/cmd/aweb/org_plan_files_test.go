package main

import "testing"

func TestAnAutomationIsShownInPlainWords(t *testing.T) {
	text := func(value string) *string { return &value }
	nightly := orgAutomation{ID: "nightly", PermanentAgent: text("librarian"), Soul: text("reviewer"), Owner: text("did:aw:me"), Runs: text("office"), Schedule: text("0 3 * * *")}
	pulls := orgAutomation{ID: "pulls", Soul: text("reviewer"), Owner: text("carla"), Runs: text("office"), On: text("pull_request.opened")}
	desk := orgAutomation{ID: "desk", PermanentAgent: text("librarian"), Owner: text("did:aw:me"), Runs: text("office")}
	file := func(automations ...orgAutomation) *orgDefinition {
		return &orgDefinition{Teams: []orgTeam{{Name: "crew", Automations: automations}}}
	}
	souls := func(soul string) *orgDefinition {
		return &orgDefinition{Teams: []orgTeam{{Name: "crew", Souls: []string{"reviewer", "writer"}, PermanentAgents: []orgPermanentAgent{{Name: "librarian", Soul: soul}, {Name: "scribe", Soul: "writer"}}}}}
	}
	moved := nightly
	moved.Schedule = text("0 4 * * *")
	for _, c := range []struct {
		before, after *orgDefinition
		want          string
	}{
		{&orgDefinition{}, file(nightly, pulls, desk), `  add automation nightly to team crew: librarian is given its work on the schedule "0 3 * * *", on computer office; responsible: you
  add automation pulls to team crew: a new agent of soul reviewer starts at each pull_request.opened, on computer office; responsible: carla
  add automation desk to team crew: librarian is kept running, on computer office; responsible: you
`},
		{file(nightly, pulls), file(moved), `  change automation nightly of team crew: librarian is given its work on the schedule "0 4 * * *", on computer office; responsible: you
  stop automation pulls of team crew
`},
		{file(nightly), file(nightly), ""},
		{souls("reviewer"), souls("writer"), "  run permanent agent librarian of team crew with soul writer, in place of reviewer\n"},
		{file(nightly), &orgDefinition{}, "  stop automation nightly of team crew\n"},
	} {
		if got := shownChanges(fileChanges(c.before, c.after), "did:aw:me"); got != c.want {
			t.Errorf("shown:\n%swant:\n%s", got, c.want)
		}
	}
}
