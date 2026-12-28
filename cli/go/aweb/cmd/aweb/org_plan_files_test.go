package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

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

// What this line adds to the file is compared as the rest is: whoever signs the
// apply reads each change of it.
func TestAPlanSaysTheReadersTheWarmCoordinatorsAndTheRuleOfThreads(t *testing.T) {
	without := &orgDefinition{Teams: []orgTeam{{Name: "main", Souls: []string{"planner", "helper"}}}}
	with := &orgDefinition{ThreadsCloseByThemselves: true, SessionReader: []string{"sessions-of", "acme"}, TaskReader: []string{"tasks-of"},
		Teams: []orgTeam{{Name: "main", Souls: []string{"planner", "helper"}, WarmCoordinators: []string{"planner"}}}}
	warm := func(souls ...string) *orgDefinition {
		return &orgDefinition{Teams: []orgTeam{{Name: "main", Souls: []string{"planner", "helper"}, WarmCoordinators: souls}}}
	}
	for _, c := range []struct {
		name          string
		applied, next *orgDefinition
		want          []string
	}{
		{"they come", without, with, []string{threadsCloseChange, "read the organization's sessions with sessions-of acme", "read the organization's Tasks with tasks-of", "keep a warm coordinator of soul planner in team main"}},
		{"they stay", with, with, []string{}},
		{"another one is the first", warm("planner", "helper"), warm("helper", "planner"), []string{"let the warm coordinator of soul helper answer for every other soul of team main"}},
		{"the first one goes", warm("planner", "helper"), warm("helper"), []string{"keep no warm coordinator of soul planner in team main", "let the warm coordinator of soul helper answer for every other soul of team main"}},
		{"a new one is the first", warm("planner"), warm("helper", "planner"), []string{"keep a warm coordinator of soul helper in team main", "let the warm coordinator of soul helper answer for every other soul of team main"}},
		{"a new one is the last", warm("planner"), warm("planner", "helper"), []string{"keep a warm coordinator of soul helper in team main"}},
		{"they go", with, without, []string{threadsStayChange, "stop reading the organization's sessions with sessions-of acme", "stop reading the organization's Tasks with tasks-of", "keep no warm coordinator of soul planner in team main"}},
	} {
		if got := fileChanges(c.applied, c.next); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A name in the file cannot look like another line of what a person reads.
func TestAPlansLineIsOneLine(t *testing.T) {
	if got := oneLine("add automation a\nremove nothing\x1b[2J\u202eb ü \u6771"); got != "add automation a\\u000aremove nothing\\u001b[2J\\u202eb ü \u6771" {
		t.Errorf("one line: %q", got)
	}
}

func TestApplyAsksOnceAtATerminalAndLetsAScriptGoOn(t *testing.T) {
	plan := func(removes ...string) *orgPlan {
		return &orgPlan{record: map[string]any{"domain": "acme.test"}, changes: append([]string{"add team crew"}, removes...), removes: removes}
	}
	for _, c := range []struct {
		name    string
		plan    *orgPlan
		answer  awid.ConfirmPrompt
		asJSON  bool
		asked   bool
		refused string
	}{
		{name: "a yes at a terminal", plan: plan(), answer: func(string) (bool, error) { return true, nil }, asked: true},
		{name: "a no at a terminal", plan: plan(), answer: func(string) (bool, error) { return false, nil }, refused: "apply_not_confirmed"},
		{name: "a program that reads JSON", plan: plan(), answer: func(string) (bool, error) { t.Error("asked"); return false, nil }, asJSON: true},
		{name: "nothing to change", plan: &orgPlan{record: map[string]any{}}, answer: func(string) (bool, error) { t.Error("asked"); return false, nil }},
		{name: "an applied file that can't be read here", plan: &orgPlan{record: map[string]any{}, unread: true, uncompared: []string{"automations"}}, answer: func(question string) (bool, error) {
			return strings.Contains(question, "Not compared: automations"), nil
		}, asked: true},
		{name: "a removal with nobody there", plan: plan("remove team main"), answer: func(string) (bool, error) { return false, awid.ErrNoTerminal }, refused: "confirmation_required"},
	} {
		asked, err := confirmChanges(c.plan, c.answer, c.asJSON)
		if asked != c.asked || c.refused == "" && err != nil || c.refused != "" && refusalCode(err) != c.refused {
			t.Errorf("%s: asked %v, %v", c.name, asked, err)
		}
	}
	// No terminal: this process has none in an agent's session.
	t.Setenv(agentRuntimeMarkers[0], "1")
	if asked, err := confirmChanges(plan(), nil, false); asked || err != nil {
		t.Errorf("a script: asked %v, %v", asked, err)
	}
	if _, err := confirmChanges(plan("remove team main"), nil, false); refusalCode(err) != "confirmation_required" {
		t.Errorf("a script that removes something: %v", err)
	}
}
