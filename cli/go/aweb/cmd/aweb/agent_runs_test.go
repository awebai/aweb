package main

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// runsSaid is what each report says of automations and runs: "-" for a list
// that it does not have.
func runsSaid(reports []sentReport) string {
	said := []string{}
	for _, report := range reports {
		line := fmt.Sprint(report.Whole)
		if report.Automations == nil {
			line += " -"
		} else {
			names := []string{}
			for _, one := range report.Automations {
				names = append(names, one.Name)
			}
			line += " [" + strings.Join(names, " ") + "]"
		}
		for _, run := range report.Runs {
			what := "?"
			switch {
			case run.Agent != nil:
				what = "agent"
			case run.Grant != nil:
				what = "grant"
			case run.Failure != nil:
				what = *run.Failure
			}
			line += " " + run.ID + ":" + what
		}
		said = append(said, line)
	}
	return strings.Join(said, "; ")
}

func deskTakesRuns(notTaken string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, `{"next_within":300,"send_whole":false,"not_taken":[`+notTaken+`],"takes":["runs"]}`)
	}
}

func TestAComputerSaysItsAutomationsAndTheirRuns(t *testing.T) {
	w := newStatesWorld(t)
	home, did := w.agent()
	domain, team, err := awid.ParseTeamID(w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(w.acts.directory, "aweb-org.yaml"), "organization: "+domain+"\n", 0o644)
	automation := func(name string) map[string]any {
		return map[string]any{"organization": domain, "team": team, "name": name, "commit": "c1", "when": map[string]any{"kind": "always"},
			"soul": "librarian", "soul_description": nil, "harness": nil, "owner": "did:aw:ana"}
	}
	run := func(id string, over bool, who, is string) map[string]any {
		return map[string]any{"organization": domain, "team": team, "automation": "nightly", "id": id, "started_at": "2026-12-26T05:00:00Z",
			"cause": map[string]any{"kind": "always"}, "over": over, who: is}
	}
	here := func(automations []map[string]any, runs ...map[string]any) {
		w.answer("runs.json", map[string]any{"automations": automations, "runs": runs})
	}
	expect := func(what string, reports []sentReport, want string) {
		t.Helper()
		if got := runsSaid(reports); got != want {
			t.Fatalf("%s: reports %q, want %q; it logged %q", what, got, want, w.said)
		}
	}
	nightly, review := automation("nightly"), automation("review")
	w.actWorld.status(working(home))
	here([]map[string]any{nightly, review}, run("r2", false, "agent", did), run("r1", true, "failure", "harness_missing"))

	// A service that does not say that it takes them is told nothing of them,
	// and the framework is not asked.
	expect("an older service", append(w.after(0), w.after(6*time.Minute)...), "true -; false -")
	if reads := string(mustRead(t, filepath.Join(w.answers, "reads"))); strings.Contains(reads, "runs") {
		t.Fatalf("the framework was asked: %q", reads)
	}
	w.desk.answer = deskTakesRuns("")
	expect("it says that it takes them", w.after(6*time.Minute), "false -")
	first := w.after(time.Minute)
	expect("all at first", first, "true [nightly review] r2:agent r1:harness_missing")
	if one := first[0].Automations[0]; one.Team != w.teamID || one.Owner != "did:aw:ana" || string(one.When) != `{"kind":"always"}` || first[0].Runs[0].Team != w.teamID || *first[0].Runs[0].Agent != did {
		t.Fatalf("the report is %+v", first[0])
	}
	expect("with nothing new", w.after(time.Minute), "")

	// What changed, and one that is no longer here: then all automations are
	// said, and no run again.
	nightly["commit"] = "c2"
	here([]map[string]any{nightly, review}, run("r3", false, "grant", "g-1"), run("r2", true, "agent", did), run("r1", true, "failure", "harness_missing"))
	expect("a change", w.after(time.Minute), "false [nightly] r3:grant")
	here([]map[string]any{nightly}, run("r3", false, "grant", "g-1"))
	expect("an automation that is gone", w.after(time.Minute), "true [nightly]")

	// What the service does not take is said again. An agent that ended and
	// that the service never had: its run is told as a start that failed.
	w.desk.answer = deskTakesRuns(`{"automation":{"team":"` + w.teamID + `","name":"review"},"code":"team_not_read"},{"run":"r4","code":"agent_not_found"},{"run":"r5","code":"agent_not_found"},{"run":"r6","code":"agent_not_found"}`)
	here([]map[string]any{nightly, review}, run("r6", true, "grant", "g-0"), run("r5", true, "agent", did), run("r4", false, "agent", did))
	expect("not taken", w.after(time.Minute), "false [review] r6:grant r5:agent r4:agent")
	w.desk.answer = deskTakesRuns("")
	expect("said again", w.after(time.Minute), "false [review] r5:other r4:agent")
	expect("and taken", w.after(time.Minute), "")

	// The harness is gone and no agent is left: the team learns it all the same,
	// also from a wake service that has just started.
	w.actWorld.status()
	here([]map[string]any{nightly}, run("r7", true, "failure", "harness_missing"))
	w.loop.services, w.loop.serviceOf, w.loop.watch.answers = nil, nil, nil
	w.loop.watch.takesRuns = false
	if got := runsSaid(append(w.after(time.Minute), w.after(time.Minute)...)); got != "true -; true [nightly] r7:harness_missing" {
		t.Fatalf("with no agent here: %q; it logged %q", got, w.said)
	}
}

// `report-agents: true` said yes to the agents and whether they work: what the
// automations add to a report needs its own line (docs/automation-runs.md, "Who
// decides"). A file that cannot be read now turns nothing off.
func TestAutomationsAreToldOnlyByTheirOwnLine(t *testing.T) {
	w := newStatesWorld(t)
	home, did := w.agent()
	domain, team, err := awid.ParseTeamID(w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(w.acts.directory, "aweb-org.yaml"), "organization: "+domain+"\n", 0o644)
	w.answer("runs.json", map[string]any{
		"automations": []any{map[string]any{"organization": domain, "team": team, "name": "nightly", "commit": "c1", "soul": "librarian", "soul_description": "Keeps the books.", "owner": "did:aw:ana",
			"when": map[string]any{"kind": "trigger", "event": "opened", "repositories": []string{"github.com/acme/secret"}}}},
		"runs": []any{map[string]any{"organization": domain, "team": team, "automation": "nightly", "id": "r1", "started_at": "2026-12-26T05:00:00Z", "agent": did,
			"cause": map[string]any{"kind": "trigger", "event": "opened", "url": "https://github.com/acme/secret/pull/12"}}},
	})
	w.actWorld.status(working(home))
	w.desk.answer = deskTakesRuns("")
	expect := func(what string, reports []sentReport, want string, reported string) {
		t.Helper()
		last := ""
		for _, report := range reports {
			if report.Reported != nil {
				last = fmt.Sprint(report.Reported)
			}
		}
		if got := runsSaid(reports); got != want || last != reported {
			t.Fatalf("%s: reports %q and says %q, want %q and %q; it logged %q", what, got, last, want, reported, w.said)
		}
	}

	w.quiet = true
	reports := append(w.after(0), w.after(time.Minute)...)
	reports = append(reports, w.after(6*time.Minute)...)
	expect("the line of 0.1.11 alone", reports, "true -; true []; false -", "map["+w.teamID+":false]")
	for _, report := range reports {
		for _, word := range []string{"nightly", "librarian", "books", "acme/secret", "pull", "r1", "c1"} {
			if strings.Contains(report.text, word) {
				t.Fatalf("%q is told without its line: %s", word, report.text)
			}
		}
	}
	w.quiet = false
	expect("with its line", w.after(time.Minute), "false [nightly] r1:agent", "map["+w.teamID+":true]")
	w.away = true
	expect("a file that cannot be read now", w.after(time.Minute), "true -", "")
	w.away = false
	expect("and read again", w.after(time.Minute), "false -", "")
	w.quiet = true
	expect("the line is gone", w.after(time.Minute), "true []", "map["+w.teamID+":false]")
	expect("and nothing after it", w.after(time.Minute), "", "")
	w.quiet = false
	expect("on again", w.after(time.Minute), "false [nightly] r1:agent", "map["+w.teamID+":true]")
	// Nothing may be told of the team any more: the service drops what it knew.
	w.private = map[string]bool{domain: true}
	expect("not even the agents", w.after(time.Minute), "true []", "map[]")
	expect("and nothing after that", w.after(time.Minute), "", "")
}

// A service that refuses what a computer says of its runs still gets the
// states of its agents.
func TestRunsThatAServiceRefusesHoldNoStateBack(t *testing.T) {
	w := newStatesWorld(t)
	home, did := w.agent()
	domain, team, err := awid.ParseTeamID(w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(w.acts.directory, "aweb-org.yaml"), "organization: "+domain+"\n", 0o644)
	here := func(id string) {
		of := map[string]any{"organization": domain, "team": team, "name": "nightly", "commit": "c1", "when": map[string]any{"kind": "always"}, "soul": "librarian", "owner": "did:aw:ana"}
		run := map[string]any{"organization": domain, "team": team, "automation": "nightly", "id": id, "started_at": "2026-12-26T05:00:00Z", "cause": map[string]any{"kind": "always"}, "agent": did}
		w.answer("runs.json", map[string]any{"automations": []any{of}, "runs": []any{run}})
	}
	w.actWorld.status(working(home))
	here("r1")
	w.desk.answer = deskTakesRuns("")
	w.after(0)
	for n, code := range []string{codeMalformed, codeReportTooLarge} {
		// It refuses each report with one of the lists.
		w.desk.answer = func(out http.ResponseWriter) {
			if last := w.desk.reports[len(w.desk.reports)-1]; last.Automations != nil || last.Runs != nil {
				deskRefuses(http.StatusUnprocessableEntity, code)(out)
				return
			}
			deskTakesRuns("")(out)
		}
		here(fmt.Sprint("r", 2*n+1))
		w.actWorld.status(with(working(home), map[string]any{"activity": "idle"}))
		got, want := runsSaid(append(w.after(time.Minute), w.after(agentStatesApart)...)), []string{"true [nightly] r1:agent; true -", "false - r3:agent; false -"}[n]
		if last := w.desk.reports[len(w.desk.reports)-1]; got != want || len(last.Agents) != 1 || *last.Agents[0].State != "idle" {
			t.Fatalf("%s: %q, want %q, and the states %+v; it logged %q", code, got, want, last.Agents, w.said)
		}
		w.actWorld.status(working(home))
		if got := runsSaid(w.after(time.Minute)); got != "false -" || len(w.status) != 1 || !strings.Contains(w.status[0].LastError, code) {
			t.Fatalf("%s: then %q, and its status is %+v", code, got, w.status)
		}
		if n > 0 {
			break
		}
		// They changed: tried again.
		w.desk.answer = deskTakesRuns("")
		here("r2")
		if got := runsSaid(w.after(time.Minute)); got != "true [nightly] r2:agent" || w.status[0].LastError != "" {
			t.Fatalf("after a change %q; its status is %+v", got, w.status)
		}
	}
	// And after an hour, though they are the same.
	w.desk.answer = deskTakesRuns("")
	if got := runsSaid(w.after(time.Hour + time.Minute)); got != "false - r3:agent" || w.status[0].LastError != "" {
		t.Fatalf("after an hour %q; its status is %+v", got, w.status)
	}
}

// One report holds what the service takes; the newest runs go first and the
// rest with the next.
func TestMoreRunsThanAReportHolds(t *testing.T) {
	clock := time.Now()
	l := &agentStateLoop{now: func() time.Time { return clock }}
	now, to := teamRuns{over: map[string]bool{}}, newToldRuns()
	for n := range 900 {
		agent := "did:key:" + strings.Repeat("z", 48)
		now.runs = append(now.runs, saidRun{ID: fmt.Sprintf("%024x", n), Team: "product:acme.test", Automation: "nightly", Agent: &agent, StartedAt: "2026-12-26T05:00:00Z", Cause: []byte(`{"kind":"always"}`)})
	}
	told := 0
	for left := true; left; {
		var runs []saidRun
		_, runs, left = l.newRuns(&to, now, false)
		if len(runs) == 0 || runs[0].ID != now.runs[told].ID {
			t.Fatalf("after %d runs it says %d more, from %+v", told, len(runs), runs)
		}
		size := 0
		for _, one := range runs {
			size += len(wordsOf(wordsOf(one)))
		}
		if size > runsBytes+len(runs) {
			t.Fatalf("a report has %d bytes of runs", size)
		}
		told += len(runs)
		l.took(&to, now, false, nil, runs, nil)
	}
	if told != len(now.runs) {
		t.Fatalf("told %d of %d runs", told, len(now.runs))
	}
}
