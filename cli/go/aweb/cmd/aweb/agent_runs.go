package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The machine's report also says which of the organisation's automations it
// runs, and their runs (docs/automation-runs.md), to a service that takes them.

const (
	// takesRuns is a service's word that it takes the two lists.
	takesRuns = "runs"
	// automationsMost, runsMost and runsBytes bound one report; runsBytes is
	// what the runs may take of the service's 262,144 bytes, as they are sent.
	automationsMost = 200
	runsMost        = 1000
	runsBytes       = 100_000
	// teamServicesFile keeps the service of each team that this machine ran
	// an agent in: an automation whose agents are gone, or could not be
	// started, is told there.
	teamServicesFile = "team-services.json"
	codeAgentUnknown = "agent_not_found"
	// runsHeldFor is how long the two lists stay out of the reports to a
	// service that refused one with them, unless they change.
	runsHeldFor = time.Hour
)

// machineRuns is the framework's answer to org-runs (framework/lib/org-runs.mjs).
type machineRuns struct {
	Automations []ranAutomation `json:"automations"`
	Runs        []automationRun `json:"runs"`
}

// ranAutomation and automationRun are entries as the framework gives them: the
// team by its name in the organisation's file.
type ranAutomation struct {
	Organization string `json:"organization"`
	saidAutomation
}

type automationRun struct {
	Organization string `json:"organization"`
	saidRun
	Over bool `json:"over"`
}

// saidAutomation and saidRun are the entries of a report.
type saidAutomation struct {
	Team            string          `json:"team"`
	Name            string          `json:"name"`
	Commit          string          `json:"commit"`
	When            json.RawMessage `json:"when"`
	Soul            string          `json:"soul"`
	SoulDescription *string         `json:"soul_description"`
	Harness         *string         `json:"harness"`
	Owner           string          `json:"owner"`
}

type saidRun struct {
	ID         string          `json:"id"`
	Team       string          `json:"team"`
	Automation string          `json:"automation"`
	Agent      *string         `json:"agent,omitempty"`
	Grant      *string         `json:"grant,omitempty"`
	Failure    *string         `json:"failure,omitempty"`
	StartedAt  string          `json:"started_at"`
	Cause      json.RawMessage `json:"cause"`
}

type automationName struct {
	Team string `json:"team"`
	Name string `json:"name"`
}

// teamRuns is what this machine has to say to one service of the automations
// of its teams, the newest run first.
type teamRuns struct {
	automations []saidAutomation
	runs        []saidRun
	// over are the runs in which nothing goes on.
	over map[string]bool
	// reported says of each team whether its automations are told at all.
	reported map[string]bool
}

// toldRuns is what one service was told of them: each entry as it was sent.
type toldRuns struct {
	automations map[automationName]string
	runs        map[string]string
	// reported is teamRuns.reported as the service knows it.
	reported map[string]bool
	// againAutomations and againRuns are when what it did not take is said
	// again.
	againAutomations map[automationName]retryAt
	againRuns        map[string]retryAt
	// neverKnown are runs that are over and whose agent the service never had:
	// it ended before it connected.
	neverKnown map[string]bool
	// whole is that all automations are to be said, as at the start.
	whole bool
	// held is until when the lists are left out, since the service refused a
	// report with them, and refused what they said then.
	held    time.Time
	refused string
}

// leftOut reports whether now's lists stay out of the report: the states of the
// agents have to come through whatever is wrong with the runs.
func (t *toldRuns) leftOut(now teamRuns, at time.Time) bool {
	return at.Before(t.held) && t.refused == now.words()
}

func (r teamRuns) words() string { return wordsOf([]any{r.automations, r.runs, r.reported}) }

func newToldRuns() toldRuns {
	return toldRuns{
		automations: map[automationName]string{}, runs: map[string]string{},
		againAutomations: map[automationName]retryAt{}, againRuns: map[string]retryAt{},
		neverKnown: map[string]bool{}, whole: true,
	}
}

// orgRunsOf asks the framework for the automations and runs of the
// organisation in dir.
func orgRunsOf(ctx context.Context, framework frameworkbundle.Framework, dir string) (*machineRuns, error) {
	ctx, cancel := context.WithTimeout(ctx, stateAskLimit)
	defer cancel()
	stdout, _, exit, err := captureFramework(ctx, framework, dir, nil, "org-runs")
	if err != nil {
		return nil, err
	}
	var found machineRuns
	if err := json.Unmarshal(stdout, &found); err != nil || exit != 0 {
		return nil, fmt.Errorf("its automations (exit %d) do not read: %w", exit, cmp.Or(err, errors.New("refused")))
	}
	return &found, nil
}

// mayTake reports whether a service takes automations and runs, or has not
// answered yet.
func (l *agentStateLoop) mayTake(service string) bool {
	takes, heard := l.takes[service]
	return takes || !heard
}

// asksForRuns reports whether the framework is asked for the automations and
// their runs: also for a team that has no agent here any more.
func (l *agentStateLoop) asksForRuns(root string) bool {
	for _, service := range l.teamServices(root) {
		if l.mayTake(service) {
			return true
		}
	}
	return false
}

// runs is what each service is to be told of the automations here, and
// whether the framework answered for all of them: a list that is not known is
// not said to be empty.
func (l *agentStateLoop) runs(root string, allows func(team string) reportsAllowed) (found map[string]*teamRuns, known bool) {
	found, known = map[string]*teamRuns{}, true
	services := l.teamServices(root)
	of := func(organization, team string) (string, *teamRuns) {
		id := awid.BuildTeamID(organization, team)
		service := services[id]
		if service == "" || !allows(id).automations {
			return id, nil
		}
		if found[service] == nil {
			found[service] = &teamRuns{over: map[string]bool{}}
		}
		return id, found[service]
	}
	for _, answer := range l.watch.answers {
		if answer.runs == nil {
			known = known && !answer.organization
			continue
		}
		for _, one := range answer.runs.Automations {
			if team, to := of(one.Organization, one.Team); to != nil {
				one.Team = team
				to.automations = append(to.automations, one.saidAutomation)
			}
		}
		for _, one := range answer.runs.Runs {
			if team, to := of(one.Organization, one.Team); to != nil {
				one.Team = team
				to.runs, to.over[one.ID] = append(to.runs, one.saidRun), one.Over
			}
		}
	}
	for _, of := range found {
		slices.SortFunc(of.automations, func(a, b saidAutomation) int {
			return cmp.Or(strings.Compare(a.Team, b.Team), strings.Compare(a.Name, b.Name))
		})
		of.automations = of.automations[:min(len(of.automations), automationsMost)]
	}
	return found, known
}

// reported says of each team of service that had an agent here, and whose
// agents may be told of, whether its automations are told too: a team that is
// shown none can know why. sure is false when it is not known of one of them.
func (l *agentStateLoop) reported(root, service string, allows func(team string) reportsAllowed) (found map[string]bool, sure bool) {
	found, sure = map[string]bool{}, true
	for team, its := range l.teamServices(root) {
		if its != service {
			continue
		}
		may := allows(team)
		sure = sure && !may.unknown
		if may.agents {
			found[team] = may.automations
		}
	}
	return found, sure
}

// teamServices is the service of each team that this machine ran an agent in.
func (l *agentStateLoop) teamServices(root string) map[string]string {
	if l.serviceOf == nil {
		l.serviceOf = map[string]string{}
		data, err := os.ReadFile(standinghome.BesidePath(root, teamServicesFile))
		if err == nil {
			err = json.Unmarshal(data, &l.serviceOf)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			l.logf("agents' states: the services of the teams here could not be read: %v", err)
		}
	}
	return l.serviceOf
}

// keepServices keeps the services that this machine's agents have named.
func (l *agentStateLoop) keepServices(root string, named map[string]string) {
	kept := maps.Clone(l.teamServices(root))
	maps.Copy(kept, named)
	if maps.Equal(kept, l.serviceOf) {
		return
	}
	data, err := json.Marshal(kept)
	if err == nil {
		err = standinghome.WriteBeside(root, teamServicesFile, data)
	}
	if err != nil {
		l.logf("agents' states: the services of the teams here could not be kept: %v", err)
	}
	l.serviceOf = kept
}

// gone reports whether the service was told of an automation that is no longer
// here.
func (t *toldRuns) gone(now teamRuns) bool {
	for name := range t.automations {
		if !slices.ContainsFunc(now.automations, func(one saidAutomation) bool { return name == automationName{one.Team, one.Name} }) {
			return true
		}
	}
	return false
}

// leaves reports whether the service was told of a team that is told nothing
// any more: only a whole report takes that back.
func (t *toldRuns) leaves(now teamRuns) bool {
	for team := range t.reported {
		if _, told := now.reported[team]; !told {
			return true
		}
	}
	return false
}

// newRuns is what the service is to be told of now, whole being that the
// report holds all, and whether something had to be left for the next one.
// The automations are nil when nothing is to be said of them.
func (l *agentStateLoop) newRuns(to *toldRuns, now teamRuns, whole bool) (automations []saidAutomation, runs []saidRun, left bool) {
	due := func(again retryAt) bool { return !l.now().Before(again.at) }
	for _, one := range now.automations {
		name := automationName{one.Team, one.Name}
		if whole || to.automations[name] != wordsOf(one) && due(to.againAutomations[name]) {
			automations = append(automations, one)
		}
	}
	if whole && automations == nil {
		automations = []saidAutomation{}
	}
	spent := 0
	for _, one := range now.runs {
		if to.neverKnown[one.ID] {
			// Nobody would learn of it otherwise.
			other := "other"
			one.Agent, one.Failure = nil, &other
		}
		if to.runs[one.ID] == wordsOf(one) || !due(to.againRuns[one.ID]) {
			continue
		}
		// In the report, which is sent as a text, each quote is two bytes.
		size := len(wordsOf(one)) + strings.Count(wordsOf(one), `"`) + 1
		if len(runs) == runsMost || spent+size > runsBytes {
			return automations, runs, true
		}
		runs, spent = append(runs, one), spent+size
	}
	return automations, runs, false
}

// wordsOf is an entry as it is sent.
func wordsOf(entry any) string {
	data, _ := json.Marshal(entry)
	return string(data)
}

// took notes what the service took of automations and runs, and when it is
// told again of the others.
func (l *agentStateLoop) took(to *toldRuns, now teamRuns, whole bool, automations []saidAutomation, runs []saidRun, notTaken []notTakenState) {
	if whole && automations != nil {
		to.automations, to.whole = map[automationName]string{}, false
	}
	later := func(before retryAt) retryAt {
		wait := min(max(2*before.wait, agentStatesApart), machineActAskLatest)
		return retryAt{at: l.now().Add(wait), wait: wait}
	}
	refused, codes := map[automationName]bool{}, map[string]string{}
	for _, not := range notTaken {
		if not.Automation != nil {
			refused[*not.Automation] = true
		}
		if not.Run != "" {
			codes[not.Run] = not.Code
		}
	}
	for _, one := range automations {
		name := automationName{one.Team, one.Name}
		if refused[name] {
			delete(to.automations, name)
			to.againAutomations[name] = later(to.againAutomations[name])
			continue
		}
		delete(to.againAutomations, name)
		to.automations[name] = wordsOf(one)
	}
	for _, one := range runs {
		if code := codes[one.ID]; code == codeAgentUnknown && now.over[one.ID] && one.Agent != nil {
			to.neverKnown[one.ID] = true
			continue
		} else if code != "" && !(code == codeAgentUnknown && now.over[one.ID]) {
			to.againRuns[one.ID] = later(to.againRuns[one.ID])
			continue
		}
		// (A permanent agent's run that is over and not taken is not said again:
		// its grant ended too long ago.)
		delete(to.againRuns, one.ID)
		to.runs[one.ID] = wordsOf(one)
	}
	// What this machine no longer lists is forgotten here; the team keeps it.
	listed := map[string]bool{}
	for _, one := range now.runs {
		listed[one.ID] = true
	}
	maps.DeleteFunc(to.runs, func(id, _ string) bool { return !listed[id] })
	maps.DeleteFunc(to.againRuns, func(id string, _ retryAt) bool { return !listed[id] })
	maps.DeleteFunc(to.neverKnown, func(id string, _ bool) bool { return !listed[id] })
	named := map[automationName]bool{}
	for _, one := range now.automations {
		named[automationName{one.Team, one.Name}] = true
	}
	maps.DeleteFunc(to.againAutomations, func(name automationName, _ retryAt) bool { return !named[name] })
}

// runFiles are the files that the framework writes when the automations of the
// organisation in dir, or their runs, change.
func runFiles(dir string) []string {
	return []string{
		filepath.Join(dir, ".agents", "automations", "snapshot.json"),
		filepath.Join(dir, ".agents", "schedules", "state.json"),
		filepath.Join(dir, ".agents", "schedules", "triggers.json"),
	}
}
