package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

// A machine tells the service of each team what its agents do
// (docs/agent-state.md): what changed, and at least as often as the service
// asks that it is there.

const (
	agentStatesPath   = "/v1/machines/agent-states"
	agentStatesPrefix = "aweb.agent-states/1\n"
	runMachinePath    = "/v1/agents/me/machine"
	// agentStatesApart is the least time between two calls to one service,
	// more than the 5 seconds that it insists on.
	agentStatesApart     = 6 * time.Second
	agentStatesCallLimit = 15 * time.Second
	agentStatesMost      = 1000
	agentStatesLeaveFor  = 24 * time.Hour
	codeClockWrong       = "clock_wrong"
	codeMachineUnknown   = "machine_unknown"
	codeMalformed        = "validation_error"
	codeReportTooLarge   = "report_too_large"
)

// stateSubject is whom a state is of: an agent by its key, or a permanent
// agent's run by its grant.
type stateSubject struct {
	Agent string `json:"agent,omitempty"`
	Grant string `json:"grant,omitempty"`
}

// saidState is one entry of a report; a nil State says that it is not known.
type saidState struct {
	stateSubject
	State *string `json:"state"`
}

type notTakenState struct {
	stateSubject
	Automation *automationName `json:"automation"`
	Run        string          `json:"run"`
	Code       string          `json:"code"`
}

type agentStatesAnswer struct {
	NextWithin int64           `json:"next_within"`
	SendWhole  bool            `json:"send_whole"`
	NotTaken   []notTakenState `json:"not_taken"`
	Takes      []string        `json:"takes"`
}

// toldService is what one service was told, and when it is called again.
type toldService struct {
	told map[stateSubject]string
	// again is when a state that the service did not take is said again: an
	// agent may be seen before it has connected.
	again map[stateSubject]retryAt
	whole bool
	runs  toldRuns
	// late says that a round had to leave the service alone until next, or
	// that one report could not hold all.
	late bool
	// leaving is since when none of this machine's agents is to be told there.
	leaving time.Time
	// next is the soonest next call, and by the latest: a sign of life.
	next, by time.Time
	failed   time.Duration
	status   wake.AgentStatesStatus
}

type retryAt struct {
	at   time.Time
	wait time.Duration
}

type unnamedRun struct {
	retryAt
	err error
}

// agentStateLoop tells the services, for as long as the wake service runs. It
// has its own goroutine: no message waits for it.
type agentStateLoop struct {
	// home is the machine's home root, and homes those of the agents that
	// this service wakes.
	home     func() (string, error)
	homes    func() []string
	resolver awid.TXTResolver
	now      func() time.Time
	logf     func(string, ...any)
	report   func([]wake.AgentStatesStatus)
	watch    agentWatch
	// allows is what the organisation of domain wants reported, given the
	// organisations' directories here (agentReports).
	allows func(ctx context.Context, domain string, directories []string) reportsAllowed

	services map[string]*toldService
	// named are the grants whose run has said that it is on this machine.
	named map[string]bool
	// unnamed are those whose service did not take it, and when it is said again.
	unnamed map[string]unnamedRun
	// unread is why an agent's seat could not be read, by its home.
	unread map[string]string
	// serviceOf is the service of each team that had an agent here (teamServicesFile).
	serviceOf map[string]string
	// takes is whether a service takes automations and runs, once it answered.
	takes map[string]bool
	said  []wake.AgentStatesStatus
}

func (l *agentStateLoop) run(ctx context.Context) {
	for {
		l.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(stateLookEvery):
		}
	}
}

// round looks at the agents and tells each service what it does not know.
func (l *agentStateLoop) round(ctx context.Context) {
	root, err := l.home()
	if err != nil {
		return
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err != nil {
		// It is no added machine, and has no ID to say anything with.
		return
	}
	directory := ""
	if record, err := readActService(root); err == nil && record != nil {
		directory = record.Directory
	}
	asked := l.watch.asked
	l.watch.takesRuns = l.asksForRuns(root)
	l.watch.look(ctx, directory, l.homes())
	if l.services == nil {
		l.services, l.named, l.unnamed, l.takes = map[string]*toldService{}, map[string]bool{}, map[string]unnamedRun{}, map[string]bool{}
	}
	if l.watch.asked.Equal(asked) && !l.due() {
		return
	}
	allows := l.allowed(ctx, directory)
	now := l.states(ctx, root, allows)
	runs, known := l.runs(root, allows)
	for _, service := range slices.Concat(slices.Collect(maps.Keys(now)), slices.Collect(maps.Keys(runs))) {
		if l.services[service] == nil && (len(now[service]) > 0 || l.mayTake(service)) {
			l.services[service] = &toldService{told: map[stateSubject]string{}, again: map[stateSubject]retryAt{}, whole: true, runs: newToldRuns()}
		}
	}
	for service, to := range l.services {
		of := runs[service]
		if of == nil {
			of = &teamRuns{}
		}
		reported, sure := l.reported(root, service, allows)
		of.reported = reported
		none := len(now[service]) == 0 && (len(of.automations) == 0 || !l.mayTake(service))
		if !none {
			to.leaving = time.Time{}
		} else if to.leaving.IsZero() {
			to.leaving = l.now()
		}
		// What is told of no longer is a thing to say, too.
		unsaid := l.takes[service] && !maps.Equal(to.runs.reported, of.reported)
		if none && (len(to.told) == 0 && len(to.runs.automations) == 0 && !unsaid || l.now().Sub(to.leaving) > agentStatesLeaveFor) {
			// It has no agent of this machine any more, or none that may be
			// told there, and knows it, or has not taken it for a day.
			delete(l.services, service)
			continue
		}
		l.tell(ctx, root, service, to, now[service], *of, known && sure)
	}
	l.say()
}

// due reports whether a service waits for a call that no new look brings.
func (l *agentStateLoop) due() bool {
	now := l.now()
	for _, to := range l.services {
		if !now.Before(to.next) && (to.failed != 0 || to.whole || to.late || !now.Before(to.by)) {
			return true
		}
		if now.Before(to.next) {
			continue
		}
		for _, again := range slices.Concat(slices.Collect(maps.Values(to.again)), slices.Collect(maps.Values(to.runs.againAutomations)), slices.Collect(maps.Values(to.runs.againRuns))) {
			if !now.Before(again.at) {
				return true
			}
		}
	}
	return false
}

// allowed says of a team what its organisation wants reported.
func (l *agentStateLoop) allowed(ctx context.Context, directory string) func(team string) reportsAllowed {
	directories := []string{}
	for _, dir := range append([]string{directory}, slices.Sorted(maps.Keys(l.watch.answers))...) {
		if of, in := organizationDirectoryOf(dir); dir != "" && in && !slices.Contains(directories, of) {
			directories = append(directories, of)
		}
	}
	return func(team string) reportsAllowed {
		domain, _, err := awid.ParseTeamID(team)
		if err != nil {
			return reportsAllowed{}
		}
		return l.allows(ctx, domain, directories)
	}
}

// states is the state of each agent of this machine by the service of its
// team, "" for one that is not known, of the teams that allows says.
func (l *agentStateLoop) states(ctx context.Context, root string, allows func(team string) reportsAllowed) map[string]map[stateSubject]string {
	found, unread, services := map[string]map[stateSubject]string{}, map[string]string{}, map[string]string{}
	for _, answer := range l.watch.answers {
		for _, row := range answer.rows {
			team, service, subject, err := l.seat(ctx, root, row.Home, allows)
			if err != nil {
				unread[row.Home] = err.Error()
				if l.unread[row.Home] != err.Error() {
					l.logf("agents' states: what the agent in %s does is told to nobody: %v", row.Home, err)
				}
			}
			if err != nil || service == "" {
				continue
			}
			services[team] = service
			state := row.state()
			if l.now().Sub(answer.at) > stateReadFor {
				state = ""
			}
			if found[service] == nil {
				found[service] = map[stateSubject]string{}
			}
			found[service][subject] = state
		}
	}
	l.unread = unread
	l.keepServices(root, services)
	return found
}

// seat is the team, its service and the name there of the agent whose home is
// agentHome; the service is "" for one that has no seat of aweb's, or whose
// team's organisation is not to be told, as allows says.
func (l *agentStateLoop) seat(ctx context.Context, root, agentHome string, allows func(team string) reportsAllowed) (team, service string, subject stateSubject, err error) {
	var home standinghome.Home
	for _, name := range []string{standinghome.SeatDirName, permanentGrantDir} {
		dir := filepath.Join(agentHome, name)
		if _, err := os.Lstat(dir); err != nil {
			continue
		}
		if home, err = standinghome.Resolve(agentHome, &dir); err != nil {
			return "", "", stateSubject{}, err
		}
		break
	}
	switch home.State {
	case "":
		return "", "", stateSubject{}, nil
	case standinghome.StateGrantSeat:
		seat, err := standinghome.LoadGrantSeat(home, "")
		if err != nil || seatOfPerson(seat) || !allows(seat.Service.Team).agents {
			return "", "", stateSubject{}, err
		}
		grant := strings.TrimSpace(seat.Grant.GrantID)
		if !l.named[grant] {
			before := l.unnamed[grant]
			if l.now().Before(before.at) {
				return "", "", stateSubject{}, before.err
			}
			if err := l.nameMachine(ctx, root, seat, grant); err != nil {
				wait := machineActBackoff(before.wait, machineActRetryFirst)
				err = fmt.Errorf("its run could not say which computer it is on: %w", err)
				l.unnamed[grant] = unnamedRun{retryAt{l.now().Add(machineActRetryWait(wait, rand.Float64())), wait}, err}
				return "", "", stateSubject{}, err
			}
			delete(l.unnamed, grant)
			l.named[grant] = true
		}
		return seat.Service.Team, seat.Service.Base, stateSubject{Grant: grant}, nil
	}
	record, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, standinghome.IdentityFile))
	if err != nil {
		return "", "", stateSubject{}, err
	}
	binding, err := standinghome.LoadService(home, "")
	if err != nil {
		return "", "", stateSubject{}, err
	}
	if !allows(binding.Team).agents {
		return "", "", stateSubject{}, nil
	}
	return binding.Team, binding.Base, stateSubject{Agent: record.DID}, nil
}

// nameMachine has a permanent agent's run say, under its own grant, that it is
// on this machine.
func (l *agentStateLoop) nameMachine(ctx context.Context, root string, seat standinghome.GrantSeat, grant string) error {
	machine, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, standinghome.IdentityFile))
	if err != nil {
		return err
	}
	client, err := awid.NewWithGrant(seat.Service.Base, seat.SessionKey, grant)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, agentStatesCallLimit)
	defer cancel()
	return client.Put(ctx, runMachinePath, map[string]string{"machine": machine.StableID}, nil)
}

// tell calls the service when something is new to it, or a sign of life is due.
// known is whether runs is all that there is of them.
func (l *agentStateLoop) tell(ctx context.Context, root, service string, to *toldService, states map[stateSubject]string, runs teamRuns, known bool) {
	now := l.now()
	if to.late = now.Before(to.next); to.late {
		return
	}
	for subject := range to.told {
		if _, here := states[subject]; !here {
			to.whole = true
		}
	}
	takes := l.takes[service] && known && !to.runs.leftOut(runs, now)
	if takes && (to.runs.whole || to.runs.gone(runs) || to.runs.leaves(runs)) {
		to.whole = true
	}
	var entries []saidState
	for subject, state := range states {
		told, said := to.told[subject]
		again, refused := to.again[subject]
		if to.whole || (said && told != state) || (!said && (!refused || !now.Before(again.at))) {
			entry := saidState{stateSubject: subject}
			if state != "" {
				entry.State = &state
			}
			entries = append(entries, entry)
		}
	}
	// What one report cannot hold goes with the next, and is then no whole.
	whole := to.whole && len(entries) <= agentStatesMost
	var automations []saidAutomation
	var started []saidRun
	var reported map[string]bool
	left := false
	if takes {
		automations, started, left = l.newRuns(&to.runs, runs, whole)
		if whole || !maps.Equal(to.runs.reported, runs.reported) {
			reported = runs.reported
		}
	}
	if len(entries) == 0 && !to.whole && len(automations) == 0 && len(started) == 0 && reported == nil && now.Before(to.by) {
		return
	}
	slices.SortFunc(entries, func(a, b saidState) int {
		return cmp.Or(strings.Compare(a.Agent, b.Agent), strings.Compare(a.Grant, b.Grant))
	})
	entries = entries[:min(len(entries), agentStatesMost)]
	answer, err := l.send(ctx, root, service, whole, entries, automations, started, reported)
	now = l.now()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if code := awid.RefusalCode(err); (automations != nil || len(started) > 0 || reported != nil) && (code == codeMalformed || code == codeReportTooLarge) {
			// The next report goes without them, as soon as the service takes one.
			to.runs.held, to.runs.refused = now.Add(runsHeldFor), runs.words()
			to.next, to.late = now.Add(agentStatesApart), true
			l.failed(service, to, "it refused what this computer says of its automations and their runs ("+code+"). What the agents do is told without that")
			return
		}
		to.failed = machineActBackoff(to.failed, machineActRetryFirst)
		to.next = now.Add(machineActRetryWait(to.failed, rand.Float64()))
		message := err.Error()
		var refused *awid.APIError
		switch code := awid.RefusalCode(err); {
		case code == codeMachineUnknown:
			// None of its agents has connected there yet.
			message = ""
		case code == codeClockWrong:
			message = "this computer's clock is wrong. Set it; until then nobody on another computer sees what its agents do"
		case code == "" && errors.As(err, &refused) && refused.StatusCode == http.StatusNotFound:
			message = "this service does not take it yet: it is older than this computer's aweb"
		}
		l.failed(service, to, message)
		return
	}
	if whole {
		to.told = map[stateSubject]string{}
	}
	to.failed, to.whole = 0, answer.SendWhole
	if !to.runs.leftOut(runs, now) {
		to.status.LastError, to.status.LastErrorAt = "", time.Time{}
	}
	l.takes[service] = slices.Contains(answer.Takes, takesRuns)
	if takes {
		// Else runs is not what is there, and nothing told is forgotten for it.
		l.took(&to.runs, runs, whole, automations, started, answer.NotTaken)
	}
	if reported != nil {
		to.runs.reported = reported
	}
	to.late = left
	refused := map[stateSubject]bool{}
	for _, not := range answer.NotTaken {
		if not.stateSubject == (stateSubject{}) {
			continue
		}
		refused[not.stateSubject] = true
		wait := min(max(2*to.again[not.stateSubject].wait, agentStatesApart), machineActAskLatest)
		to.again[not.stateSubject] = retryAt{at: now.Add(wait), wait: wait}
		delete(to.told, not.stateSubject)
	}
	for _, entry := range entries {
		if refused[entry.stateSubject] {
			continue
		}
		delete(to.again, entry.stateSubject)
		to.told[entry.stateSubject] = ""
		if entry.State != nil {
			to.told[entry.stateSubject] = *entry.State
		}
	}
	for subject := range to.again {
		if _, here := states[subject]; !here {
			delete(to.again, subject)
		}
	}
	to.next = now.Add(agentStatesApart)
	// A little before the service's time, and not all machines together.
	within := time.Duration(min(max(answer.NextWithin, 30), 3600)) * time.Second
	to.by = now.Add(within - time.Duration(rand.Float64()*float64(within)/5))
}

// failed notes why the service was not told, and since when.
func (l *agentStateLoop) failed(service string, to *toldService, message string) {
	if message != to.status.LastError {
		to.status.LastErrorAt = l.now().UTC()
		if message != "" {
			l.logf("agents' states: %s: %s", service, message)
		}
	}
	to.status.LastError = message
}

// send signs one report as the machine and gives it to the service.
func (l *agentStateLoop) send(ctx context.Context, root, service string, whole bool, entries []saidState, automations []saidAutomation, runs []saidRun, reported map[string]bool) (answer agentStatesAnswer, err error) {
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return answer, err
	}
	self, err := loadStandingIdentity(home, l.resolver)
	if err != nil {
		return answer, err
	}
	domain, err := chainDomain(self.chain)
	if err != nil {
		return answer, err
	}
	content := map[string]any{
		"machine":     map[string]string{"id": self.id, "did_key": self.record.DID, "domain": domain},
		"service_url": service,
		"made_at":     l.now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"whole":       whole,
		"agents":      append([]saidState{}, entries...),
	}
	// (An older service refuses a report with a list that it does not know.)
	if automations != nil {
		content["automations"] = automations
	}
	if runs != nil {
		content["runs"] = runs
	}
	if reported != nil {
		content["automations_reported"] = reported
	}
	report, err := json.Marshal(content)
	if err != nil {
		return answer, err
	}
	body, err := json.Marshal(map[string]string{
		"report": string(report), "signature": signaturewire.SignStd(self.key, append([]byte(agentStatesPrefix), report...)),
	})
	if err != nil {
		return answer, err
	}
	err = postToServiceWithin(ctx, agentStatesCallLimit, "agents' states", service, agentStatesPath, body, &answer)
	return answer, err
}

// chainDomain is the domain that an installed chain's own certificate names.
func chainDomain(chain map[string]any) (string, error) {
	certificates, _ := chain["certificates"].([]any)
	if len(certificates) > 0 {
		signed, _ := certificates[len(certificates)-1].(map[string]any)
		certificate, _ := signed["certificate"].(map[string]any)
		if domain, _ := certificate["domain"].(string); domain != "" {
			return domain, nil
		}
	}
	return "", errors.New("this machine's ID chain names no domain")
}

func (l *agentStateLoop) say() {
	if l.report == nil {
		return
	}
	states := []wake.AgentStatesStatus{}
	for service, to := range l.services {
		status := to.status
		status.Service = service
		states = append(states, status)
	}
	slices.SortFunc(states, func(a, b wake.AgentStatesStatus) int { return strings.Compare(a.Service, b.Service) })
	if !slices.Equal(states, l.said) {
		l.said = states
		l.report(states)
	}
}

// agentStatesLines is, for a person, which services are told what this
// computer's agents do, and what failed.
func agentStatesLines(states []wake.AgentStatesStatus) string {
	text := ""
	for _, state := range states {
		text += "It tells " + state.Service + " what this computer's agents do, for their teams.\n"
		if state.LastError != "" {
			text += "That fails since " + state.LastErrorAt.Format(time.RFC3339) + ": " + state.LastError + "\n"
		}
	}
	return text
}
