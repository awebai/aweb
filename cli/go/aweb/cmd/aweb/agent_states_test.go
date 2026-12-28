package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

type sentReport struct {
	Machine struct {
		ID     string `json:"id"`
		DIDKey string `json:"did_key"`
		Domain string `json:"domain"`
	} `json:"machine"`
	ServiceURL string      `json:"service_url"`
	MadeAt     string      `json:"made_at"`
	Whole      bool        `json:"whole"`
	Agents     []saidState `json:"agents"`
	// nil when the report has no such list.
	Automations []saidAutomation `json:"automations"`
	Reported    map[string]bool  `json:"automations_reported"`
	text        string
	Runs        []saidRun `json:"runs"`
}

// statesDesk is a stand-in for the service, for what a real one does seldom:
// it refuses, fails, and forgets. TestTheTeamSeesWhatAnAgentOnThisComputerDoes
// has the real one.
type statesDesk struct {
	t       *testing.T
	server  *httptest.Server
	key     string
	reports []sentReport
	named   []string
	// refusesNames has it take no run's word of its computer.
	refusesNames bool
	// answer, when set, is written in place of the next answers.
	answer func(http.ResponseWriter)
}

func newStatesDesk(t *testing.T, machineKeyDID string) *statesDesk {
	d := &statesDesk{t: t, key: machineKeyDID}
	d.server = httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(d.server.Close)
	return d
}

func (d *statesDesk) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	if req.URL.Path == "/health" {
		// The client asks whether it is a service of ours.
		return
	}
	if req.URL.Path == runMachinePath {
		d.named = append(d.named, req.Method+" "+strings.Fields(req.Header.Get("Authorization"))[0]+" "+string(body))
		if d.refusesNames {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
		return
	}
	var signed struct{ Report, Signature string }
	var report sentReport
	if req.URL.Path != agentStatesPath || json.Unmarshal(body, &signed) != nil || json.Unmarshal([]byte(signed.Report), &report) != nil {
		d.t.Errorf("not a report: %s %s", req.URL.Path, body)
	}
	public, err := awid.ExtractPublicKey(d.key)
	if err != nil || report.Machine.DIDKey != d.key || !signedBy(public, "aweb.agent-states/1\n"+signed.Report, signed.Signature) {
		d.t.Errorf("the report is not the machine's: %v %s", err, signed.Report)
	}
	report.text = signed.Report
	d.reports = append(d.reports, report)
	if d.answer != nil {
		d.answer(w)
		return
	}
	_, _ = io.WriteString(w, `{"next_within":300,"send_whole":false,"not_taken":[]}`)
}

func signedBy(public ed25519.PublicKey, text, signature string) bool {
	raw, err := base64.RawStdEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(public, []byte(text), raw)
}

func deskRefuses(status int, code string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"detail":{"code":%q,"message":"refused"}}`, code)
	}
}

// statesWorld is an added machine whose framework lists what the test says,
// and whose clock the test sets.
type statesWorld struct {
	*actWorld
	ctx    context.Context
	desk   *statesDesk
	loop   *agentStateLoop
	clock  time.Time
	status []wake.AgentStatesStatus
	said   []string
	// private are the domains whose organisation wants nothing reported.
	private map[string]bool
	// quiet is that their file has the line of 0.1.11 alone, and away that it
	// cannot be read now.
	quiet, away bool
}

func newStatesWorld(t *testing.T) *statesWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	t.Setenv("HOME", canonicalDir(t))
	a := newActWorld(t, ctx)
	w := &statesWorld{actWorld: a, ctx: ctx, desk: newStatesDesk(t, a.machineKeyDID), clock: time.Now()}
	now, logf := func() time.Time { return w.clock }, func(format string, args ...any) { w.said = append(w.said, fmt.Sprintf(format, args...)) }
	w.loop = &agentStateLoop{
		home: func() (string, error) { return a.machine.Root, nil }, homes: func() []string { return nil }, resolver: a.acts.resolver,
		now: now, logf: logf, report: func(states []wake.AgentStatesStatus) { w.status = states },
		watch: agentWatch{framework: a.acts.framework, now: now, logf: logf},
		allows: func(_ context.Context, domain string, _ []string) reportsAllowed {
			if w.away {
				return reportsAllowed{unknown: true}
			}
			return reportsAllowed{agents: !w.private[domain], automations: !w.private[domain] && !w.quiet}
		},
	}
	if _, err := writeActService(a.machine.Root, "https://example.org", a.acts.directory, false); err != nil {
		t.Fatal(err)
	}
	return w
}

// agent is the home of an agent with a seat at the desk's service.
func (w *statesWorld) agent() (home, did string) {
	w.t.Helper()
	key := newKey(w.t)
	cert, err := awid.SignTeamCertificate(newKey(w.t), awid.TeamCertificateFields{Team: w.teamID, MemberDIDKey: didOf(key), Alias: "dev", IdentityScope: awid.IdentityModeLocal})
	if err != nil {
		w.t.Fatal(err)
	}
	root := memberHome(w.t, w.world.op.stack.RegistryURL, w.teamID, "dev", key, cert)
	bindHome(w.t, root, w.teamID, "dev", w.desk.server.URL)
	home = canonicalDir(w.t)
	if err := os.Rename(root, filepath.Join(home, standinghome.SeatDirName)); err != nil {
		w.t.Fatal(err)
	}
	return home, didOf(key)
}

// after lets time pass, and gives the reports that it brought.
func (w *statesWorld) after(d time.Duration) []sentReport {
	w.t.Helper()
	before := len(w.desk.reports)
	w.clock = w.clock.Add(d)
	w.loop.round(w.ctx)
	return w.desk.reports[before:]
}

func working(home string) map[string]any {
	return map[string]any{"home": home, "running": true, "activity": "working", "liveState": "working", "waitingOnYou": nil, "sessionEnd": nil}
}

func with(row map[string]any, change map[string]any) map[string]any {
	row = maps.Clone(row)
	maps.Copy(row, change)
	return row
}

func says(reports []sentReport) string {
	text, _ := json.Marshal(reports)
	said := []string{}
	for _, report := range reports {
		line := fmt.Sprint(report.Whole)
		for _, agent := range report.Agents {
			state := "null"
			if agent.State != nil {
				state = *agent.State
			}
			line += " " + state
		}
		said = append(said, line)
	}
	if len(said) == 0 && string(text) != "[]" && string(text) != "null" {
		return string(text)
	}
	return strings.Join(said, "; ")
}

func TestAComputerSaysWhatChangedAndThatItIsThere(t *testing.T) {
	w := newStatesWorld(t)
	home, did := w.agent()
	other, _ := w.agent()
	expect := func(what string, reports []sentReport, want string) {
		t.Helper()
		if got := says(reports); got != want {
			t.Fatalf("%s: reports %q, want %q; it logged %q", what, got, want, w.said)
		}
	}
	w.actWorld.status(working(home), map[string]any{"home": canonicalDir(t), "running": true})
	first := w.after(0)
	expect("at the start", first, "true working")
	if first[0].Machine.ID != w.machineID || first[0].Machine.Domain != w.person.Domain || first[0].ServiceURL != w.desk.server.URL || first[0].Agents[0].Agent != did {
		t.Fatalf("the report is %+v", first[0])
	}
	expect("with nothing new", w.after(time.Minute), "")
	w.actWorld.status(with(working(home), map[string]any{"activity": "idle"}))
	expect("one that left no file, after a minute", w.after(time.Minute), "false idle")
	expect("a sign of life", w.after(5*time.Minute), "false")
	w.actWorld.status(with(working(home), map[string]any{"activity": "idle"}), working(other))
	expect("a new agent", w.after(time.Minute), "false working")
	w.actWorld.status(working(other))
	expect("an agent that is gone", w.after(time.Minute), "true working")

	// What the framework cannot say is not said as if it knew.
	w.answer("status.json", "nonsense")
	expect("a framework that does not answer, at first", w.after(time.Minute+time.Second), "")
	expect("and for longer than its answer counts", w.after(time.Minute), "false null")
	if len(w.said) != 1 || !strings.Contains(w.said[0], "the framework could not be asked") {
		t.Fatalf("it logged %q", w.said)
	}
	w.actWorld.status(working(other))
	expect("once it answers", w.after(time.Minute), "false working")
}

// An organisation that wants nothing reported gets one last empty report, or
// none when it was never told anything; its permanent agents' runs do not even
// say where they are. Another organisation on the same machine is told as before.
func TestAnOrganisationThatWantsNoReports(t *testing.T) {
	w := newStatesWorld(t)
	domain, _, err := awid.ParseTeamID(w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := w.agent()
	w.teamID = "crew:elsewhere.example"
	other, otherDID := w.agent()
	w.teamID = "crew:" + domain
	run := w.permanentRun()

	w.private = map[string]bool{domain: true, "elsewhere.example": true}
	w.actWorld.status(working(home), working(other), working(run))
	for range 20 {
		if reports := w.after(5 * time.Minute); len(reports) != 0 || len(w.desk.named) != 0 {
			t.Fatalf("a private organisation's agents are told: %s, runs %q", says(reports), w.desk.named)
		}
	}
	w.private = nil
	if reports := w.after(5 * time.Minute); says(reports) != "true working working working" || len(w.desk.named) != 1 {
		t.Fatalf("once it wants them: %s, runs %q", says(reports), w.desk.named)
	}
	w.private = map[string]bool{domain: true}
	if reports := w.after(5 * time.Minute); says(reports) != "true working" || reports[0].Agents[0].Agent != otherDID {
		t.Fatalf("one of two organisations no more: %+v", reports)
	}
	w.private["elsewhere.example"] = true
	if reports := w.after(5 * time.Minute); says(reports) != "true" {
		t.Fatalf("the last one no more: %s", says(reports))
	}
	for range 20 {
		if reports := w.after(5 * time.Minute); len(reports) != 0 {
			t.Fatalf("after the last report: %s", says(reports))
		}
	}
	// A last report that nobody takes is tried for a day.
	w.private = nil
	w.after(5 * time.Minute)
	w.private = map[string]bool{domain: true, "elsewhere.example": true}
	w.desk.answer = deskRefuses(http.StatusBadGateway, "")
	tried := 0
	for range 24*12 + 2 {
		tried += len(w.after(5 * time.Minute))
	}
	if tried < 2 {
		t.Errorf("the last report was tried %d times", tried)
	}
	if reports := w.after(time.Hour); len(reports) != 0 {
		t.Errorf("after a day it still sends %s", says(reports))
	}
}

func TestAServiceThatDoesNotTakeAReport(t *testing.T) {
	w := newStatesWorld(t)
	home, _ := w.agent()
	w.actWorld.status(working(home))
	for _, refused := range []struct {
		status     int
		code, says string
	}{
		// None of its agents has connected yet: nothing for a person to do.
		{http.StatusNotFound, "machine_unknown", ""},
		{http.StatusNotFound, "", "older than this computer's aweb"},
		{http.StatusUnprocessableEntity, "clock_wrong", "this computer's clock is wrong"},
		{http.StatusBadGateway, "", "502"},
	} {
		w.desk.answer = deskRefuses(refused.status, refused.code)
		if refused.code == "" {
			w.desk.answer = func(rw http.ResponseWriter) { http.Error(rw, "Not Found", refused.status) }
		}
		if reports := w.after(5 * time.Minute); len(reports) != 1 || !reports[0].Whole {
			t.Fatalf("%+v: it sent %s", refused, says(reports))
		}
		if said := agentStatesLines(w.status); (refused.says == "") != !strings.Contains(said, "fails") || !strings.Contains(said, refused.says) {
			t.Errorf("%+v: a person reads %q", refused, said)
		}
	}
	// It does not press a service that fails.
	calls := 0
	for range 60 {
		calls += len(w.after(time.Second))
	}
	if calls > 4 {
		t.Errorf("it called a failing service %d times in a minute", calls)
	}
	// One agent that is not known there yet is said again soon, alone.
	w.desk.answer = func(rw http.ResponseWriter) {
		_, _ = fmt.Fprintf(rw, `{"next_within":300,"send_whole":false,"not_taken":[{"agent":%q,"code":"agent_not_found"}]}`, w.desk.reports[len(w.desk.reports)-1].Agents[0].Agent)
	}
	if reports := w.after(5 * time.Minute); says(reports) != "true working" {
		t.Fatalf("it sent %s", says(reports))
	}
	if said := agentStatesLines(w.status); strings.Contains(said, "fails") {
		t.Errorf("a person reads %q", said)
	}
	w.desk.answer = nil
	if reports := w.after(7 * time.Second); says(reports) != "false working" {
		t.Fatalf("an agent that was not known is said again as %q", says(reports))
	}
	// A service that has forgotten the machine is told all of it.
	w.desk.answer = func(rw http.ResponseWriter) {
		_, _ = io.WriteString(rw, `{"next_within":300,"send_whole":true,"not_taken":[]}`)
	}
	if reports := w.after(5 * time.Minute); says(reports) != "false" {
		t.Fatalf("a sign of life is %q", says(reports))
	}
	w.desk.answer = nil
	if reports := w.after(7 * time.Second); says(reports) != "true working" {
		t.Fatalf("asked for all it says %q", says(reports))
	}
}

const stateRunGrant = "6b1f0b8e-2f0e-4d0c-9c1e-0d5f3f1f2a10"

// permanentRun is the home of a permanent agent's run at the desk's service.
func (w *statesWorld) permanentRun() string {
	t := w.t
	t.Helper()
	home := canonicalDir(t)
	seat := filepath.Join(home, permanentGrantDir)
	if err := standinghome.WriteMarker(seat); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(seat, standinghome.GrantSigningKeyFile), newKey(t)); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.WriteGrantRegistry(seat, w.world.op.stack.RegistryURL, w.world.op.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveGrantHomeTo(filepath.Join(seat, standinghome.GrantFile), &awconfig.GrantHome{
		Version: awconfig.GrantHomeSchemaVersion, GrantID: stateRunGrant, TeamID: w.teamID, ExpiresAt: "never", AwebURL: w.desk.server.URL,
		Subject: awconfig.GrantSubject{DIDAW: w.person.Person.StableID, DIDKey: didOf(newKey(t)), Alias: "resident"}, Scopes: []string{"mail.read"},
	}); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestAPermanentAgentsRunSaysWhereItIsOnce(t *testing.T) {
	w := newStatesWorld(t)
	home := w.permanentRun()
	w.actWorld.status(working(home))
	// A service that does not take it is not pressed.
	w.desk.refusesNames = true
	for i := range 150 {
		writeFileMode(t, filepath.Join(home, "instance.json"), strings.Repeat(" ", i), 0o600)
		if reports := w.after(2 * time.Second); len(reports) != 0 {
			t.Fatalf("a run that is nowhere is reported: %s", says(reports))
		}
	}
	if calls := len(w.desk.named); calls < 2 || calls > 20 {
		t.Errorf("a service that refuses it is told %d times in 5 minutes", calls)
	}
	w.desk.refusesNames, w.desk.named = false, nil
	for range 2 {
		reports := w.after(5 * time.Minute)
		if len(reports) != 1 {
			t.Fatalf("it sent %s; it logged %q", says(reports), w.said)
		}
	}
	if agents := w.desk.reports[0].Agents; len(agents) != 1 || agents[0].Grant != stateRunGrant || agents[0].Agent != "" {
		t.Fatalf("the run is reported as %+v", agents)
	}
	if len(w.desk.named) != 1 || !strings.HasPrefix(w.desk.named[0], "PUT ") || !strings.Contains(w.desk.named[0], w.machineID) {
		t.Fatalf("the run named its computer %q", w.desk.named)
	}
}

// TestAChangeIsToldWithinSeconds, whenever it falls: in the pause that the
// service is left between two calls, and while the framework answers.
func TestAChangeIsToldWithinSeconds(t *testing.T) {
	told := func(w *statesWorld, late time.Duration, reports []sentReport, want string) {
		t.Helper()
		for ; len(reports) == 0 && late < 2*time.Minute; late += 2 * time.Second {
			reports = w.after(2 * time.Second)
		}
		if says(reports) != want || late > 10*time.Second {
			t.Errorf("%q is told after %s, want %q within 10 seconds", says(reports), late, want)
		}
	}
	w := newStatesWorld(t)
	home, _ := w.agent()
	record, stop := filepath.Join(home, "instance.json"), filepath.Join(home, ".oats-stop.json")
	writeFileMode(t, record, "{}", 0o600)
	w.actWorld.status(working(home))
	w.after(0)
	w.actWorld.status(with(working(home), map[string]any{"waitingOnYou": map[string]any{"producer": "claude"}}))
	writeFileMode(t, record, "{ }", 0o600)
	told(w, 5*time.Second, w.after(5*time.Second), "false needs-you")

	// The watch reads its clock before it asks, and once it has the answer.
	w.after(time.Minute)
	reads := 0
	w.loop.watch.now = func() time.Time {
		if reads++; reads == 2 {
			writeFileMode(t, stop, "{}", 0o600)
			w.actWorld.status(with(working(home), map[string]any{"running": false, "activity": nil, "liveState": "stopped"}))
		}
		return w.clock
	}
	writeFileMode(t, record, "{  }", 0o600)
	told(w, 0, w.after(8*time.Second), "false stopped")
}

// A framework that does not answer is asked once for each deployment, however
// many agents of it this service wakes.
func TestASilentFrameworkIsAskedOncePerDeployment(t *testing.T) {
	root := canonicalDir(t)
	writeFileMode(t, filepath.Join(root, "oats-local.yaml"), "", 0o600)
	asked := filepath.Join(canonicalDir(t), "asked")
	silent := filepath.Join(canonicalDir(t), "oats")
	writeFileMode(t, silent, "#!/bin/sh\necho \"$@\" >> '"+asked+"'\necho nonsense\n", 0o755)
	homes := []string{}
	for _, name := range []string{"a", "b", "c"} {
		home := filepath.Join(root, "agents", "dev", "instances", name)
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		homes = append(homes, home)
	}
	watch := agentWatch{framework: frameworktest.Write(t, silent), now: time.Now, logf: t.Logf}
	watch.look(t.Context(), "", homes)
	if data, err := os.ReadFile(asked); err != nil || strings.Count(string(data), "status") != 1 {
		t.Fatalf("the framework was asked: %v\n%s", err, data)
	}
}

func TestTheStateOfARowOfTheFramework(t *testing.T) {
	row := working("/home")
	for _, c := range []struct {
		change map[string]any
		want   string
	}{
		{nil, "working"},
		{map[string]any{"activity": "idle", "liveState": "idle"}, "idle"},
		// Codex: the framework's live state says idle where it cannot tell.
		{map[string]any{"activity": nil, "liveState": "idle"}, ""},
		{map[string]any{"waitingOnYou": map[string]any{"producer": "claude", "reason": "permission"}}, "needs-you"},
		{map[string]any{"cannotHearMail": map[string]any{"since": "2026-12-27T06:33:14.457Z", "message": "It cannot hear its mail: HTTP 503"}}, "needs-you"},
		{map[string]any{"running": false, "activity": nil, "liveState": "stopped", "sessionEnd": "lost"}, "lost"},
		{map[string]any{"running": false, "activity": nil, "liveState": "failed"}, "failed"},
		{map[string]any{"running": false, "activity": nil, "liveState": "stopped", "sessionEnd": "exited"}, "stopped"},
		{map[string]any{"running": nil, "activity": nil, "liveState": nil}, ""},
		{map[string]any{"launch": map[string]any{"hooks": map[string]any{"env": map[string]any{"AWEB_DELIVERY": map[string]any{"value": "x"}}}}}, "working"},
	} {
		data, _ := json.Marshal(with(row, c.change))
		var read agentRow
		if err := json.Unmarshal(data, &read); err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		if got := read.state(); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s reads %q, want %q", data, got, c.want)
		}
	}
}
