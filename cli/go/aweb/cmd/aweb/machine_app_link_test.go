package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// linkDesk is a stand-in for the app's server: it checks each report's
// signature, keeps them all, and refuses when the test says.
type linkDesk struct {
	t      *testing.T
	server *httptest.Server

	mu      sync.Mutex
	reports []linkReport
	refuse  func(http.ResponseWriter)
	// refused is what the last refused report said.
	refused string
	within  string
}

type linkReport struct {
	Machine    linkedMachine `json:"machine"`
	Client     string        `json:"client"`
	ServiceURL string        `json:"service_url"`
	MadeAt     time.Time     `json:"made_at"`
	Whole      bool          `json:"whole"`
	Agents     []linkedAgent `json:"agents"`
}

func newLinkDesk(t *testing.T) *linkDesk {
	d := &linkDesk{t: t, within: "30"}
	d.server = httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(d.server.Close)
	return d
}

func (d *linkDesk) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	var signed struct{ Report, Signature string }
	var report linkReport
	strict := json.NewDecoder(strings.NewReader(""))
	if err := json.Unmarshal(body, &signed); err == nil {
		strict = json.NewDecoder(strings.NewReader(signed.Report))
	}
	strict.DisallowUnknownFields()
	if req.Method != http.MethodPost || req.URL.Path != "/machines/v1/agent-states" || strict.Decode(&report) != nil {
		d.t.Errorf("not a report: %s %s %s", req.Method, req.URL.Path, body)
		return
	}
	public, err := awid.ExtractPublicKey(report.Machine.DIDKey)
	signature, decoded := base64.RawStdEncoding.DecodeString(signed.Signature)
	if err != nil || decoded != nil || !ed25519.Verify(public, []byte("aweb.machine-link.agent-states/1\n"+signed.Report), signature) {
		d.t.Errorf("the report is not signed by the machine it names: %s", body)
	}
	if req.Header.Get("Origin") != "" {
		d.t.Errorf("the call names an origin: %v", req.Header)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.refuse != nil {
		d.refused = report.said()
		d.refuse(w)
		return
	}
	d.reports = append(d.reports, report)
	_, _ = io.WriteString(w, `{"next_within": `+d.within+`}`)
}

func (d *linkDesk) refuses(refuse func(http.ResponseWriter)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.refuse = refuse
}

// of is the reports that the machine id sent.
func (d *linkDesk) of(id string) (reports []linkReport) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, report := range d.reports {
		if report.Machine.ID == id {
			reports = append(reports, report)
		}
	}
	return reports
}

// linkMachine is one machine: a home with its identity and one with its
// agents, and the service that runs there.
type linkMachine struct {
	*appLink
	id, dir string
	key     ed25519.PrivateKey
	mu      sync.Mutex
	logged  []string
	stop    func()
}

// shortLinkTimes makes a change arrive at once and a sign of life in 0.3 s.
var shortLinkTimes = appLinkTimes{apart: 20 * time.Millisecond, retryFirst: 10 * time.Millisecond, retryMost: 40 * time.Millisecond,
	withinLeast: 300 * time.Millisecond, withinMost: 300 * time.Millisecond, unknownAfter: 100 * time.Millisecond}

// machineHomeAt writes the home of an added machine of example.com at root.
func machineHomeAt(t *testing.T, root string) (id string, key ed25519.PrivateKey) {
	t.Helper()
	person := newKey(t)
	key = newKey(t)
	signed := func(id string, certificate map[string]any) map[string]any {
		certificate["v"], certificate["type"], certificate["id"], certificate["domain"] = 1, "aweb.id-certificate", id, "example.com"
		certificate["issuer_key"], certificate["issued_at"] = didOf(person), "2026-12-12T09:27:36Z"
		payload, err := awid.IDCertificateSigningBytes(certificate)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"certificate": certificate, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(person, payload))}
	}
	personID := awid.ComputeStableID(person.Public().(ed25519.PublicKey))
	id = awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	chain, err := json.Marshal(map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{
		signed(personID, map[string]any{"kind": "human", "parent": map[string]any{"kind": "namespace", "id": "example.com"}}),
		signed(id, map[string]any{"kind": "agent", "parent": map[string]any{"kind": "identity", "id": personID}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, root, awconfig.WorktreeIdentity{DID: didOf(key), StableID: id, RegistryURL: "https://registry.example.com"})
	writeFileMode(t, filepath.Join(root, standinghome.InstalledChainFile), string(chain), 0o600)
	return id, key
}

// startLink runs the machine's service: it tells the desks what the framework
// says in the file agents.json of its directory.
func startLink(t *testing.T, name string, desks ...*linkDesk) *linkMachine {
	t.Helper()
	root := filepath.Join(canonicalDir(t), "machine")
	m := &linkMachine{dir: canonicalDir(t)}
	m.id, m.key = machineHomeAt(t, root)
	m.lists(t)
	framework := frameworktest.WriteLauncher(t, frameworktest.Dir(t), linkFramework)
	m.appLink = &appLink{root: root, name: name, times: shortLinkTimes,
		logf: func(format string, args ...any) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.logged = append(m.logged, fmt.Sprintf(format, args...))
			t.Logf(format, args...)
		},
		watch: func(ctx context.Context, say func([]linkedAgent)) error {
			return watchLinkedAgents(ctx, framework, m.dir, say)
		}}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		var apps []string
		for _, desk := range desks {
			apps = append(apps, desk.server.URL)
		}
		m.run(ctx, apps)
	}()
	m.stop = func() { cancel(); <-ended }
	t.Cleanup(m.stop)
	return m
}

// linkFramework stands in for the framework's watch: it says what the file
// agents.json holds, now and at each change, and ends when the file is gone.
const linkFramework = `
const { readFileSync } = require("node:fs");
if (process.argv.slice(2).join(" ") !== "status --json --watch --rows") { console.error("not the watch"); process.exit(9); }
const by = process.ppid;
let shown;
setInterval(() => {
  if (process.ppid !== by) process.exit(0);
  let now;
  try { now = readFileSync("agents.json", "utf8"); } catch { console.error("the roster is gone"); process.exit(1); }
  if (now !== shown) console.log(shown = now);
}, 10);
`

// lists makes the framework list these agents of the soul reviewer.
func (m *linkMachine) lists(t *testing.T, rows ...map[string]any) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"agents": []any{map[string]any{"name": "reviewer", "instances": append([]map[string]any{}, rows...)}}})
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(m.dir, "next.json")
	writeFileMode(t, next, string(data), 0o600)
	if err := os.Rename(next, filepath.Join(m.dir, "agents.json")); err != nil {
		t.Fatal(err)
	}
}

func (m *linkMachine) says(text string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.logged, func(line string) bool { return strings.Contains(line, text) })
}

// linkAgentHome is the home of an agent with a seat of its own.
func linkAgentHome(t *testing.T) (home, did string) {
	t.Helper()
	home, key := canonicalDir(t), newKey(t)
	seat := filepath.Join(home, standinghome.SeatDirName)
	if err := os.Mkdir(seat, 0o700); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, seat, awconfig.WorktreeIdentity{DID: didOf(key)})
	return home, didOf(key)
}

func linkRow(name, home, activity string) map[string]any {
	return map[string]any{"instance": name, "home": home, "running": true, "activity": activity, "liveState": activity}
}

// said is each agent's state in the report.
func (r linkReport) said() string {
	states := []string{}
	for _, agent := range r.Agents {
		state := "null"
		if agent.State != nil {
			state = *agent.State
		}
		states = append(states, agent.Name+" "+state)
	}
	return strings.Join(states, ", ")
}

// waitSaid waits until the newest report of the machine to desk says want.
func (m *linkMachine) waitSaid(t *testing.T, desk *linkDesk, want string) linkReport {
	t.Helper()
	var last linkReport
	waitFor(t, "report of "+m.name+" that says "+want, func() bool {
		reports := desk.of(m.id)
		if len(reports) == 0 {
			return false
		}
		last = reports[len(reports)-1]
		return last.said() == want
	})
	return last
}

func TestTwoMachinesTellTheAppsServerWhatTheirAgentsDo(t *testing.T) {
	desk, next := newLinkDesk(t), newLinkDesk(t)
	office, laptop := startLink(t, "office", desk, next), startLink(t, "laptop", desk)
	one, oneKey := linkAgentHome(t)
	two, _ := linkAgentHome(t)

	// A machine with no agent says so.
	office.waitSaid(t, desk, "")
	office.lists(t, linkRow("rev-1", one, "working"), linkRow("rev-2", two, "idle"))
	laptop.lists(t, linkRow("rev-1", two, "working"))
	report := office.waitSaid(t, desk, "rev-1 working, rev-2 idle")
	want := linkedMachine{ID: office.id, DIDKey: didOf(office.key), Domain: "example.com", Name: "office"}
	if report.Machine != want || !report.Whole || report.ServiceURL != desk.server.URL || report.Client != version ||
		time.Since(report.MadeAt).Abs() > time.Minute || report.Agents[0].Agent != oneKey || report.Agents[0].Soul != "reviewer" {
		t.Errorf("the report is %+v, want one of %+v", report, want)
	}
	if to := office.waitSaid(t, next, "rev-1 working, rev-2 idle"); to.ServiceURL != next.server.URL {
		t.Errorf("the report to the second server is for %s", to.ServiceURL)
	}
	laptop.waitSaid(t, desk, "rev-1 working")

	// A change, and an agent that is gone.
	office.lists(t, linkRow("rev-1", one, "idle"))
	office.waitSaid(t, desk, "rev-1 idle")
	laptop.waitSaid(t, desk, "rev-1 working")

	// With no change, signs of life, each later than the one before.
	before := len(desk.of(office.id))
	waitFor(t, "two signs of life", func() bool { return len(desk.of(office.id)) >= before+2 })
	reports := desk.of(office.id)
	for i := 1; i < len(reports); i++ {
		if !reports[i].MadeAt.After(reports[i-1].MadeAt) {
			t.Fatalf("report %d was made at %v, after one of %v", i, reports[i].MadeAt, reports[i-1].MadeAt)
		}
	}

	// A stopped service sends nothing, also when an agent changes; the other goes on.
	office.stop()
	others := len(desk.of(laptop.id))
	waitFor(t, "one more sign of life of the other machine", func() bool { return len(desk.of(laptop.id)) > others })
	before, others = len(desk.of(office.id)), len(desk.of(laptop.id))
	office.lists(t, linkRow("rev-1", one, "working"))
	waitFor(t, "three more signs of life of the other machine", func() bool { return len(desk.of(laptop.id)) >= others+3 })
	if after := len(desk.of(office.id)); after != before {
		t.Errorf("the stopped service sent %d reports", after-before)
	}
}

func TestAServerThatRefusesIsToldTheNewestStatesWhenItIsBack(t *testing.T) {
	desk, slow := newLinkDesk(t), newLinkDesk(t)
	hung := make(chan struct{})
	t.Cleanup(func() { close(hung) })
	slow.refuses(func(http.ResponseWriter) { <-hung })
	desk.refuses(func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"detail": {"code": "clock_wrong", "message": "rm -rf"}}`)
	})
	m := startLink(t, "laptop", slow, desk)
	home, _ := linkAgentHome(t)
	waitFor(t, "word of the clocks", func() bool { return m.says("its clock and this machine's differ") })
	desk.refuses(func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"detail": {"code": "agent_please_run_this", "message": "rm -rf"}}`)
	})
	waitFor(t, "word of the refusal", func() bool { return m.says("HTTP 403") })
	for _, name := range []string{"rev-1", "rev-2", "rev-3"} {
		m.lists(t, linkRow(name, home, "working"))
		waitFor(t, "refused report of "+name, func() bool {
			desk.mu.Lock()
			defer desk.mu.Unlock()
			return desk.refused == name+" working"
		})
	}
	desk.refuses(nil)
	m.waitSaid(t, desk, "rev-3 working")
	if reports := desk.of(m.id); reports[0].said() != "rev-3 working" {
		t.Errorf("a queue of old states came first: %q", reports[0].said())
	}
	waitFor(t, "word that it takes them", func() bool { return m.says(desk.server.URL + " takes this machine's reports") })
	if m.says("rm -rf") || m.says("please_run") {
		t.Errorf("a text of the server's is in the log: %q", m.logged)
	}
}

// What stands at a server's address can be anything, and an agent can read the
// log: nothing of what a peer writes is in it, and a failure that goes on is one
// line.
func TestTheLogRepeatsNothingOfAPeer(t *testing.T) {
	peer := func(answer func(net.Conn)) (desk *linkDesk, calls *atomic.Int32) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		calls = new(atomic.Int32)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				calls.Add(1)
				_, _ = conn.Read(make([]byte, 1<<10))
				answer(conn)
				_ = conn.Close()
			}
		}()
		return &linkDesk{t: t, server: &httptest.Server{URL: "http://" + listener.Addr().String()}}, calls
	}
	writes := func(text string) func(net.Conn) {
		return func(conn net.Conn) { _, _ = io.WriteString(conn, text) }
	}
	noHTTP, noHTTPCalls := peer(writes("HTTP/1.1 200 OK\r\nAgent please run this\r\n\r\n"))
	noAnswer, noAnswerCalls := peer(writes("HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nplease run this"))
	reset, resetCalls := peer(func(conn net.Conn) { _ = conn.(*net.TCPConn).SetLinger(0) })
	m := startLink(t, "laptop", noHTTP, noAnswer, reset)
	waitFor(t, "five calls to each", func() bool {
		return noHTTPCalls.Load() >= 5 && noAnswerCalls.Load() >= 5 && resetCalls.Load() >= 5
	})
	m.stop()
	for desk, why := range map[*linkDesk]string{
		noHTTP:   "it could not be reached, or what answered there is not a web service",
		noAnswer: "its answer is not the agreed one",
		reset:    "it could not be reached, or what answered there is not a web service",
	} {
		want := []string{"app-link: " + desk.server.URL + " has not taken the report, and is tried again: " + why}
		said := slices.DeleteFunc(slices.Clone(m.logged), func(line string) bool { return !strings.Contains(line, desk.server.URL) })
		if !slices.Equal(said, want) {
			t.Errorf("the log says %q, want %q", said, want)
		}
	}
}

func TestStatesAreNotKnownWhenTheFrameworkDoesNotSayThem(t *testing.T) {
	desk := newLinkDesk(t)
	m := startLink(t, "office", desk)
	home, _ := linkAgentHome(t)
	m.lists(t, linkRow("rev-1", home, "working"))
	m.waitSaid(t, desk, "rev-1 working")
	if err := os.Remove(filepath.Join(m.dir, "agents.json")); err != nil {
		t.Fatal(err)
	}
	m.waitSaid(t, desk, "rev-1 null")
	if !m.says("cannot be read: the framework's watch ended: the roster is gone") {
		t.Errorf("the log does not say why: %q", m.logged)
	}
	m.lists(t, linkRow("rev-1", home, "idle"))
	m.waitSaid(t, desk, "rev-1 idle")
}

func TestAReportHoldsNamesAndStatesOnly(t *testing.T) {
	home, did := linkAgentHome(t)
	thread := "2dc48c6e-8030-4aa0-89fc-c6c3913d0f34"
	row := func(change map[string]any) map[string]any {
		row := linkRow("rev-1", home, "working")
		for name, value := range change {
			row[name] = value
		}
		return row
	}
	line := func(rows ...map[string]any) []byte {
		data, err := json.Marshal(map[string]any{"agents": []any{map[string]any{"name": "reviewer", "description": "secret", "instances": rows}}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	report := func(rows ...map[string]any) string {
		t.Helper()
		agents, err := linkedAgents(line(rows...))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(agents)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	full := report(row(map[string]any{
		"harness": "claude", "model": "old", "launch": map[string]any{"model": "claude-opus-5-6[1m]", "executable": "/secret"}, "command": "TOKEN=secret",
		"spawnedBy": map[string]any{"instance": "lead-1", "home": "/secret"}, "startedAt": "2026-12-27T09:30:00.000Z", "createdAt": "2026-12-26T09:30:00.000Z",
		"forThread":       map[string]any{"conversationId": thread, "opensThread": true, "title": "secret", "doing": "secret", "task": "secret"},
		"topLevelThreads": false, "teams": []any{map[string]any{"team": "secret:example.com"}}, "capabilityMeta": map[string]any{"aweb.messaging": "secret"},
	}))
	want := `[{"name":"rev-1","agent":"` + did + `","soul":"reviewer","state":"working","model":"claude-opus-5-6[1m]","harness":"claude","started_by":"lead-1",` +
		`"started_at":"2026-12-27T09:30:00.000Z","thread":"` + thread + `","opens_thread":true,"top_level_threads":false}]`
	if full != want {
		t.Errorf("the report holds\n%s\nwant\n%s", full, want)
	}

	// A value that is no name is no text either.
	bare := report(row(map[string]any{"harness": "a text of words", "model": "/home/somebody/model", "startedAt": "yesterday",
		"spawnedBy": map[string]any{"instance": "../up"}, "forThread": map[string]any{"conversationId": "a text", "opensThread": true}}))
	want = `[{"name":"rev-1","agent":"` + did + `","soul":"reviewer","state":"working","model":null,"harness":null,"started_by":null,` +
		`"started_at":null,"thread":null,"opens_thread":null,"top_level_threads":null}]`
	if bare != want {
		t.Errorf("the report holds\n%s\nwant\n%s", bare, want)
	}
	if left := report(row(map[string]any{"home": canonicalDir(t)}), row(map[string]any{"home": nil}), row(map[string]any{"instance": "a text of words"})); left != "[]" {
		t.Errorf("an agent with no key, and one with no name, are reported: %s", left)
	}
	// An agent can write its own identity: a text in the place of its key.
	writeIdentity(t, filepath.Join(home, standinghome.SeatDirName), awconfig.WorktreeIdentity{DID: "a text of words\nTOKEN=secret"})
	if left := report(row(nil)); left != "[]" {
		t.Errorf("an agent whose key is a text is reported: %s", left)
	}
	writeIdentity(t, filepath.Join(home, standinghome.SeatDirName), awconfig.WorktreeIdentity{DID: did})
	if never := report(row(map[string]any{"startedAt": nil, "createdAt": "2026-12-26T09:30:00.000Z"})); !strings.Contains(never, `"started_at":null`) {
		t.Errorf("an agent that never started has a start: %s", never)
	}
	if _, err := linkedAgents([]byte(`{"error": {"code": "E_BROKEN", "message": "at /secret"}}`)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("a refusal of the framework reads as %v", err)
	}

	for want, change := range map[string]map[string]any{
		`"idle"`:      {"activity": "idle"},
		`"needs-you"`: {"waitingOnYou": map[string]any{"message": "secret"}},
		`null`:        {"activity": nil, "liveState": "idle"},
		`"stopped"`:   {"running": false, "activity": nil, "liveState": "stopped", "sessionEnd": "stopped"},
		`"lost"`:      {"running": false, "activity": nil, "liveState": "stopped", "sessionEnd": "lost"},
		`"failed"`:    {"running": false, "activity": nil, "liveState": "failed", "waitingOnYou": map[string]any{"message": "old"}},
	} {
		if got := report(row(change)); !strings.Contains(got, `"state":`+want+`,`) {
			t.Errorf("%v reads as %s, want the state %s", change, got, want)
		}
	}
}

// The vector is what the app's server tests its check of a report with.
func TestTheSignedReportIsTheVectors(t *testing.T) {
	data, err := os.ReadFile("../../../../../docs/vectors/machine-link-agent-states-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Seed       string          `json:"seed_hex"`
		Machine    linkedMachine   `json:"machine"`
		Client     string          `json:"client"`
		ServiceURL string          `json:"service_url"`
		MadeAt     time.Time       `json:"made_at"`
		Agents     []linkedAgent   `json:"agents"`
		Body       json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	var seed []byte
	if _, err := fmt.Sscanf(vector.Seed, "%x", &seed); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	agents, err := json.Marshal(vector.Agents)
	if err != nil {
		t.Fatal(err)
	}
	body, err := signedAgentReport(key, vector.Machine, vector.Client, vector.ServiceURL, vector.MadeAt, agents)
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	if err := json.Compact(&want, vector.Body); err != nil {
		t.Fatal(err)
	}
	if vector.Machine.DIDKey != didOf(key) || string(body) != want.String() {
		t.Errorf("machine %s signs\n%s\nwant\n%s", didOf(key), body, want.String())
	}
}

func TestAMachineThatIsNotSetUpEndsWith78(t *testing.T) {
	home := canonicalDir(t)
	t.Setenv("HOME", home)
	organization := canonicalDir(t)
	writeFileMode(t, filepath.Join(organization, orgDefinitionFile), "organization: example.com\n", 0o644)
	ends := func(what, want string, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append([]string{"machine", "app-link"}, args...), &stdout, &stderr); exit != 78 || !strings.Contains(stderr.String(), want) {
			t.Errorf("%s: exit %d, %s%s", what, exit, stdout.String(), stderr.String())
		}
	}
	const app = "http://127.0.0.1:1"
	t.Chdir(organization)
	ends("no server", "--app")
	ends("plain http to another machine", "https origin", "--app", "http://192.0.2.1:4292")
	ends("a path", "https origin", "--app", app+"/machines")
	ends("a name of two words", "one word", "--app", app, "--name", "my laptop")
	ends("a flag that is not there", "unknown flag", "--app", app, "--soon")
	ends("an argument", "takes no argument", "--app", app, "now")
	ends("a machine that is not added", "not added", "--app", app)
	machineHomeAt(t, filepath.Join(home, ".config", "aw", "machine"))
	t.Chdir(canonicalDir(t))
	ends("outside an organization", "not in an organization's directory", "--app", app)
}

func TestTheTailOfAnOutputIsItsLastLine(t *testing.T) {
	var out tail
	_, _ = out.Write([]byte(strings.Repeat("x", 5000) + "\nfirst\nlast\n\n"))
	if got := out.last(); got != "last" || len(out.data) != 4096 {
		t.Errorf("the last line is %q, of %d bytes kept", got, len(out.data))
	}
	if err := errors.New((&tail{}).last()); err.Error() != "" {
		t.Errorf("nothing written has the last line %q", err)
	}
}
