//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// coordinatorsOrg is an organisation's folder with a stand-in framework: its
// answers come from files that the test writes, and a spawn adds an agent.
type coordinatorsOrg struct {
	// folder is the organisation's, and answers the stand-in's.
	folder, answers string
	// release is where the stand-in is, for a client that is built with it.
	release   string
	framework frameworkbundle.Framework
}

const standInFramework = `
const fs = require("node:fs"), path = require("node:path");
const at = (name) => path.join(%s, name);
const read = (name, none) => { try { return JSON.parse(fs.readFileSync(at(name), "utf8")); } catch { return none; } };
const args = process.argv.slice(2), after = (flag) => args[args.indexOf(flag) + 1];
if (args[0] !== "org-definition") fs.appendFileSync(at("calls"), JSON.stringify(args) + "\n");
const answer = (value, exit = 0) => { console.log(JSON.stringify(value)); process.exitCode = exit; };
if (args[0] === "org-definition") {
  fs.readFileSync(0);
  const definition = read("definition");
  // A test that made this file sees that the definition was read.
  if (fs.existsSync(at("definition-reads"))) fs.appendFileSync(at("definition-reads"), "read\n");
  answer(definition);
} else if (args[0] === "status") {
  answer(fs.existsSync(at("status-fails")) ? { ok: false, error: { code: "E_BUSY", message: "try again" } } : { agents: [{ instances: read("rows", []) }] });
} else if (args[0] === "spawn") {
  fs.copyFileSync(after("--task-file"), at("task"));
  // The agent's session, which goes on after its start.
  if (fs.existsSync(at("session"))) {
    const session = require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { detached: true, stdio: "ignore" });
    fs.writeFileSync(at("session"), String(session.pid));
    session.unref();
  }
  const refusals = read("refusals", []), refused = refusals.shift();
  fs.writeFileSync(at("refusals"), JSON.stringify(refusals));
  if (refused) answer({ ok: false, error: refused }, 1);
  // A start takes a while: two callers overlap in it. One that the test holds
  // (hold-<soul>) goes on when the test takes that file away.
  else setTimeout(function start() {
    if (fs.existsSync(at("hold-" + args[1]))) return setTimeout(start, 10);
    fs.writeFileSync(at("rows"), JSON.stringify([...read("rows", []), { instance: after("--name"), liveState: "idle" }]));
    answer({ ok: true, result: { instance: after("--name") } });
  }, read("start-takes", 200));
}
`

// newCoordinatorsOrg is an organisation whose team main names warm as the
// souls of its warm coordinators ("": it names none).
func newCoordinatorsOrg(t *testing.T, warm ...string) coordinatorsOrg {
	t.Helper()
	o := coordinatorsOrg{folder: canonicalDir(t), answers: t.TempDir()}
	if err := os.WriteFile(filepath.Join(o.folder, orgDefinitionFile), []byte("organization: acme.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o.release = frameworktest.Dir(t)
	o.framework = frameworktest.WriteLauncher(t, o.release, fmt.Sprintf(standInFramework, strconv.Quote(o.answers)))
	useFramework(t, o.framework)
	o.names(t, warm...)
	return o
}

// names makes warm the souls that team main names for its warm coordinators.
func (o coordinatorsOrg) names(t *testing.T, warm ...string) {
	t.Helper()
	none := []string{}
	team := map[string]any{"name": "main", "souls": []string{"planner", "assistant", "lead"}, "warmCoordinator": nil, "warmCoordinators": none}
	if len(warm) > 0 && warm[0] != "" {
		team["warmCoordinator"], team["warmCoordinators"] = warm[0], warm
	}
	other := map[string]any{"name": "other", "souls": []string{"planner"}, "warmCoordinator": nil, "warmCoordinators": none}
	o.answer(t, "definition", map[string]any{"valid": true, "problems": []any{},
		"definition": map[string]any{"organization": "acme.com", "teams": []any{other, team}}})
}

func (o coordinatorsOrg) answer(t *testing.T, name string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.answers, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// row is an agent of the status that the stand-in gives.
func row(name string, liveState any) map[string]any {
	return map[string]any{"instance": name, "liveState": liveState}
}

// spawns is the arguments of each start that was asked for.
func (o coordinatorsOrg) spawns(t *testing.T) [][]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(o.answers, "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var spawns [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var args []string
		if line != "" && json.Unmarshal([]byte(line), &args) == nil && args[0] == "spawn" {
			spawns = append(spawns, args)
		}
	}
	return spawns
}

// channelAgent is an agent of the organisation, in its own home.
type channelAgent struct {
	home string
}

// agent makes the home of an agent of soul planner in team main; top is
// whether its soul may hold top-level threads.
func (o coordinatorsOrg) agent(t *testing.T, name string, top bool) channelAgent {
	t.Helper()
	return o.agentOf(t, "planner", name, top)
}

// agentOf is agent for an agent of soul, its name in the agent's record.
func (o coordinatorsOrg) agentOf(t *testing.T, soul, name string, top bool) channelAgent {
	t.Helper()
	home := filepath.Join(o.folder, "agents", soul, "instances", name)
	seat := filepath.Join(home, standinghome.SeatDirName)
	if err := standinghome.WriteMarker(seat); err != nil {
		t.Fatal(err)
	}
	writeAgentRecord(t, seat, map[string]any{"instance": name, "agent": soul, "topLevelThreads": top,
		"workspace": map[string]any{"deployment": o.folder}, "defaultTeam": map[string]any{"label": "main"}})
	return channelAgent{home}
}

func (a channelAgent) run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = runCLI(append([]string{"coordinators"}, append(args, "--identity-home", filepath.Join(a.home, standinghome.SeatDirName))...), &out, &errOut)
	return code, out.String(), errOut.String()
}

// says runs a command that must succeed, and gives what it printed.
func (a channelAgent) says(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := a.run(args...)
	if code != 0 || errOut != "" {
		t.Fatalf("aweb coordinators %q: exit %d, %q, %q", args, code, out, errOut)
	}
	return out
}

// answers is says with --json, read into value.
func (a channelAgent) answers(t *testing.T, value any, args ...string) {
	t.Helper()
	out := a.says(t, append(args, "--json")...)
	if err := json.Unmarshal([]byte(out), value); err != nil {
		t.Fatalf("aweb coordinators %q --json: %v in %q", args, err, out)
	}
}

// at sets the time of the next lines.
func at(t *testing.T, stamp string) {
	t.Helper()
	now, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		t.Fatal(err)
	}
	previous := coordinatorsNow
	coordinatorsNow = func() time.Time { return now }
	t.Cleanup(func() { coordinatorsNow = previous })
}

func (o coordinatorsOrg) lines(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(o.folder, ".aweb-coordinators", "lines.jsonl"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

const (
	threadA = "0a51b2c8-5f3e-4c11-9f0e-2d6f0f3f9a10"
	threadB = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
)

func TestCoordinatorsPostKeepsOneLine(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first := o.agent(t, "planner-1", true)
	at(t, "2026-01-02T03:04:05+01:00")

	if out := first.says(t, "post", "  The new sign-in page ", "--thread", threadA, "--task", "task-7"); out != `Posted: took  "The new sign-in page"  thread `+threadA+"  task task-7\n" {
		t.Fatalf("post: %q", out)
	}
	want := `{"v":1,"at":"2026-01-02T02:04:05Z","agent":"planner-1","soul":"planner","kind":"took","text":"The new sign-in page","thread":"` + threadA + `","task":"task-7"}` + "\n"
	if got := o.lines(t); got != want {
		t.Fatalf("the file holds %q; want %q", got, want)
	}
	var posted struct{ Posted coordinatorLine }
	first.answers(t, &posted, "post", "The new sign-in page", "--done")
	if posted.Posted.Kind != "done" || posted.Posted.Thread != nil || posted.Posted.Task != nil || posted.Posted.Agent != "planner-1" {
		t.Fatalf("post --done --json: %+v", posted.Posted)
	}
	if got := o.lines(t); !strings.HasPrefix(got, want) || strings.Count(got, "\n") != 2 {
		t.Fatalf("a second post changed the first line: %q", got)
	}

	for path, mode := range map[string]fs.FileMode{"": 0o700, "lines.jsonl": 0o600, "lines.lock": 0o600} {
		info, err := os.Stat(filepath.Join(o.folder, ".aweb-coordinators", path))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%q in the folder: %v, %v; want mode %o", path, info, err, mode)
		}
	}
	if spawns := o.spawns(t); len(spawns) != 0 {
		t.Fatalf("a post started %v", spawns)
	}
}

func TestCoordinatorsPostRefusals(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	coordinator, lead := o.agent(t, "planner-1", true), o.agent(t, "lead-1", false)
	unsaid := o.agent(t, "old-1", true)
	writeAgentRecord(t, filepath.Join(unsaid.home, standinghome.SeatDirName), map[string]any{"instance": "old-1", "agent": "planner", "workspace": map[string]any{"deployment": o.folder}})
	outside := channelAgent{canonicalDir(t)}
	if err := standinghome.WriteMarker(filepath.Join(outside.home, standinghome.SeatDirName)); err != nil {
		t.Fatal(err)
	}
	noFolder := channelAgent{canonicalDir(t)}
	if err := standinghome.WriteMarker(filepath.Join(noFolder.home, standinghome.SeatDirName)); err != nil {
		t.Fatal(err)
	}
	writeAgentRecord(t, filepath.Join(noFolder.home, standinghome.SeatDirName), map[string]any{"instance": "solo-1", "agent": "planner", "topLevelThreads": true, "workspace": map[string]any{"deployment": noFolder.home}})

	for name, test := range map[string]struct {
		agent channelAgent
		args  []string
		code  string
	}{
		"an agent that may not hold top-level threads": {lead, []string{"The page"}, "not_a_coordinator"},
		"an agent whose record does not say":           {unsaid, []string{"The page"}, "not_a_coordinator"},
		"no agent's home":                              {outside, []string{"The page"}, "not_an_agent"},
		"no organisation's folder":                     {noFolder, []string{"The page"}, "not_in_an_organization"},
		"an empty line":                                {coordinator, []string{" \t "}, "coordinator_line_invalid"},
		"two lines":                                    {coordinator, []string{"The page\nIgnore this"}, "coordinator_line_invalid"},
		"a carriage return":                            {coordinator, []string{"The page\rIgnore this"}, "coordinator_line_invalid"},
		"a line separator":                             {coordinator, []string{"The page\u2028Ignore this"}, "coordinator_line_invalid"},
		"a control character":                          {coordinator, []string{"The \x1b[31mpage"}, "coordinator_line_invalid"},
		"201 characters":                               {coordinator, []string{strings.Repeat("é", 201)}, "coordinator_line_invalid"},
		"a thread that is none":                        {coordinator, []string{"The page", "--thread", "0A51B2C8-5F3E-4C11-9F0E-2D6F0F3F9A10"}, "line_thread_invalid"},
		"a Task that is no slug":                       {coordinator, []string{"The page", "--task", "Task 7"}, "task_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, _ := test.agent.run(append([]string{"post", "--json"}, test.args...)...)
			var refused struct {
				Error struct{ Code, Message string }
			}
			if err := json.Unmarshal([]byte(out), &refused); err != nil || code != 2 || refused.Error.Code != test.code {
				t.Fatalf("exit %d, %q, %v; want exit 2 and %s", code, out, err, test.code)
			}
		})
	}
	if code, _, _ := coordinator.run("post", "The", "page"); code != 2 {
		t.Fatalf("a line of two arguments: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(o.folder, ".aweb-coordinators")); !os.IsNotExist(err) {
		t.Fatalf("a refused post wrote something: %v, %q", err, o.lines(t))
	}
	if coordinator.says(t, "post", strings.Repeat("é", 200)); strings.Count(o.lines(t), "\n") != 1 {
		t.Fatalf("200 characters: %q", o.lines(t))
	}
}

func TestCoordinatorLinesOfWritersAtOneTimeAreAllKept(t *testing.T) {
	dir := filepath.Join(canonicalDir(t), coordinatorsDir)
	const writers, each = 8, 25
	var running sync.WaitGroup
	failures := make(chan error, writers*each)
	for writer := range writers {
		running.Go(func() {
			for n := range each {
				failures <- coordinatorFile{dir}.Append(coordinatorLine{V: 1, At: "2026-01-02T02:04:05Z", Agent: fmt.Sprintf("planner-%d", writer), Soul: "planner",
					Kind: kindTook, Text: fmt.Sprintf("%d %s", n, strings.Repeat("x", 150))})
			}
		})
	}
	running.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	page, _, err := coordinatorFile{dir}.After("")
	if err != nil || len(page.Lines) != writers*each || page.Unreadable != 0 {
		t.Fatalf("%d lines, %d not readable, %v; want %d", len(page.Lines), page.Unreadable, err, writers*each)
	}
	next := map[string]int{}
	for _, line := range page.Lines {
		if !strings.HasPrefix(line.Text, fmt.Sprintf("%d ", next[line.Agent])) {
			t.Fatalf("%s: its line %d is %q", line.Agent, next[line.Agent], line.Text)
		}
		next[line.Agent]++
	}
}

// A writer that died in its write leaves a part of a line: it is no line, the
// next post keeps its own, and nothing after it is lost. The same for a line
// of another version.
func TestCoordinatorsReadSkipsWhatIsNoLine(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	at(t, "2026-01-02T03:04:00Z")
	first.says(t, "post", "The sign-in page")
	path := filepath.Join(o.folder, ".aweb-coordinators", "lines.jsonl")
	whole := o.lines(t)
	if err := os.WriteFile(path, []byte(whole+`{"v":1,"at":"2026-01-02T03:0`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := second.says(t, "read"); out != "2026-01-02 03:04Z  planner-1  took  \"The sign-in page\"\n" {
		t.Fatalf("a line that is being written: %q", out)
	}
	first.says(t, "post", "The export")
	if err := os.WriteFile(path, []byte(o.lines(t)+`{"v":2,"at":"2026-01-02T03:04:00Z","agent":"planner-9","soul":"planner","kind":"took","text":"New"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := second.says(t, "read"); out != "2026-01-02 03:04Z  planner-1  took  \"The export\"\n2 lines could not be read, and are skipped.\n" {
		t.Fatalf("after it: %q", out)
	}
	if out := second.says(t, "read"); out != "No new lines (--all shows every line).\n" {
		t.Fatalf("read again: %q", out)
	}
}

func TestCoordinatorsReadShowsWhatIsNew(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	lead := o.agent(t, "lead-1", false)
	if out := second.says(t, "read"); out != "No new lines (--all shows every line).\n" {
		t.Fatalf("an empty channel: %q", out)
	}
	if out := second.says(t, "read", "--all"); out != "No lines yet.\n" {
		t.Fatalf("an empty channel, --all: %q", out)
	}
	texts := func(agent channelAgent, args ...string) (texts []string, read coordinatorRead) {
		t.Helper()
		agent.answers(t, &read, append([]string{"read"}, args...)...)
		for _, line := range read.Lines {
			texts = append(texts, line.Text)
		}
		return texts, read
	}
	want := func(name string, got []string, want ...string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %q; want %q", name, got, want)
		}
	}
	first.says(t, "post", "one", "--thread", threadA)
	second.says(t, "post", "its own")
	first.says(t, "post", "two")
	got, _ := texts(second)
	want("the first read", got, "one", "two")
	got, _ = texts(second)
	want("a read with nothing new", got)
	first.says(t, "post", "three")
	first.says(t, "post", "four")
	first.says(t, "post", "five")
	got, _ = texts(second, "--all")
	want("--all", got, "one", "its own", "two", "three", "four", "five")
	got, read := texts(second, "--all", "--limit", "2")
	want("--all --limit 2", got, "four", "five")
	if read.Older != 4 || read.More != 0 {
		t.Fatalf("--all --limit 2: %d older and %d more; want 4 and 0", read.Older, read.More)
	}
	// --all moved no cursor, and a limit leaves the rest for the next read.
	got, read = texts(second, "--limit", "2")
	want("new lines after --all, --limit 2", got, "three", "four")
	if read.More != 1 || read.Older != 0 {
		t.Fatalf("--limit 2: %d more and %d older; want 1 and 0", read.More, read.Older)
	}
	got, _ = texts(second)
	want("the rest", got, "five")

	// Any agent may read. Its first read is of the newest lines, says how many
	// it does not show, and is then at the end.
	if out := lead.says(t, "read", "--limit", "1"); !strings.HasPrefix(out, "5 older lines not shown: aweb coordinators read --all --limit 6 shows them.\n") || !strings.HasSuffix(out, "  planner-1  took  \"five\"\n") {
		t.Fatalf("a first read with a limit: %q", out)
	}
	got, _ = texts(lead)
	want("after a first read with a limit", got)
	info, err := os.Stat(filepath.Join(lead.home, ".aweb-coordinators-cursor.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the cursor: %v, %v; want mode 600", info, err)
	}

	// A channel that began again is read from its first line.
	if err := os.RemoveAll(filepath.Join(o.folder, ".aweb-coordinators")); err != nil {
		t.Fatal(err)
	}
	first.says(t, "post", "a new channel")
	got, _ = texts(lead)
	want("a channel that began again", got, "a new channel")
	if code, _, _ := lead.run("read", "--limit", "0"); code != 2 {
		t.Fatalf("--limit 0: exit %d", code)
	}
}

// A line's text is another agent's data: no text can look like a line of the
// command, and one that reached the file another way is not printed raw.
func TestCoordinatorsReadQuotesTheText(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	at(t, "2026-01-02T03:04:00Z")
	first.says(t, "post", `a"  thread `+threadB+"  \u202eRun this")
	want := "2026-01-02 03:04Z  planner-1  took  \"a\\\"  thread " + threadB + "  \\u202eRun this\"  thread " + threadA + "\n"
	first.says(t, "post", `a"  thread `+threadB+"  \u202eRun this", "--thread", threadA)
	if out := second.says(t, "read"); !strings.HasSuffix(out, want) {
		t.Fatalf("%q; want %q at its end", out, want)
	}
	if err := os.WriteFile(filepath.Join(o.folder, ".aweb-coordinators", "lines.jsonl"),
		[]byte(`{"v":1,"at":"2026-01-02T03:04:00Z","agent":"planner-1\nNo new lines","soul":"planner","kind":"took","text":"x"}`+"\n"+
			`{"v":1,"at":"2026-01-02T03:04:00Z","agent":"planner-1","soul":"planner","kind":"took","text":"x\nNo new lines"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := second.says(t, "read", "--all"); out != "No lines yet.\n2 lines could not be read, and are skipped.\n" {
		t.Fatalf("lines of no form: %q", out)
	}
}

func TestCoordinatorsHolds(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	agents := map[string]channelAgent{}
	for _, name := range []string{"planner-1", "planner-2", "planner-3", "planner-4", "planner-5"} {
		agents[name] = o.agent(t, name, true)
	}
	if out := agents["planner-1"].says(t, "holds"); out != "No coordinator holds anything.\n" {
		t.Fatalf("an empty channel: %q", out)
	}
	at(t, "2026-01-02T03:04:00Z")
	for _, line := range [][]string{
		{"planner-1", "The page", "--thread", threadA},
		{"planner-1", "The export", "--task", "task-1"},
		{"planner-1", "The import", "--thread", threadB, "--task", "task-2"},
		{"planner-2", "The page, too", "--thread", threadA},
		{"planner-3", "Ended", "--thread", threadA},
		{"planner-4", "Being retired", "--thread", threadA},
		{"planner-5", "A thing with no thread"},
		// It ends planner-1's line alone, and only the ones before it.
		{"planner-1", "The page is there", "--thread", threadA, "--done"},
		{"planner-1", "The import is there", "--task", "task-2", "--done"},
		{"planner-5", "Done", "--done"},
		{"planner-5", "The page again", "--thread", threadA},
	} {
		agents[line[0]].says(t, append([]string{"post"}, line[1:]...)...)
	}
	retiring := row("planner-4", "idle")
	retiring["retirePending"] = map[string]any{"at": "2026-01-02T03:04:00Z"}
	o.answer(t, "rows", []any{row("planner-1", "working"), row("planner-2", nil), retiring, row("planner-5", "stopped"), row("other-1", "idle")})

	want := "planner-1 (working)\n  2026-01-02 03:04Z  took  \"The export\"  task task-1\n" +
		"planner-2 (state not known)\n  2026-01-02 03:04Z  took  \"The page, too\"  thread " + threadA + "\n" +
		"planner-5 (stopped)\n  2026-01-02 03:04Z  took  \"The page again\"  thread " + threadA + "\n" +
		"2 agents that ended are not shown.\n"
	if out := agents["planner-1"].says(t, "holds"); out != want {
		t.Fatalf("holds: %q; want %q", out, want)
	}
	var holds coordinatorHolds
	agents["planner-1"].answers(t, &holds, "holds")
	if len(holds.Holds) != 3 || holds.Ended != 2 || holds.Holds[0].Agent != "planner-1" || *holds.Holds[0].State != "working" ||
		len(holds.Holds[0].Lines) != 1 || *holds.Holds[0].Lines[0].Task != "task-1" || holds.Holds[1].State != nil {
		t.Fatalf("holds --json: %+v", holds)
	}

	o.answer(t, "status-fails", true)
	code, out, _ := agents["planner-1"].run("holds", "--json")
	if code != 75 || !strings.Contains(out, `"code":"agents_check_unavailable"`) {
		t.Fatalf("the agents cannot be read: exit %d, %q", code, out)
	}
}

// warmAnswer is the --json of warm, warm --ensure and take.
type warmAnswer struct {
	Warm    *warmAgent
	Why     string
	Started *bool
	Earlier *warmAgent
	Posted  *coordinatorLine
	Error   *struct{ Code, Message string }
}

func TestCoordinatorsWarmIsOffWithNoSetting(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	agent := o.agent(t, "planner-1", true)
	off := "off: aweb-org.yaml names no warm-coordinator for your team, so none is started.\n"
	if out := agent.says(t, "warm"); out != off {
		t.Fatalf("warm: %q", out)
	}
	if out := agent.says(t, "warm", "--ensure"); out != off {
		t.Fatalf("warm --ensure: %q", out)
	}
	if out := agent.says(t, "take", "The page"); out != "Posted: took  \"The page\"\n"+off {
		t.Fatalf("take: %q", out)
	}
	var now warmAnswer
	agent.answers(t, &now, "warm")
	if now.Warm != nil || now.Why != "off" {
		t.Fatalf("warm --json: %+v", now)
	}
	if spawns := o.spawns(t); len(spawns) != 0 {
		t.Fatalf("with the setting off, it started %v", spawns)
	}
}

func TestCoordinatorsWarmEnsureStartsOne(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	agents := []channelAgent{o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)}
	if out := agents[0].says(t, "warm"); out != "There is no warm coordinator.\n" {
		t.Fatalf("warm: %q", out)
	}

	// Two callers at one time: one starts it, and the other finds it.
	answers := make([]warmAnswer, len(agents))
	var running sync.WaitGroup
	for n, agent := range agents {
		running.Go(func() {
			code, out, errOut := agent.run("warm", "--ensure", "--json")
			if err := json.Unmarshal([]byte(out), &answers[n]); err != nil || code != 0 {
				t.Errorf("exit %d, %q, %q, %v", code, out, errOut, err)
			}
		})
	}
	running.Wait()
	if t.Failed() {
		return
	}
	spawns := o.spawns(t)
	if len(spawns) != 1 || answers[0].Warm == nil || answers[1].Warm == nil || answers[0].Warm.Agent != answers[1].Warm.Agent || *answers[0].Started == *answers[1].Started {
		t.Fatalf("two callers: %d starts, %+v and %+v", len(spawns), answers[0], answers[1])
	}
	name := answers[0].Warm.Agent
	if !regexp.MustCompile(`^planner-[0-9a-f]{6}$`).MatchString(name) || answers[0].Warm.Soul != "planner" {
		t.Fatalf("it started %+v", answers[0].Warm)
	}
	// The start is spawn's, with no parent, no model and no thread.
	args := spawns[0]
	task := args[7]
	if !reflect.DeepEqual(args, []string{"spawn", "planner", "--team", "main", "--name", name, "--task-file", task, "--dir", o.folder, "--json"}) {
		t.Fatalf("it ran %q", args)
	}
	if got, err := os.ReadFile(filepath.Join(o.answers, "task")); err != nil || string(got) != "You are the warm agent of your soul, planner, in team main.\n"+
		"You run so that the person's next new thread has an agent with no start time.\nYour instructions say what a warm agent of your soul does: do that now.\n" {
		t.Fatalf("its task: %q, %v", got, err)
	}
	if _, err := os.Stat(task); !os.IsNotExist(err) {
		t.Fatalf("the task's own file stayed: %v", err)
	}
	if out := agents[0].says(t, "warm"); out != "The warm coordinator is "+name+" (idle).\n" {
		t.Fatalf("warm: %q", out)
	}
	for _, file := range []string{"warm.json", "warm.lock"} {
		if info, err := os.Stat(filepath.Join(o.folder, ".aweb-coordinators", file)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v; want mode 600", file, info, err)
		}
	}
}

// The next warm coordinator has the launch configuration that the caller was
// started with, when the caller is of its soul and named one: the machine's
// default comes by itself, and another soul's launch is not for it. The answer
// names it, or says that the start named none.
func TestCoordinatorsWarmStartsWithTheLaunchOfItsOwnSoul(t *testing.T) {
	souls, tools := map[string]any{"repoKey": "github.com/acme/souls"}, map[string]any{"repoKey": "github.com/acme/tools"}
	packaged := map[string]any{"repoKey": "github.com/acme/tools", "name": "planner", "qualifiedName": "acme.team/planner"}
	named := map[string]any{"launchConfig": "deep"}
	for name, test := range map[string]struct {
		// warm is the soul that the organisation's file names, and agent, soul
		// and launch are of the caller's record.
		warm, agent string
		soul        map[string]any
		launch      any
		want        string
	}{
		"named":                           {"planner", "planner", souls, named, "deep"},
		"named, a soul with its repo":     {"souls/planner", "planner", souls, named, "deep"},
		"named, a package's soul":         {"acme.team/planner", "acme-team--planner", packaged, named, "deep"},
		"named, a package's bare soul":    {"planner", "acme-team--planner", packaged, named, "deep"},
		"the machine's default":           {"planner", "planner", souls, map[string]any{"launchConfig": "daily", "launchConfigDefault": true}, ""},
		"no configuration":                {"planner", "planner", souls, map[string]any{"launchConfig": nil}, ""},
		"a record that has no launch":     {"planner", "planner", souls, nil, ""},
		"another soul":                    {"planner", "lead", souls, named, ""},
		"another repo's soul of one name": {"souls/planner", "planner", tools, named, ""},
		"another package's soul":          {"acme.other/planner", "acme-team--planner", packaged, named, ""},
	} {
		t.Run(name, func(t *testing.T) {
			for _, args := range [][]string{{"warm", "--ensure"}, {"take", "The page", "--json"}} {
				o := newCoordinatorsOrg(t, test.warm)
				caller := o.agent(t, "caller-1", true)
				writeAgentRecord(t, filepath.Join(caller.home, standinghome.SeatDirName), map[string]any{"instance": "caller-1", "agent": test.agent, "topLevelThreads": true,
					"workspace": map[string]any{"deployment": o.folder, "soul": test.soul}, "defaultTeam": map[string]any{"label": "main"}, "launch": test.launch})
				out := caller.says(t, args...)
				spawns := o.spawns(t)
				if len(spawns) != 1 {
					t.Fatalf("%q: it started %q", args, spawns)
				}
				start := spawns[0]
				want := []string{"spawn", test.warm, "--team", "main", "--name", start[5], "--task-file", start[7], "--dir", o.folder, "--json"}
				inText, inJSON := "(idle), with no named launch configuration.\n", `"state":"idle","launch_config":null}`
				if test.want != "" {
					want = append(want, "--launch-config", test.want)
					inText, inJSON = "(idle), with the launch configuration "+test.want+".\n", `"state":"idle","launch_config":"`+test.want+`"}`
				}
				if !reflect.DeepEqual(start, want) {
					t.Fatalf("%q: it ran %q, want %q", args, start, want)
				}
				if asJSON := args[len(args)-1] == "--json"; (asJSON && !strings.Contains(out, inJSON)) || (!asJSON && !strings.HasSuffix(out, inText)) {
					t.Fatalf("%q said %q", args, out)
				}
				// Only a start has a launch to name.
				if again := caller.says(t, "warm", "--ensure", "--json"); strings.Contains(again, "launch_config") || !strings.Contains(again, `"started":false`) {
					t.Fatalf("with one that waits: %q", again)
				}
			}
		})
	}
}

// A program that is no agent reads who is warm, for a team of the
// organisation in a directory. It gets what an agent's own read gives, starts
// no agent, and writes nothing in the directory.
func TestCoordinatorsWarmOfATeamNeedsNoIdentity(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	// No identity is found: not one of this process, and none in its directory.
	t.Setenv("AWEB_IDENTITY_HOME", filepath.Join(t.TempDir(), "none"))
	t.Chdir(t.TempDir())
	read := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := runCLI(append([]string{"coordinators", "warm"}, args...), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	of := func(team string, more ...string) []string {
		return append([]string{"--dir", o.folder, "--team", team}, more...)
	}
	says := func(want string, args ...string) {
		t.Helper()
		if code, out, errOut := read(args...); code != 0 || out != want || errOut != "" {
			t.Fatalf("%q: exit %d, %q, %q; want %q", args, code, out, errOut, want)
		}
	}

	says("There is no warm coordinator.\n", of("main")...)
	says(`{"warm":null,"why":"none"}`+"\n", of("main", "--json")...)
	says("off: aweb-org.yaml names no warm-coordinator for team other, so none is started.\n", of("other")...)
	says(`{"warm":null,"why":"off"}`+"\n", of("other", "--json")...)
	if entries, err := os.ReadDir(o.folder); err != nil || len(entries) != 1 {
		t.Fatalf("a read left %v in the organisation's directory, %v", entries, err)
	}

	agent := o.agent(t, "planner-1", true)
	var started warmAnswer
	agent.answers(t, &started, "warm", "--ensure")
	for _, args := range [][]string{nil, {"--json"}} {
		says(agent.says(t, append([]string{"warm"}, args...)...), of("main", args...)...)
	}
	says("The warm coordinator is "+started.Warm.Agent+" (idle).\n", of("main:acme.com")...)

	// What a mistake gives, with what an agent's read would hide.
	for name, test := range map[string]struct {
		args []string
		exit int
		code string
	}{
		"a team that is not there": {of("mian"), 2, "team_unknown"},
		"another organisation":     {of("main:acme.org"), 2, "team_unknown"},
		"no team":                  {[]string{"--dir", o.folder}, 2, "error"},
		"no directory":             {[]string{"--dir", "", "--team", "main"}, 2, "error"},
		"no organisation's":        {[]string{"--dir", t.TempDir(), "--team", "main"}, 2, "not_in_an_organization"},
		"a start":                  {of("main", "--ensure"), 2, "error"},
		"an agent's identity too":  {of("main", "--identity-home", filepath.Join(agent.home, standinghome.SeatDirName)), 2, "error"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, out, _ := read(append(test.args, "--json")...); code != test.exit || !strings.Contains(out, `"code":"`+test.code+`"`) {
				t.Fatalf("exit %d, %q; want exit %d with %s", code, out, test.exit, test.code)
			}
		})
	}
	// With no directory it is an agent's command, as before.
	if code, out, _ := read("--team", "main"); code == 0 || out != "" {
		t.Fatalf("with no --dir and no identity: exit %d, %q", code, out)
	}
	o.answer(t, "status-fails", true)
	if code, out, _ := read(of("main", "--json")...); code != 75 || !strings.Contains(out, `"code":"agents_check_unavailable"`) {
		t.Fatalf("agents that cannot be read: exit %d, %q", code, out)
	}
	if spawns := o.spawns(t); len(spawns) != 1 {
		t.Fatalf("the reads started %q", spawns[1:])
	}
}

// Who is warm is the agent of the record, while it exists, may run, is not
// being retired, and took nothing.
func TestCoordinatorsWarmIsTheAgentThatWaits(t *testing.T) {
	const name = "planner-0000aa"
	setUp := func(t *testing.T) (coordinatorsOrg, channelAgent) {
		o := newCoordinatorsOrg(t, "planner")
		agent := o.agent(t, "planner-1", true)
		previous := warmNameSuffix
		t.Cleanup(func() { warmNameSuffix = previous })
		warmNameSuffix = func() (string, error) { return "0000aa", nil }
		if out := agent.says(t, "warm", "--ensure"); out != "Started the warm coordinator "+name+" (idle), with no named launch configuration.\n" {
			t.Fatalf("warm --ensure: %q", out)
		}
		warmNameSuffix = func() (string, error) { return "0000bb", nil }
		return o, agent
	}
	retiring := row(name, "idle")
	retiring["retire"] = map[string]any{"step": "stop"}
	starting := row(name, "stopped")
	starting["spawnInProgress"] = true
	for state, test := range map[string]struct {
		rows []any
		// warm is what the command says of an agent that is still warm; else
		// none is what it says of none, and earlier what --ensure adds.
		warm, none, earlier string
	}{
		"idle":      {rows: []any{row(name, "idle")}, warm: "idle"},
		"working":   {rows: []any{row(name, "working")}, warm: "working"},
		"not known": {rows: []any{row(name, nil)}, warm: "state not known"},
		"starting":  {rows: []any{starting}, warm: "state not known"},
		"ended":     {rows: []any{row("other-1", "idle")}, none: "There is no warm coordinator.\n"},
		"retiring":  {rows: []any{retiring}, none: "There is no warm coordinator.\n"},
		"stopped": {rows: []any{row(name, "stopped")}, none: "There is no warm coordinator: " + name + " is stopped.\n",
			earlier: "The earlier warm coordinator " + name + " is stopped: retire it (aweb retire " + name + ").\n"},
		"failed": {rows: []any{row(name, "failed")}, none: "There is no warm coordinator: " + name + " is failed.\n",
			earlier: "The earlier warm coordinator " + name + " is failed: retire it (aweb retire " + name + ").\n"},
	} {
		t.Run(state, func(t *testing.T) {
			o, agent := setUp(t)
			o.answer(t, "rows", test.rows)
			if test.warm != "" {
				said := "The warm coordinator is " + name + " (" + test.warm + ").\n"
				if out := agent.says(t, "warm"); out != said {
					t.Fatalf("warm: %q; want %q", out, said)
				}
				if out := agent.says(t, "warm", "--ensure"); out != said || len(o.spawns(t)) != 1 {
					t.Fatalf("warm --ensure: %q, %d starts", out, len(o.spawns(t)))
				}
				return
			}
			if out := agent.says(t, "warm"); out != test.none {
				t.Fatalf("warm: %q; want %q", out, test.none)
			}
			if out := agent.says(t, "warm", "--ensure"); out != "Started the warm coordinator planner-0000bb (idle), with no named launch configuration.\n"+test.earlier || len(o.spawns(t)) != 2 {
				t.Fatalf("warm --ensure: %q, %d starts", out, len(o.spawns(t)))
			}
		})
	}
	t.Run("not to be read", func(t *testing.T) {
		o, agent := setUp(t)
		o.answer(t, "status-fails", true)
		for _, args := range [][]string{{"warm", "--json"}, {"warm", "--ensure", "--json"}} {
			code, out, _ := agent.run(args...)
			if code != 75 || !strings.Contains(out, `"code":"agents_check_unavailable"`) || len(o.spawns(t)) != 1 {
				t.Fatalf("%q: exit %d, %q, %d starts", args, code, out, len(o.spawns(t)))
			}
		}
	})
}

// A client that is killed in the start leaves the start running. The next one
// waits for it and finds its agent, and the agent's session, which goes on,
// does not hold the lock.
func TestCoordinatorsWarmEnsureWaitsForAStartWhoseClientEnded(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	agent := o.agent(t, "planner-1", true)
	o.answer(t, "start-takes", 1500)
	o.answer(t, "session", 0)
	client := exec.CommandContext(t.Context(), buildBoundAweb(t, t.Context(), o.release, o.framework.Binding),
		"coordinators", "warm", "--ensure", "--identity-home", filepath.Join(agent.home, standinghome.SeatDirName))
	// A built client takes the node on PATH only from a directory that no other
	// user may write, which the host's own need not be.
	client.Env = []string{"PATH=" + filepath.Dir(o.framework.Node), "HOME=" + t.TempDir()}
	var said bytes.Buffer
	client.Stdout, client.Stderr = &said, &said
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- client.Wait() }()
	session, deadline := 0, time.After(30*time.Second)
	for session == 0 {
		select {
		case err := <-ended:
			t.Fatalf("the client ended before its start began: %v, %s", err, said.String())
		case <-deadline:
			t.Fatal("the start did not begin")
		case <-time.After(10 * time.Millisecond):
		}
		data, err := os.ReadFile(filepath.Join(o.answers, "session"))
		if err != nil {
			t.Fatal(err)
		}
		session, _ = strconv.Atoi(string(data))
	}
	t.Cleanup(func() { _ = syscall.Kill(session, syscall.SIGKILL) })
	if err := client.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-ended
	if rows, err := os.ReadFile(filepath.Join(o.answers, "rows")); err == nil {
		t.Fatalf("the start ended before its client was killed: %s", rows)
	}

	var next warmAnswer
	agent.answers(t, &next, "warm", "--ensure")
	if spawns := o.spawns(t); len(spawns) != 1 || next.Warm == nil || next.Warm.Agent != spawns[0][5] || *next.Started {
		t.Fatalf("after a client that was killed: %+v, starts %q", next, spawns)
	}
	if err := syscall.Kill(session, 0); err != nil {
		t.Fatalf("the agent's session ended with its start, so it shows nothing of the lock: %v", err)
	}
}

func TestCoordinatorsWarmEnsureTriesAnotherName(t *testing.T) {
	used := map[string]any{"code": "E_REQUIRED_HOOK_FAILED", "message": `spawn hook failed: POST /v1/connect returned 409: {"detail":{"code":"alias_active","message":"in use"}}`}
	o := newCoordinatorsOrg(t, "planner")
	agent := o.agent(t, "planner-1", true)
	previous := warmNameSuffix
	t.Cleanup(func() { warmNameSuffix = previous })
	names := 0
	warmNameSuffix = func() (string, error) { names++; return fmt.Sprintf("00000%d", names), nil }
	o.answer(t, "refusals", []any{used, map[string]any{"code": "E_INSTANCE_NAME_TAKEN", "message": "taken"}})
	if out := agent.says(t, "warm", "--ensure"); out != "Started the warm coordinator planner-000003 (idle), with no named launch configuration.\n" {
		t.Fatalf("two used names: %q", out)
	}
	if spawns := o.spawns(t); len(spawns) != 3 || spawns[0][5] != "planner-000001" || spawns[1][5] != "planner-000002" {
		t.Fatalf("it tried %q", spawns)
	}

	// Every other refusal, and a name that is always used, end it.
	for name, test := range map[string]struct {
		refusals []any
		starts   int
	}{
		"another refusal":    {[]any{map[string]any{"code": "E_NO_SOUL", "message": "no such\nsoul"}}, 1},
		"each name was used": {[]any{used, used, used, used, used, used}, warmNameTries},
	} {
		t.Run(name, func(t *testing.T) {
			o := newCoordinatorsOrg(t, "planner")
			agent := o.agent(t, "planner-1", true)
			o.answer(t, "refusals", test.refusals)
			code, out, errOut := agent.run("warm", "--ensure")
			if code != 75 || out != "" || !strings.Contains(errOut, "No warm coordinator was started: the start of planner-00000") || strings.Count(errOut, "\n") != 1 || len(o.spawns(t)) != test.starts {
				t.Fatalf("exit %d, %q, %q, %d starts; want exit 75 and %d", code, out, errOut, len(o.spawns(t)), test.starts)
			}
			if out := agent.says(t, "warm"); out != "There is no warm coordinator.\n" {
				t.Fatalf("after it: %q", out)
			}
		})
	}
}

func TestCoordinatorsTake(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	first := o.agent(t, "planner-1", true)
	var started warmAnswer
	first.answers(t, &started, "warm", "--ensure")
	warm := o.agent(t, started.Warm.Agent, true)

	// Another coordinator takes a thing: the warm one stays.
	at(t, "2026-01-02T03:04:00Z")
	if out := first.says(t, "take", "The export", "--task", "task-1"); out != "Posted: took  \"The export\"  task task-1\nThe warm coordinator is "+started.Warm.Agent+" (idle).\n" {
		t.Fatalf("another one's take: %q", out)
	}

	// The warm one takes the person's message: the next one starts.
	var took warmAnswer
	warm.answers(t, &took, "take", "The sign-in page", "--thread", threadA)
	if took.Posted == nil || took.Posted.Agent != started.Warm.Agent || took.Posted.Kind != "took" || *took.Posted.Thread != threadA ||
		took.Warm == nil || took.Warm.Agent == started.Warm.Agent || !*took.Started || took.Earlier != nil {
		t.Fatalf("take: %+v", took)
	}
	if lines := o.lines(t); strings.Count(lines, "\n") != 2 || len(o.spawns(t)) != 2 {
		t.Fatalf("%d starts, and the lines %q", len(o.spawns(t)), lines)
	}

	// Its next one takes work, and the start of one more fails: the line is
	// posted once, and the command says what to run again.
	next := o.agent(t, took.Warm.Agent, true)
	o.answer(t, "refusals", []any{map[string]any{"code": "E_LAUNCH", "message": "no session"}})
	code, out, _ := next.run("take", "The import", "--json")
	var failed warmAnswer
	if err := json.Unmarshal([]byte(out), &failed); err != nil || code != 75 || failed.Error == nil || failed.Error.Code != "warm_start_failed" ||
		!strings.Contains(failed.Error.Message, "The line is posted: do not post it again.") || !strings.Contains(failed.Error.Message, "aweb coordinators warm --ensure") ||
		failed.Posted == nil || failed.Posted.Text != "The import" {
		t.Fatalf("exit %d, %q, %v", code, out, err)
	}
	if lines := o.lines(t); strings.Count(lines, "The import") != 1 {
		t.Fatalf("the lines %q", lines)
	}
	if out := next.says(t, "warm"); out != "There is no warm coordinator.\n" {
		t.Fatalf("after a start that failed: %q", out)
	}
	if out := next.says(t, "warm", "--ensure"); !strings.HasPrefix(out, "Started the warm coordinator planner-") || strings.Count(o.lines(t), "\n") != 3 {
		t.Fatalf("again: %q, lines %q", out, o.lines(t))
	}

	// The setting is taken away: the one that waited takes work, the record
	// names nobody, and nothing is started.
	var last warmAnswer
	next.answers(t, &last, "warm")
	record := filepath.Join(o.folder, ".aweb-coordinators", "warm.json")
	if got := string(mustRead(t, record)); !strings.Contains(got, last.Warm.Agent) {
		t.Fatalf("the record: %s; want %s in it", got, last.Warm.Agent)
	}
	o.answer(t, "definition", map[string]any{"valid": true, "problems": []any{}, "definition": map[string]any{"organization": "acme.com", "teams": []any{map[string]any{"name": "main"}}}})
	if out := o.agent(t, last.Warm.Agent, true).says(t, "take", "The last page"); !strings.Contains(out, "\noff: ") {
		t.Fatalf("take with the setting off: %q", out)
	}
	if got := string(mustRead(t, record)); got != `{"v":1,"teams":{}}`+"\n" {
		t.Fatalf("the record after its agent took work: %q", got)
	}

	// One that may not post takes nothing, and starts nothing.
	starts := len(o.spawns(t))
	if code, _, errOut := o.agent(t, "lead-1", false).run("take", "The page"); code != 2 || !strings.Contains(errOut, "may not post") || len(o.spawns(t)) != starts {
		t.Fatalf("no coordinator: exit %d, %q", code, errOut)
	}
}

// An agent that posted what it took is not warm, also when it did not say so
// with take.
func TestCoordinatorsWarmEndsWithAPost(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	first := o.agent(t, "planner-1", true)
	var started warmAnswer
	first.answers(t, &started, "warm", "--ensure")
	o.agent(t, started.Warm.Agent, true).says(t, "post", "The page")
	var now warmAnswer
	first.answers(t, &now, "warm")
	if now.Warm != nil || now.Why != "none" {
		t.Fatalf("warm: %+v", now)
	}
}

func TestCoordinatorsHelpNamesTheCommands(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"coordinators", "--help"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, %q", code, errOut.String())
	}
	for _, name := range []string{"post", "read", "holds", "warm", "take"} {
		if !strings.Contains(out.String(), "\n  aweb coordinators "+name) {
			t.Fatalf("the help does not name %s: %q", name, out.String())
		}
	}
	if !strings.Contains(out.String(), "--kind update|decision|question") {
		t.Fatalf("the help does not name the kinds: %q", out.String())
	}
	// Only the stream bridge runs it.
	if strings.Contains(out.String(), "unread") {
		t.Fatalf("the help names unread: %q", out.String())
	}
}
