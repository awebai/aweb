//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
)

// texts is the texts of the lines that a read shows.
func (a channelAgent) texts(t *testing.T, args ...string) []string {
	t.Helper()
	var read coordinatorRead
	a.answers(t, &read, append([]string{"read"}, args...)...)
	texts := []string{}
	for _, line := range read.Lines {
		texts = append(texts, line.Text)
	}
	return texts
}

// held is the agents that hold something, and what.
func (a channelAgent) held(t *testing.T, args ...string) map[string][]string {
	t.Helper()
	var holds coordinatorHolds
	a.answers(t, &holds, append([]string{"holds"}, args...)...)
	held := map[string][]string{}
	for _, agent := range holds.Holds {
		for _, line := range agent.Lines {
			held[agent.Agent] = append(held[agent.Agent], line.Text)
		}
	}
	return held
}

func wantSame(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: %q; want %q", what, got, want)
	}
}

// Each soul of the list has its own channel. An agent reads its own soul's, and
// with --soul another's; one whose soul is not in the list has the first's.
func TestCoordinatorsOfEachSoulHaveTheirOwnChannel(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner", "assistant")
	planner, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	assistant, next := o.agentOf(t, "assistant", "assistant-1", true), o.agentOf(t, "assistant", "assistant-2", true)
	lead := o.agentOf(t, "lead", "lead-1", true)
	o.answer(t, "rows", []any{row("planner-1", "idle"), row("assistant-1", "idle"), row("lead-1", "idle")})
	planner.says(t, "post", "The page", "--thread", threadA)
	assistant.says(t, "post", "The trip", "--thread", threadB)
	lead.says(t, "post", "The release")
	assistant.says(t, "post", "The letter")

	// With no flag, an agent of the first soul sees no line of the second.
	wantSame(t, "a planner's read", second.texts(t), []string{"The page", "The release"})
	wantSame(t, "a planner's read --all", second.texts(t, "--all"), []string{"The page", "The release"})
	wantSame(t, "an assistant's read", next.texts(t), []string{"The trip", "The letter"})
	wantSame(t, "an assistant's read --all", next.texts(t, "--all"), []string{"The trip", "The letter"})
	wantSame(t, "a lead's read --all", lead.texts(t, "--all"), []string{"The page", "The release"})
	wantSame(t, "a planner's holds", second.held(t), map[string][]string{"planner-1": {"The page"}, "lead-1": {"The release"}})
	wantSame(t, "an assistant's holds", next.held(t), map[string][]string{"assistant-1": {"The trip", "The letter"}})

	// With --soul it sees that soul's lines alone.
	wantSame(t, "a planner's holds --soul assistant", second.held(t, "--soul", "assistant"), map[string][]string{"assistant-1": {"The trip", "The letter"}})
	wantSame(t, "an assistant's holds --soul planner", next.held(t, "--soul", "planner"), map[string][]string{"planner-1": {"The page"}, "lead-1": {"The release"}})
	if out := second.says(t, "read", "--soul", "assistant", "--limit", "1"); !strings.HasPrefix(out, "1 older line not shown: aweb coordinators read --all --limit 2 --soul assistant shows them.\n") || !strings.HasSuffix(out, "  assistant-1  took  \"The letter\"\n") {
		t.Fatalf("a first read of another soul's channel, with a limit: %q", out)
	}
	wantSame(t, "read --soul --all", second.texts(t, "--soul", "assistant", "--all"), []string{"The trip", "The letter"})

	// What it read of one channel says nothing of another one.
	assistant.says(t, "post", "The bill")
	planner.says(t, "post", "The export")
	wantSame(t, "a planner's next read", second.texts(t), []string{"The export"})
	wantSame(t, "its next read --soul assistant", second.texts(t, "--soul", "assistant"), []string{"The bill"})
	wantSame(t, "its read --soul planner, its own", second.texts(t, "--soul", "planner"), []string{})
	wantSame(t, "an assistant's next read", next.texts(t), []string{"The bill"})

	// A done line ends what its agent took, in its own channel.
	assistant.says(t, "post", "The trip is booked", "--thread", threadB, "--done")
	wantSame(t, "after a done line", second.held(t, "--soul", "assistant"), map[string][]string{"assistant-1": {"The letter", "The bill"}})

	// One soul, or none, is the one channel for all.
	every := []string{"The page", "The trip", "The release", "The letter", "The bill", "The export", "The trip is booked"}
	for _, souls := range [][]string{{""}, {"planner"}} {
		o.names(t, souls...)
		wantSame(t, "read --all with the setting "+souls[0], next.texts(t, "--all"), every)
	}
}

// What an agent's record names its soul, beside the names that the
// organisation's file gives it.
func TestCoordinatorsChannelOfASoul(t *testing.T) {
	for _, test := range []struct {
		name, soul string
		is         bool
	}{
		{"planner", "planner", true},
		{"planner", "souls/planner", true},
		{"planner", "assistant", false},
		{"acme-team--planner", "acme.team/planner", true},
		{"acme-team--planner", "planner", true},
		{"acme-team--planner", "other.team/planner", false},
		{"acme-team--planner", "souls/planner", false},
		{"my-planner", "planner", false},
	} {
		if is := isNameOf(test.name, test.soul); is != test.is {
			t.Errorf("an agent of %s is of %s: %t", test.name, test.soul, is)
		}
	}
	souls := []string{"souls/planner", "acme.team/assistant"}
	for name, want := range map[string]string{"planner": souls[0], "acme-team--assistant": souls[1], "lead": souls[0]} {
		if got := soulIn(souls, name); got != want {
			t.Errorf("an agent of %s acts for %s; want %s", name, got, want)
		}
	}
}

// A soul that the list does not name is refused, and an agent writes in no
// other soul's channel. Nothing is written, and nothing is started.
func TestCoordinatorsSoulRefusals(t *testing.T) {
	o := newCoordinatorsOrg(t, "souls/planner", "assistant")
	agent := o.agent(t, "planner-1", true)
	refused := func(t *testing.T, code string, args ...string) {
		t.Helper()
		exit, out, _ := agent.run(append(args, "--json")...)
		var answer struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal([]byte(out), &answer); err != nil || exit != 2 || answer.Error.Code != code {
			t.Fatalf("%q: exit %d, %q, %v; want exit 2 and %s", args, exit, out, err, code)
		}
	}
	for _, soul := range []string{"lead", "other/planner", ""} {
		for _, args := range [][]string{{"read"}, {"read", "--all"}, {"holds"}, {"warm"}, {"warm", "--ensure"}} {
			refused(t, "soul_unknown", append(args, "--soul", soul)...)
		}
	}
	for _, args := range [][]string{{"post", "The page"}, {"take", "The page"}} {
		if exit, out, errOut := agent.run(append(args, "--soul", "assistant")...); exit != 2 || out != "" || !strings.Contains(errOut, "unknown flag: --soul") {
			t.Fatalf("%q --soul: exit %d, %q, %q", args, exit, out, errOut)
		}
	}
	o.names(t, "")
	for _, args := range [][]string{{"read"}, {"holds"}, {"warm"}, {"warm", "--ensure"}} {
		refused(t, "soul_unknown", append(args, "--soul", "planner")...)
	}
	if _, err := os.Stat(filepath.Join(o.folder, ".aweb-coordinators")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused command wrote something: %v", err)
	}
	if cursors, err := filepath.Glob(filepath.Join(agent.home, ".aweb-coordinators-cursor*")); err != nil || len(cursors) != 0 {
		t.Fatalf("a refused read moved a cursor: %q, %v", cursors, err)
	}
	if spawns := o.spawns(t); len(spawns) != 0 {
		t.Fatalf("a refused command started %q", spawns)
	}
	// Whose channel it is, only a valid file says. A post needs no channel.
	o.answer(t, "definition", map[string]any{"valid": false, "problems": []any{map[string]any{"pointer": "", "line": nil, "message": "wrong"}}, "definition": nil})
	for _, command := range []string{"read", "holds", "warm"} {
		refused(t, "definition_invalid", command)
	}
	agent.says(t, "post", "The page")
	// The list's own name and the soul's last name are both the soul's.
	o.names(t, "souls/planner", "assistant")
	for _, soul := range []string{"souls/planner", "planner", "assistant"} {
		if out := agent.says(t, "warm", "--soul", soul); out != "There is no warm coordinator.\n" {
			t.Fatalf("--soul %s: %q", soul, out)
		}
	}
}

// Each soul of the list has one warm agent, with a record of its own. An agent
// that takes work ends its own soul's alone, and starts that soul's next one.
func TestCoordinatorsKeepOneWarmAgentForEachSoul(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner", "assistant")
	planner := o.agent(t, "planner-1", true)
	warmOf := func(soul string) string {
		t.Helper()
		var now warmAnswer
		planner.answers(t, &now, "warm", "--soul", soul)
		if now.Warm == nil {
			return ""
		}
		if now.Warm.Soul != soul {
			t.Fatalf("the warm agent of %s is of %s", soul, now.Warm.Soul)
		}
		return now.Warm.Agent
	}
	record := func(name string) string {
		t.Helper()
		return string(mustRead(t, filepath.Join(o.folder, ".aweb-coordinators", name)))
	}

	// One of each, and a second --ensure of each starts none.
	for _, args := range [][]string{{"warm", "--ensure"}, {"warm", "--ensure", "--soul", "assistant"}, {"warm", "--ensure", "--soul", "planner"}, {"warm", "--ensure", "--soul", "assistant"}} {
		planner.says(t, args...)
	}
	spawns := o.spawns(t)
	if len(spawns) != 2 || spawns[0][1] != "planner" || spawns[1][1] != "assistant" {
		t.Fatalf("it started %q", spawns)
	}
	first, other := spawns[0][5], spawns[1][5]
	if warmOf("planner") != first || warmOf("assistant") != other || !strings.HasPrefix(other, "assistant-") {
		t.Fatalf("warm: %s and %s; started %s and %s", warmOf("planner"), warmOf("assistant"), first, other)
	}
	if task := string(mustRead(t, filepath.Join(o.answers, "task"))); !strings.HasPrefix(task, "You are the warm agent of your soul, assistant, in team main.\n") {
		t.Fatalf("the task of the second soul's warm agent: %q", task)
	}
	for _, file := range []string{"warm.json", "warm.lock", "warm-assistant.json", "warm-assistant.lock"} {
		if info, err := os.Stat(filepath.Join(o.folder, ".aweb-coordinators", file)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v; want mode 600", file, info, err)
		}
	}
	// With no flag an agent asks for its own soul, and one of no soul of the
	// list for the first.
	assistant, lead := o.agentOf(t, "assistant", other, true), o.agentOf(t, "lead", "lead-1", true)
	if out := assistant.says(t, "warm"); out != "The warm coordinator is "+other+" (idle).\n" {
		t.Fatalf("an assistant's warm: %q", out)
	}
	if out := lead.says(t, "warm"); out != "The warm coordinator is "+first+" (idle).\n" {
		t.Fatalf("a lead's warm: %q", out)
	}

	// The assistant's warm agent takes a thing: the planner's stays, and its
	// record is not written.
	before := record("warm.json")
	var took warmAnswer
	assistant.answers(t, &took, "take", "The trip", "--thread", threadB)
	if took.Warm == nil || took.Warm.Soul != "assistant" || took.Warm.Agent == other || !*took.Started {
		t.Fatalf("an assistant's take: %+v", took)
	}
	if warmOf("planner") != first || warmOf("assistant") != took.Warm.Agent || record("warm.json") != before || len(o.spawns(t)) != 3 {
		t.Fatalf("after an assistant's take: %s and %s, %d starts, %s", warmOf("planner"), warmOf("assistant"), len(o.spawns(t)), record("warm.json"))
	}

	// The same the other way, and an agent of no soul of the list ends nobody's.
	before = record("warm-assistant.json")
	lead.says(t, "take", "The release")
	if warmOf("planner") != first || len(o.spawns(t)) != 3 {
		t.Fatalf("after a lead's take: %s, %d starts", warmOf("planner"), len(o.spawns(t)))
	}
	var next warmAnswer
	o.agent(t, first, true).answers(t, &next, "take", "The page", "--thread", threadA)
	if next.Warm == nil || next.Warm.Soul != "planner" || next.Warm.Agent == first || warmOf("assistant") != took.Warm.Agent || record("warm-assistant.json") != before {
		t.Fatalf("a planner's take: %+v, and the assistant's is %s", next, warmOf("assistant"))
	}

	// A program that is no agent reads each, and the first with no --soul.
	for soul, want := range map[string]string{"": next.Warm.Agent, "planner": next.Warm.Agent, "assistant": took.Warm.Agent} {
		args := []string{"coordinators", "warm", "--dir", o.folder, "--team", "main"}
		if soul != "" {
			args = append(args, "--soul", soul)
		}
		var out, errOut bytes.Buffer
		if code := runCLI(args, &out, &errOut); code != 0 || out.String() != "The warm coordinator is "+want+" (idle).\n" {
			t.Fatalf("%q: exit %d, %q, %q", args, code, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"coordinators", "warm", "--dir", o.folder, "--team", "main", "--soul", "lead", "--json"}, &out, &errOut); code != 2 || !strings.Contains(out.String(), `"code":"soul_unknown"`) {
		t.Fatalf("a soul that is not in the list: exit %d, %q", code, out.String())
	}
}

// A start of one soul's warm agent holds up no other soul's: the planner's
// start is not over when the assistant's is asked for, and ends after it.
func TestCoordinatorsWarmEnsureOfOneSoulWaitsForNoOther(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner", "assistant")
	planner, assistant := o.agent(t, "planner-1", true), o.agentOf(t, "assistant", "assistant-1", true)
	hold := filepath.Join(o.answers, "hold-planner")
	o.answer(t, "hold-planner", true)
	release := func() { _ = os.Remove(hold) }
	t.Cleanup(release)
	ensure := func(agent channelAgent) chan string {
		said := make(chan string, 1)
		go func() {
			_, out, errOut := agent.run("warm", "--ensure")
			said <- out + errOut
		}()
		return said
	}
	started := func(said string, soul string) {
		t.Helper()
		if !strings.HasPrefix(said, "Started the warm coordinator "+soul+"-") {
			t.Fatalf("warm --ensure of %s: %q", soul, said)
		}
	}
	first := ensure(planner)
	deadline := time.Now().Add(30 * time.Second)
	for len(o.spawns(t)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the planner's start did not begin")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case said := <-ensure(assistant):
		started(said, "assistant")
	case <-time.After(30 * time.Second):
		t.Fatal("the assistant's start waits for the planner's")
	}
	select {
	case said := <-first:
		t.Fatalf("the planner's start was not held: %q", said)
	default:
	}
	release()
	started(<-first, "planner")
}

// The organisation's file can change while a caller waits for the lock. What it
// says after the wait counts: a soul that is turned off gets no agent, and one
// whose record has another place now is started under that place's lock.
func TestCoordinatorsWarmEnsureReadsTheFileAgainAfterItsWait(t *testing.T) {
	for _, test := range []struct {
		name string
		// lock is the one that the caller waits for, and after the souls that
		// the file names when it is free.
		args  []string
		lock  string
		after []string
		exit  int
		said  string
		// files is what is in the store then, beside that lock.
		files []string
	}{
		{"the key is gone", nil, "warm.lock", []string{""}, 0, "off: ", nil},
		{"the soul is taken out", []string{"--soul", "assistant"}, "warm-assistant.lock", []string{"planner"}, 2, `"assistant"`, nil},
		{"another order", nil, "warm.lock", []string{"assistant", "planner"}, 0, "Started the warm coordinator planner-", []string{"warm-planner.json", "warm-planner.lock"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := newCoordinatorsOrg(t, "planner", "assistant")
			agent := o.agent(t, "planner-1", true)
			store, reads := filepath.Join(o.folder, ".aweb-coordinators"), filepath.Join(o.answers, "definition-reads")
			lock, err := awconfig.LockExclusive(filepath.Join(store, test.lock))
			if err != nil {
				t.Fatal(err)
			}
			held := true
			release := func() {
				if held {
					held = false
					if err := lock.Close(); err != nil {
						t.Error(err)
					}
				}
			}
			t.Cleanup(release)
			if err := os.WriteFile(reads, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			type result struct {
				exit int
				said string
			}
			ended := make(chan result, 1)
			go func() {
				exit, out, errOut := agent.run(append([]string{"warm", "--ensure"}, test.args...)...)
				ended <- result{exit, out + errOut}
			}()
			// The caller has read the file, and does not get past the lock.
			for deadline := time.Now().Add(30 * time.Second); len(mustRead(t, reads)) == 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("warm --ensure did not read the file")
				}
			}
			o.names(t, test.after...)
			release()
			var got result
			select {
			case got = <-ended:
			case <-time.After(30 * time.Second):
				t.Fatal("warm --ensure did not end")
			}
			if got.exit != test.exit || !strings.Contains(got.said, test.said) {
				t.Fatalf("exit %d, %q; want exit %d and %q", got.exit, got.said, test.exit, test.said)
			}
			starts := 0
			if test.files != nil {
				starts = 1
			}
			if spawns := o.spawns(t); len(spawns) != starts {
				t.Fatalf("it started %q", spawns)
			}
			entries, err := os.ReadDir(store)
			if err != nil {
				t.Fatal(err)
			}
			files := []string(nil)
			for _, entry := range entries {
				if entry.Name() != test.lock {
					files = append(files, entry.Name())
				}
			}
			wantSame(t, "the store", files, test.files)
		})
	}
}

// The files that an older client left are read as they are, with no step
// before. What an older client writes later is read too.
func TestCoordinatorsReadTheStoreOfAnOlderClient(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner", "assistant")
	dir := filepath.Join(o.folder, ".aweb-coordinators")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	line := func(soul, agent, text string) string {
		return `{"v":1,"at":"2026-01-02T02:04:05Z","agent":"` + agent + `","soul":"` + soul + `","kind":"took","text":"` + text + `","thread":null,"task":null}` + "\n"
	}
	lines := line("planner", "planner-2", "The page") + line("assistant", "assistant-1", "The trip") + line("lead", "lead-1", "The release")
	const record = `{"v":1,"teams":{"main":{"agent":"planner-0000aa","soul":"planner","at":"2026-01-02T02:04:05Z"},"other":{"agent":"planner-0000bb","soul":"planner","at":"2026-01-02T02:04:05Z"}}}` + "\n"
	write("lines.jsonl", lines)
	write("warm.json", record)
	o.answer(t, "rows", []any{row("planner-0000aa", "idle"), row("planner-2", "idle"), row("assistant-1", "idle"), row("lead-1", "idle")})
	planner, assistant := o.agent(t, "planner-1", true), o.agentOf(t, "assistant", "assistant-1", true)

	wantSame(t, "a planner's first read", planner.texts(t), []string{"The page", "The release"})
	wantSame(t, "read --soul assistant", planner.texts(t, "--soul", "assistant"), []string{"The trip"})
	if out := planner.says(t, "warm", "--ensure"); out != "The warm coordinator is planner-0000aa (idle).\n" {
		t.Fatalf("the planner's warm agent of an older client: %q", out)
	}
	if out := assistant.says(t, "warm"); out != "There is no warm coordinator.\n" {
		t.Fatalf("the assistant has none yet: %q", out)
	}
	assistant.says(t, "warm", "--ensure")
	if spawns := o.spawns(t); len(spawns) != 1 || spawns[0][1] != "assistant" {
		t.Fatalf("it started %q", spawns)
	}
	if got := string(mustRead(t, filepath.Join(dir, "warm.json"))); got != record || o.lines(t) != lines {
		t.Fatalf("the older client's files were changed: %q, %q", got, o.lines(t))
	}

	// An older client's agent of the second soul posts: its line is in its own
	// soul's channel, and a done line of the newer client ends it.
	write("lines.jsonl", lines+line("assistant", "assistant-1", "The letter"))
	wantSame(t, "a planner's next read", planner.texts(t), []string{})
	wantSame(t, "what the assistant holds", assistant.held(t), map[string][]string{"assistant-1": {"The trip", "The letter"}})
	assistant.says(t, "post", "Both are done", "--done")
	wantSame(t, "after a done line", assistant.held(t), map[string][]string{})

	// An older client's take leaves warm.json with no record of its team. The
	// assistant's record is not in it.
	write("warm.json", `{"v":1,"teams":{}}`+"\n")
	var now warmAnswer
	assistant.answers(t, &now, "warm")
	if now.Warm == nil || now.Warm.Agent != o.spawns(t)[0][5] {
		t.Fatalf("the assistant's warm agent, after an older client's take: %+v", now)
	}
}

// Another order of the list, or a soul less, starts no second warm agent of a
// soul, and a soul never answers with the warm agent of another one.
func TestCoordinatorsWarmAgentsStayWithAnotherList(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner", "assistant")
	agent := o.agent(t, "planner-1", true)
	ensured := func(soul string) (string, bool) {
		t.Helper()
		var now warmAnswer
		agent.answers(t, &now, "warm", "--ensure", "--soul", soul)
		if now.Warm == nil || now.Warm.Soul != soul {
			t.Fatalf("warm --ensure --soul %s: %+v", soul, now)
		}
		return now.Warm.Agent, *now.Started
	}
	planner, _ := ensured("planner")
	assistant, _ := ensured("assistant")
	stay := func(what string, souls ...string) {
		t.Helper()
		for _, soul := range souls {
			if name, started := ensured(soul); started || (name != planner && name != assistant) {
				t.Fatalf("%s: warm --ensure --soul %s gave %s, started %t", what, soul, name, started)
			}
		}
	}
	o.names(t, "assistant", "planner")
	stay("another order", "assistant", "planner")

	// A take in that order ends its own soul's alone.
	var took warmAnswer
	o.agentOf(t, "assistant", assistant, true).answers(t, &took, "take", "The trip")
	assistant = took.Warm.Agent
	stay("after a take", "assistant", "planner")
	o.names(t, "assistant")
	stay("one soul less", "assistant")
	o.names(t, "planner", "assistant")
	stay("the first order again", "planner", "assistant")
	if spawns := o.spawns(t); len(spawns) != 3 {
		t.Fatalf("%d starts: %q", len(spawns), spawns)
	}

	// The file names another soul in place of the one before: the record of
	// that one is not the new soul's.
	other := newCoordinatorsOrg(t, "planner")
	agent = other.agent(t, "planner-1", true)
	planner, _ = ensured("planner")
	other.names(t, "assistant")
	if out := agent.says(t, "warm"); out != "There is no warm coordinator.\n" {
		t.Fatalf("a soul in place of another: %q", out)
	}
	if name, started := ensured("assistant"); !started || name == planner {
		t.Fatalf("a soul in place of another: %s, started %t", name, started)
	}
}
