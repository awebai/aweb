//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// programWorld is an organisation on the stack's real services, with its
// person signed in on this machine, and the real pair of client and framework:
// what `aweb program add` runs in.
type programWorld struct {
	ctx     context.Context
	founder foundedWorld
	// person is the test person's ID, and team the ID of the team main.
	person, team string
	// client is aweb, which is this test binary; env makes it that. pair is
	// the folder of the framework that it runs, and of the aweb beside it that
	// the framework runs.
	client, pair string
	env          []string
	// proxy stands before the team's service.
	proxy *idProxy
}

// programSeatAnswer is what `aweb program add --json` answers of a seat.
type programSeatAnswer struct {
	Status       string `json:"status"`
	Name         string `json:"name"`
	Team         string `json:"team"`
	TeamID       string `json:"team_id"`
	Person       string `json:"person"`
	AgentType    string `json:"agent_type"`
	AddedByAgent string `json:"added_by_agent"`
	Home         string `json:"home"`
	IdentityHome string `json:"identity_home"`
	Key          string `json:"key"`
}

func newProgramWorld(t *testing.T, ctx context.Context, env ...string) programWorld {
	t.Helper()
	t.Setenv(standinghome.EnvVar, "")
	os.Unsetenv(standinghome.EnvVar)
	t.Setenv("AWEB_IDENTITY_HOME", "")
	os.Unsetenv("AWEB_IDENTITY_HOME")
	proxy := &idProxy{mount: "/api"}
	origin := eventsProxyServing(t, proxy.serve)
	founder := newFoundedWorld(t, ctx, append(env, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))...)
	proxy.backend = strings.TrimSuffix(founder.stack.ServerListenerURL, "/api")
	resolver := founder.stack.TXTResolver()
	selection, _ := selectedFounder(t, founder)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if machine, err := executeMachineAdd(ctx, person, selection.Registry, resolver); err != nil || machine.Status != "added" {
		t.Fatalf("the person's machine: %+v, %v", machine, err)
	}
	team := awid.BuildTeamID(founder.domain, orgcreate.MainTeam)
	authority := founderTeamAuthority(founder.home, resolver)
	if _, err := registerTeamWithService(ctx, team, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := setTeamServer(ctx, orgcreate.MainTeam, founder.domain, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}

	// The client proves its framework's digest, which takes no link, so it
	// gets a launcher that hands each command to the fixture's real pair.
	pair := fixtureFrameworkPair(t)
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	launcher := filepath.Join(pair, "launcher")
	script := "#!/bin/sh\nexec '" + node + "' '" + filepath.Join(pair, "framework", "aweb-framework") + "' \"$@\"\n"
	if err := os.WriteFile(launcher, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	framework, err := json.Marshal(frameworktest.Write(t, launcher))
	if err != nil {
		t.Fatal(err)
	}
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// No agent runs the commands, whoever runs the test.
	callers := slices.DeleteFunc(callerEnvironment(), func(entry string) bool {
		return strings.HasPrefix(entry, "OATS_") || strings.HasPrefix(entry, "PI_AGENT_")
	})
	w := programWorld{ctx: ctx, founder: founder, person: selection.ID, team: team, client: client, pair: pair, proxy: proxy,
		env: append(callers, clientZoneEnv+"="+founder.stack.zoneAddress(), clientFrameworkEnv+"="+string(framework))}
	w.asPerson(t, "team", "connect", "--team", team, "--service", founder.stack.ServerURL).ok(t, &struct{}{})
	return w
}

// asPerson runs `aweb args...` as the test person.
func (w programWorld) asPerson(t *testing.T, args ...string) awebRun {
	t.Helper()
	return w.aweb(t, append(args, "--human", w.person, "--human-domain", w.founder.domain, "--json")...)
}

// as runs `aweb args...` as the identity whose home is home.
func (w programWorld) as(t *testing.T, home string, args ...string) awebRun {
	t.Helper()
	return w.aweb(t, append([]string{"--identity-home", home, "--json"}, args...)...)
}

// members are the names of the team's members whose name is name, as the
// registry has them now, and their labels at the service.
func (w programWorld) members(t *testing.T, home, name string) (registered int, labels []string) {
	t.Helper()
	defer withTeamServiceResolver(w.founder.stack.TXTResolver())()
	listed, err := executeTeamMembers(w.ctx, resolvedHome(t, home), w.team, "", false, teamServiceResolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range listed.Members {
		if member.Alias == name {
			registered++
		}
	}
	client, _, err := newTeamClient(w.ctx, resolvedHome(t, home), w.team)
	if err != nil {
		t.Fatal(err)
	}
	agents, err := client.ListAgents(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range agents.Agents {
		if agent.Alias == name {
			labels = append(labels, agent.AgentType)
		}
	}
	return registered, labels
}

// command is `aweb args...` in the organisation's directory, in a session of
// its own, so that a test can stop all that it started.
func (w programWorld) command(args ...string) *exec.Cmd {
	cmd := exec.CommandContext(w.ctx, w.client, args...)
	cmd.Dir, cmd.Env = w.founder.directory, w.env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

// aweb runs `aweb args...` in the organisation's directory.
func (w programWorld) aweb(t *testing.T, args ...string) awebRun {
	t.Helper()
	return w.run(t, w.command(args...))
}

func (w programWorld) run(t *testing.T, cmd *exec.Cmd) awebRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exited *exec.ExitError
	if err != nil && !errors.As(err, &exited) {
		t.Fatalf("run aweb %v: %v", cmd.Args[1:], err)
	}
	return awebRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: cmd.ProcessState.ExitCode()}
}

// ok decodes the answer of a run that must succeed into v.
func (r awebRun) ok(t *testing.T, v any) {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d\n%s\n%s", r.exit, r.stdout, r.stderr)
	}
	if err := json.Unmarshal(r.stdout, v); err != nil {
		t.Fatalf("%v: %s", err, r.stdout)
	}
}

// refused is the code of a run that must fail, from its JSON answer.
func (r awebRun) refused(t *testing.T) (code, message string) {
	t.Helper()
	var answer struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if r.exit == 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.Error.Code == "" {
		t.Fatalf("not a refusal: exit %d\n%s\n%s", r.exit, r.stdout, r.stderr)
	}
	return answer.Error.Code, answer.Error.Message
}

// program runs `aweb program args... --json`, which must succeed, and decodes
// its result into v.
func (w programWorld) program(t *testing.T, v any, args ...string) {
	t.Helper()
	var answer struct {
		OK     bool
		Result json.RawMessage
	}
	w.aweb(t, append(append([]string{"program"}, args...), "--json")...).ok(t, &answer)
	if !answer.OK {
		t.Fatalf("aweb program %v: not ok", args)
	}
	if err := json.Unmarshal(answer.Result, v); err != nil {
		t.Fatal(err)
	}
}

// programThread is what a send answers.
type programThread struct {
	Result         string `json:"result"`
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

// `aweb program add` makes one seat, which says that it is a program's, starts
// nothing, and keeps its key for the user alone. The seat sends mail to its
// person and to nobody else, and a send that runs again sends nothing. When
// the program is removed, its membership ends, and the name can be used again.
func TestAProgramsSeatSendsToItsPersonAndEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newProgramWorld(t, ctx)
	// An agent of the same person on the same machine.
	agent := founderSeatStart(t, ctx, w.founder, w.team, nil)("agent", "false", routeFounderHome)
	if !agent.Result.OK {
		t.Fatalf("the agent's seat: %+v", agent)
	}
	agentHome := filepath.Join(agent.Home, programSeatHome)
	programs := filepath.Join(w.founder.directory, "programs")

	for _, c := range []struct {
		code string
		args []string
	}{
		{"E_TEAM_NOT_ELIGIBLE", []string{"add", "reminders", "--team", "admin"}},
		{"E_TEAM_UNKNOWN", []string{"add", "reminders", "--team", "other"}},
		{"E_PROGRAM_UNKNOWN", []string{"remove", "reminders"}},
	} {
		if code, message := w.aweb(t, append(append([]string{"program"}, c.args...), "--json")...).refused(t); code != c.code {
			t.Fatalf("aweb program %v: %s: %s; want %s", c.args, code, message, c.code)
		}
	}
	requireNoFile(t, programs)
	// The name of a member is taken, and the refusal makes no seat.
	if code, message := w.aweb(t, "program", "add", "agent", "--json").refused(t); code != "E_INSTANCE_NAME_TAKEN" {
		t.Fatalf("the name of an agent: %s: %s", code, message)
	}
	requireNoFile(t, filepath.Join(programs, "agent"))

	run := w.aweb(t, "program", "add", "reminders", "--team", "main", "--json")
	var added struct{ Result programSeatAnswer }
	run.ok(t, &added)
	seat := added.Result
	home := filepath.Join(programs, "reminders")
	if want := (programSeatAnswer{Status: "added", Name: "reminders", Team: "main", TeamID: w.team, Person: w.person, AgentType: "program",
		Home: home, IdentityHome: filepath.Join(home, programSeatHome), Key: filepath.Join(home, programSeatHome, "signing.key")}); seat != want {
		t.Fatalf("add answered %+v\nwant %+v", seat, want)
	}

	t.Run("its files are for the user alone, and none is an agent's", func(t *testing.T) {
		key, err := os.ReadFile(seat.Key)
		if err != nil {
			t.Fatal(err)
		}
		secret := ""
		for _, line := range strings.Split(string(key), "\n") {
			if line != "" && !strings.HasPrefix(line, "---") {
				secret = line
			}
		}
		if secret == "" || strings.Contains(string(run.stdout)+string(run.stderr), secret) {
			t.Fatalf("add printed the key, or the key file is empty")
		}
		for path, mode := range map[string]os.FileMode{programs: 0o700, seat.Home: 0o700, seat.IdentityHome: 0o700, seat.Key: 0o600,
			filepath.Join(home, "seat.json"): 0o600, filepath.Join(seat.IdentityHome, standinghome.ProgramFile): 0o600} {
			info, err := os.Lstat(path)
			if err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v, %v; want %v", path, info.Mode().Perm(), err, mode)
			}
		}
		for path, entry := range treeOf(t, home) {
			if path != seat.Key && strings.Contains(entry, secret) {
				t.Errorf("%s holds the key", path)
			}
		}
		if names := entriesOf(t, home); !slices.Equal(names, []string{".aweb-seat-binding-v1", programSeatHome, "seat.json"}) {
			t.Errorf("the program's folder holds %v", names)
		}
		if ignored, err := os.ReadFile(filepath.Join(programs, ".gitignore")); err != nil || !strings.HasSuffix(string(ignored), "\n*\n") {
			t.Errorf("programs/.gitignore: %q, %v", ignored, err)
		}
	})

	t.Run("its label is program, and aweb status names no agent", func(t *testing.T) {
		registered, labels := w.members(t, agentHome, "reminders")
		if registered != 1 || !slices.Equal(labels, []string{"program"}) {
			t.Fatalf("%d members named reminders, labels %v", registered, labels)
		}
		if _, labels := w.members(t, agentHome, "agent"); !slices.Equal(labels, []string{"agent"}) {
			t.Fatalf("the agent's labels: %v", labels)
		}
		var status struct{ Agents []json.RawMessage }
		w.aweb(t, "status", "--json").ok(t, &status)
		if len(status.Agents) != 0 {
			t.Fatalf("aweb status names %s", status.Agents)
		}
	})

	t.Run("a second add makes nothing", func(t *testing.T) {
		before := treeOf(t, programs)
		var again programSeatAnswer
		w.program(t, &again, "add", "reminders")
		want := seat
		want.Status = "exists"
		if again != want {
			t.Fatalf("the second add answered %+v", again)
		}
		if after := treeOf(t, programs); !maps.Equal(before, after) {
			t.Fatalf("the second add changed the files")
		}
		if registered, labels := w.members(t, agentHome, "reminders"); registered != 1 || len(labels) != 1 {
			t.Fatalf("%d members, %d at the service", registered, len(labels))
		}
		var listed struct {
			Programs []struct{ Name, Team, Person, State, Home string }
		}
		w.program(t, &listed, "list")
		if len(listed.Programs) != 1 || listed.Programs[0] != (struct{ Name, Team, Person, State, Home string }{"reminders", "main", w.person, "ready", home}) {
			t.Fatalf("the list: %+v", listed)
		}
	})

	send := func(args ...string) awebRun {
		t.Helper()
		return w.as(t, seat.IdentityHome, append([]string{"mail", "send"}, args...)...)
	}
	started := func(t *testing.T) []startedThread {
		t.Helper()
		var answer startedThreads
		w.as(t, seat.IdentityHome, "mail", "threads", "--started").ok(t, &answer)
		if answer.Threads == nil {
			t.Fatal("the list of threads is null, not empty")
		}
		return answer.Threads
	}
	// The person's threads and mails from reminders: the mails of each thread,
	// by its ID.
	reads := func(t *testing.T, conversation string) (from, bodies []string) {
		t.Helper()
		var page struct {
			Messages []struct {
				FromAlias string `json:"from_alias"`
				Body      string
			}
		}
		w.asPerson(t, "mail", "show", "--conversation-id", conversation).ok(t, &page)
		for _, m := range page.Messages {
			from, bodies = append(from, m.FromAlias), append(bodies, m.Body)
		}
		return from, bodies
	}

	var first programThread
	t.Run("a send that runs again sends nothing", func(t *testing.T) {
		if threads := started(t); len(threads) != 0 {
			t.Fatalf("a new seat started %+v", threads)
		}
		apart := secondApart{}
		inNextSecond := func(args ...string) awebRun {
			t.Helper()
			apart.wait()
			defer apart.done()
			return send(args...)
		}
		opening := []string{"--to-did", w.person, "--subject", "Reminders", "--body", "Water the plants", "--message-id", newMessageID(t)}
		var again programThread
		inNextSecond(opening...).ok(t, &first)
		inNextSecond(opening...).ok(t, &again)
		if first.Result != "sent" || again.Result != "sent_before" || again.MessageID != first.MessageID || again.ConversationID != first.ConversationID {
			t.Fatalf("the send: %+v; run again: %+v", first, again)
		}
		// The thread goes on, with an ID that the seat reads from the service.
		threads := started(t)
		if len(threads) != 1 || threads[0].ConversationID != first.ConversationID || threads[0].Subject != "Reminders" || threads[0].StartedAt == "" {
			t.Fatalf("the threads that the seat started: %+v", threads)
		}
		next := []string{"--conversation-id", threads[0].ConversationID, "--body", "Call the bank", "--message-id", newMessageID(t)}
		inNextSecond(next...).ok(t, &again)
		if again.Result != "sent" {
			t.Fatalf("the second reminder: %+v", again)
		}
		inNextSecond(next...).ok(t, &again)
		if again.Result != "sent_before" {
			t.Fatalf("the second reminder, run again: %+v", again)
		}
		if from, bodies := reads(t, first.ConversationID); !slices.Equal(from, []string{"reminders", "reminders"}) || !slices.Equal(bodies, []string{"Water the plants", "Call the bank"}) {
			t.Fatalf("the person reads %v from %v", bodies, from)
		}
	})

	t.Run("each name of the person reaches them", func(t *testing.T) {
		for _, to := range [][]string{{"--to", "founder"}, {"--to-address", w.founder.domain + "/founder"}} {
			var sent programThread
			send(append(to, "--subject", "Reminders", "--body", "By "+to[0])...).ok(t, &sent)
			if from, bodies := reads(t, sent.ConversationID); !slices.Equal(from, []string{"reminders"}) || !slices.Equal(bodies, []string{"By " + to[0]}) {
				t.Fatalf("%v: the person reads %v from %v", to, bodies, from)
			}
		}
	})

	// Threads that others started: the agent and the person write to the seat,
	// and the agent writes to the person.
	threadOf := func(run awebRun) string {
		t.Helper()
		var sent programThread
		run.ok(t, &sent)
		return sent.ConversationID
	}
	fromAgent := threadOf(w.as(t, agentHome, "mail", "send", "--to", "reminders", "--subject", "Hello", "--body", "Hello"))
	fromPerson := threadOf(w.asPerson(t, "mail", "send", "--to", "reminders", "--subject", "Hello", "--body", "Hello"))
	notItsOwn := threadOf(w.as(t, agentHome, "mail", "send", "--to", "founder", "--subject", "Work", "--body", "I start"))

	t.Run("no other recipient and no other thread", func(t *testing.T) {
		agentKey := didKeyOfHome(t, resolvedHome(t, agentHome))
		before, files := len(w.proxy.sent()), treeOf(t, programs)
		for _, args := range [][]string{
			{"--to", "agent"}, {"--to-did", agentKey}, {"--to", agentKey},
			{"--to-address", w.founder.domain + "/agent"}, {"--to", w.founder.domain + "/agent"},
			{"--to-address", "example.com/founder"},
			{"--to", "reminders"},
			{"--to-did", w.founder.person.Person.StableID},
		} {
			run := send(append(args, "--subject", "Reminders", "--body", "Hello")...)
			if args[1] == w.founder.person.Person.StableID {
				// A person who is no member of the team: the team does not know them.
				if run.exit == 0 {
					t.Errorf("a mail to a stranger was sent: %s", run.stdout)
				}
				continue
			}
			if code, message := run.refused(t); code != "program_seat_only" || run.exit != 2 {
				t.Errorf("mail send %v: exit %d, %s: %s", args, run.exit, code, message)
			}
		}
		for what, conversation := range map[string]string{"the agent's thread": fromAgent, "the person's thread": fromPerson, "a thread of others": notItsOwn, "no thread": newMessageID(t)} {
			run := send("--conversation-id", conversation, "--body", "Hello")
			if code, message := run.refused(t); code != "program_seat_only" || run.exit != 2 {
				t.Errorf("into %s: exit %d, %s: %s", what, run.exit, code, message)
			}
		}
		if sent := w.proxy.sent()[before:]; len(sent) != 0 {
			t.Fatalf("a refused send reached the service: %s", sent)
		}
		if after := treeOf(t, programs); !maps.Equal(files, after) {
			t.Error("a refused send changed the program's files")
		}
	})

	t.Run("the list of its threads is whole, or an error", func(t *testing.T) {
		threads := started(t)
		if len(threads) != 3 || threads[0].ConversationID != first.ConversationID {
			t.Fatalf("the threads that the seat started: %+v", threads)
		}
		for _, thread := range threads {
			if thread.ConversationID == fromAgent || thread.ConversationID == fromPerson {
				t.Fatalf("the list names a thread that the seat did not start: %+v", thread)
			}
		}
		// The agent's list is its own.
		var agents startedThreads
		w.as(t, agentHome, "mail", "threads", "--started").ok(t, &agents)
		if len(agents.Threads) != 2 {
			t.Fatalf("the threads that the agent started: %+v", agents)
		}
		for what, path := range map[string]string{"the list": "/v1/conversations", "a thread's first mail": "/v1/messages/conversations/"} {
			w.proxy.set(func(p *idProxy) { p.failPath = path })
			run := w.as(t, seat.IdentityHome, "mail", "threads", "--started")
			w.proxy.set(func(p *idProxy) { p.failPath = "" })
			if run.exit == 0 || strings.Contains(string(run.stdout), `"threads"`) {
				t.Errorf("%s could not be read: exit %d, %s", what, run.exit, run.stdout)
			}
		}
	})

	t.Run("no line of a thread, such as a state or a title", func(t *testing.T) {
		before := len(w.proxy.sent())
		for _, body := range []string{"state: working", "title: Another", "points: \n1. One"} {
			for _, into := range [][]string{{"--conversation-id", first.ConversationID}, {"--to", "founder", "--subject", "Reminders"}} {
				if code, message := send(append(into, "--body", body)...).refused(t); code != "program_seat_only" {
					t.Errorf("%v %q: %s: %s", into, body, code, message)
				}
			}
		}
		if sent := w.proxy.sent()[before:]; len(sent) != 0 {
			t.Fatalf("a line reached the service: %s", sent)
		}
	})

	t.Run("it does nothing else, however it is chosen", func(t *testing.T) {
		before := treeOf(t, programs)
		sends := len(w.proxy.sent())
		env := append(slices.Clone(w.env), standinghome.EnvVar+"="+seat.IdentityHome)
		for _, args := range [][]string{
			{"mail", "inbox"}, {"mail", "threads"}, {"mail", "show", "--conversation-id", first.ConversationID},
			{"mail", "ask", "--subject", "Which?", "--body", "Which one?", "--choice", "This", "--choice", "That"},
			{"mail", "state", "working", "--conversation-id", first.ConversationID}, {"mail", "resolve", first.ConversationID},
			{"mail", "reply", first.MessageID, "--body", "Hello"}, {"mail", "send", "--to", "founder", "--subject", "S", "--body", "B", "--human"},
			{"chat", "send-and-leave", "founder", "--body", "Hello"},
			{"spawn", "agent"}, {"status"}, {"retire", "agent"}, {"program", "list"}, {"program", "remove", "reminders"}, {"who"}, {"org", "show"},
		} {
			flagged := w.command(append([]string{"--identity-home", seat.IdentityHome}, append(slices.Clone(args), "--json")...)...)
			byEnv := w.command(append(slices.Clone(args), "--json")...)
			byEnv.Env = env
			inside := w.command(append(slices.Clone(args), "--json")...)
			inside.Dir = home
			for how, cmd := range map[string]*exec.Cmd{"by the flag": flagged, "by the environment": byEnv, "by the working directory": inside} {
				run := w.run(t, cmd)
				if code, message := run.refused(t); code != "program_seat_only" || run.exit != 2 {
					t.Errorf("aweb %v, the seat chosen %s: exit %d, %s: %s", args, how, run.exit, code, message)
				}
			}
		}
		if after := treeOf(t, programs); !maps.Equal(before, after) {
			t.Error("a refused command changed the program's files")
		}
		if n := len(w.proxy.sent()); n != sends {
			t.Errorf("refused commands sent %d mails", n-sends)
		}
	})

	t.Run("it ends, and its name can be used again", func(t *testing.T) {
		var removed struct{ Status, Name, Home string }
		w.program(t, &removed, "remove", "reminders")
		if removed != (struct{ Status, Name, Home string }{"removed", "reminders", home}) {
			t.Fatalf("remove answered %+v", removed)
		}
		requireNoFile(t, home)
		if names := entriesOf(t, programs); !slices.Equal(names, []string{".gitignore", ".reminders.ended.json"}) {
			t.Fatalf("the folder of the programs holds %v", names)
		}
		if registered, labels := w.members(t, agentHome, "reminders"); registered != 0 || len(labels) != 0 {
			t.Fatalf("a removed program is %d members, %v at the service", registered, labels)
		}
		var again programSeatAnswer
		w.program(t, &again, "add", "reminders")
		if again.Status != "added" {
			t.Fatalf("the program added again: %+v", again)
		}
		// It is another seat: it started none of the threads of the first.
		if threads := started(t); len(threads) != 0 {
			t.Fatalf("the new seat started %+v", threads)
		}
		if code, _ := send("--conversation-id", first.ConversationID, "--body", "Hello").refused(t); code != "program_seat_only" {
			t.Fatalf("the new seat into the old seat's thread: %s", code)
		}
	})
}

// entriesOf are the names in the directory dir, in order.
func entriesOf(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// killAt runs `aweb args...` and kills it at step, a command that the
// framework runs: before that command has run, or after it when done.
func (w programWorld) killAt(t *testing.T, step string, done bool, args ...string) {
	t.Helper()
	// The aweb that the framework runs: at that step it does the step or not,
	// says so, and waits to be killed.
	beside := filepath.Join(w.pair, "aweb")
	put := func(script string) {
		t.Helper()
		next := beside + ".next"
		if err := os.WriteFile(next, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, beside); err != nil {
			t.Fatal(err)
		}
	}
	run, reached := "", filepath.Join(canonicalDir(t), "reached")
	if done {
		run = "'" + w.client + "' \"$@\" >/dev/null\n  "
	}
	put("#!/bin/sh\ncase \" $* \" in *' " + step + " '*)\n  " + run + ": > '" + reached + "'\n  exec sleep 60 ;;\nesac\nexec '" + w.client + "' \"$@\"\n")
	cmd := w.command(args...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for there := false; !there; {
		select {
		case err := <-ended:
			t.Fatalf("aweb %v ended before the step %s: %v", args, step, err)
		case <-time.After(10 * time.Millisecond):
			_, err := os.Lstat(reached)
			there = err == nil
		}
	}
	// The session that this test started, and nothing else.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err == nil {
		t.Fatalf("the killed aweb %v ended well", args)
	}
	put("#!/bin/sh\nexec '" + w.client + "' \"$@\"\n")
}

// A run of `aweb program add` that is killed at any of its steps leaves a seat
// that sends nothing. The next add undoes it and makes the seat, so the name
// has one member and one key. Here the step has not run when the add dies.
func TestAProgramAddKilledBeforeAStepIsUndoneByTheNext(t *testing.T) { killedProgramAdds(t, false) }

// The same when the step has run, and the add dies before it knows what came
// of it.
func TestAProgramAddKilledAfterAStepIsUndoneByTheNext(t *testing.T) { killedProgramAdds(t, true) }

// killedProgramLimits lets a test make and end more seats in a minute than a
// person does.
const killedProgramLimits = "AWID_RATE_LIMITS=did_log=1000,did_key=1000,did_head=1000,did_full=1000,namespace_get=1000,address_get=1000," +
	"team_get=1000,team_list=1000,team_member_get=1000,certificate_list=1000,certificate_fetch=1000,certificate_status=1000,id_certificate_status=1000"

func killedProgramAdds(t *testing.T, done bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newProgramWorld(t, ctx, killedProgramLimits)
	agent := founderSeatStart(t, ctx, w.founder, w.team, nil)("agent", "false", routeFounderHome)
	if !agent.Result.OK {
		t.Fatalf("the agent's seat: %+v", agent)
	}
	home := filepath.Join(w.founder.directory, "programs", "reminders")
	for _, step := range []string{"id create", "id child invite", "id parent request", "id child receive", "id child approve", "id parent import", "id team add-member", "id team fetch-cert", "team connect"} {
		t.Run(step, func(t *testing.T) {
			w.killAt(t, step, done, "program", "add", "reminders", "--json")

			// The half-made seat sends nothing. Before its home exists there
			// is nothing to choose.
			if _, err := os.Lstat(filepath.Join(home, programSeatHome, standinghome.ProgramFile)); err == nil {
				run := w.as(t, filepath.Join(home, programSeatHome), "mail", "send", "--to", "founder", "--subject", "S", "--body", "B")
				if code, message := run.refused(t); code != "program_not_ready" {
					t.Errorf("a send of a half-made seat: %s: %s", code, message)
				}
			}
			var added programSeatAnswer
			w.program(t, &added, "add", "reminders")
			if added.Status != "added" {
				t.Fatalf("the next add: %+v", added)
			}
			if registered, labels := w.members(t, filepath.Join(agent.Home, programSeatHome), "reminders"); registered != 1 || !slices.Equal(labels, []string{"program"}) {
				t.Fatalf("%d members named reminders, labels %v", registered, labels)
			}
			var sent programThread
			w.as(t, added.IdentityHome, "mail", "send", "--to", "founder", "--subject", "Reminders", "--body", "Hello").ok(t, &sent)
			w.program(t, &struct{}{}, "remove", "reminders")
			if names := entriesOf(t, filepath.Dir(home)); !slices.Equal(names, []string{".gitignore", ".reminders.ended.json"}) {
				t.Fatalf("the folder of the programs holds %v", names)
			}
		})
	}
}

// A run of `aweb program remove` that is killed before or after it ended the
// membership leaves a seat that sends nothing, and the next remove goes on. The next add of the
// name ends that seat too, and makes a new one.
func TestAProgramRemoveThatIsKilledGoesOn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newProgramWorld(t, ctx, killedProgramLimits)
	agent := founderSeatStart(t, ctx, w.founder, w.team, nil)("agent", "false", routeFounderHome)
	if !agent.Result.OK {
		t.Fatalf("the agent's seat: %+v", agent)
	}
	for _, done := range []bool{false, true} {
		for _, next := range []string{"remove", "add"} {
			t.Run(fmt.Sprintf("membership ended %t, then %s", done, next), func(t *testing.T) {
				var seat, after programSeatAnswer
				w.program(t, &seat, "add", "reminders")
				w.killAt(t, "workspace delete", done, "program", "remove", "reminders", "--json")
				if code, message := w.as(t, seat.IdentityHome, "mail", "send", "--to", "founder", "--subject", "S", "--body", "B").refused(t); code != "program_not_ready" {
					t.Errorf("a send of a seat that is being removed: %s: %s", code, message)
				}
				w.program(t, &after, next, "reminders")
				members, status := 0, "removed"
				if next == "add" {
					members, status = 1, "added"
				}
				if registered, labels := w.members(t, filepath.Join(agent.Home, programSeatHome), "reminders"); registered != members || len(labels) != members || after.Status != status {
					t.Fatalf("%s answered %+v; %d members named reminders, labels %v", next, after, registered, labels)
				}
				if next == "add" {
					w.program(t, &struct{}{}, "remove", "reminders")
				}
				requireNoFile(t, seat.Home)
			})
		}
	}
}

// A program's seat ends with its machine: the service refuses it once the
// machine is removed. `aweb program remove` still ends its membership, and on
// the machine, added again, the name makes a new seat.
func TestAProgramsSeatEndsWithItsMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newProgramWorld(t, ctx)
	var seat programSeatAnswer
	w.program(t, &seat, "add", "reminders")
	mail := []string{"mail", "send", "--to", "founder", "--subject", "Reminders", "--body", "Hello"}
	w.as(t, seat.IdentityHome, mail...).ok(t, &programThread{})

	resolver := w.founder.stack.TXTResolver()
	defer withTeamServiceResolver(resolver)()
	yes := func(string) (bool, error) { return true, nil }
	terminal := func() error { return nil }
	t.Chdir(canonicalDir(t))
	if out, err := executeMachineRemove(ctx, machineRemover{Terminal: terminal, Confirm: yes}, resolver); err != nil || out.Status != "removed" {
		t.Fatalf("remove the machine: %+v, %v", out, err)
	}
	t.Chdir(processDirectory)
	if run := w.as(t, seat.IdentityHome, mail...); run.exit == 0 {
		t.Fatalf("the seat of a removed machine sent a mail: %s", run.stdout)
	}

	w.program(t, &struct{}{}, "remove", "reminders")
	requireNoFile(t, seat.Home)

	selection, _ := selectedFounder(t, w.founder)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal, person.Confirm = terminal, yes
	if machine, err := executeMachineAdd(ctx, person, selection.Registry, resolver); err != nil || machine.Status != "added" {
		t.Fatalf("add the machine again: %+v, %v", machine, err)
	}
	var again programSeatAnswer
	w.program(t, &again, "add", "reminders")
	if again.Status != "added" {
		t.Fatalf("the program added again: %+v", again)
	}
	w.as(t, again.IdentityHome, mail...).ok(t, &programThread{})
}

// A program's mail never reads as somebody else's: the name of a person or an
// agent is refused, in each team that the person is in, also when that member
// left. The program's own name can be used again.
func TestAProgramTakesNobodyElsesName(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newProgramWorld(t, ctx)
	// withTeam does what the holder of the key of the team called name does.
	withTeam := func(name string, act func(team teamController)) {
		t.Helper()
		team, _, done, err := founderTeamController(w.founder.home, w.founder.stack.TXTResolver())(ctx, w.founder.domain, name)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		act(team)
	}
	// admit makes name a member of the team in, and ends that membership when left.
	admit := func(in, name string, left bool) {
		t.Helper()
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		withTeam(in, func(team teamController) {
			cert, err := teamMembershipIssuer{TeamID: awid.BuildTeamID(w.founder.domain, in), Key: team.key, Registry: team.registry, RegistryURL: team.pin}.issue(ctx,
				awid.TeamCertificateFields{MemberDIDKey: awid.ComputeDIDKey(public), Alias: name, IdentityScope: awid.IdentityModeLocal})
			if err != nil {
				t.Fatal(err)
			}
			if !left {
				return
			}
			if err := team.registry.RevokeCertificate(ctx, team.pin, w.founder.domain, in, cert.CertificateID, team.key); err != nil {
				t.Fatal(err)
			}
		})
	}
	admit(orgcreate.MainTeam, "helper", false)
	admit(orgcreate.MainTeam, "old-helper", true)
	admit("admin", "Other-Helper", false)
	// A team that the person is not in says nothing about the names.
	file := filepath.Join(w.founder.directory, "aweb-org.yaml")
	definition, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(definition, "  elsewhere:\n    souls: [reviewer]\n"...), 0o600); err != nil {
		t.Fatal(err)
	}

	programs := filepath.Join(w.founder.directory, "programs")
	refused := func(name, says string) {
		t.Helper()
		code, message := w.aweb(t, "program", "add", name, "--team", "main", "--json").refused(t)
		if code != "E_INSTANCE_NAME_TAKEN" || !strings.Contains(message, says) {
			t.Errorf("a program named %s: %s: %s; want %q", name, code, message, says)
		}
		requireNoFile(t, filepath.Join(programs, name))
	}
	refused("founder", "is your own name")
	refused("founder-reminders", "is your own name in admin, or starts with it")
	refused("reviewer-daily", "elsewhere lists reviewer")
	refused("helper", "is the name of a member of main")
	refused("old-helper", "was the name of a member of main")
	refused("other-helper", "is the name of a member of admin")

	var seat programSeatAnswer
	w.program(t, &seat, "add", "reminders", "--team", "main")
	w.program(t, &struct{}{}, "remove", "reminders")
	w.program(t, &seat, "add", "reminders", "--team", "main")
	if seat.Status != "added" {
		t.Fatalf("the program added again: %+v", seat)
	}
	w.program(t, &struct{}{}, "remove", "reminders")
	// A person who left a private team gets no list of its members, and no mail
	// of it: the add goes on without it.
	withTeam("admin", func(team teamController) {
		listed, err := team.registry.ListCertificates(ctx, team.pin, w.founder.domain, "admin", true, team.key)
		if err != nil {
			t.Fatal(err)
		}
		for _, member := range listed {
			if member.MemberDIDAW != w.person {
				continue
			}
			if err := team.registry.RevokeCertificate(ctx, team.pin, w.founder.domain, "admin", member.CertificateID, team.key); err != nil {
				t.Fatal(err)
			}
		}
	})
	if code, message := w.asPerson(t, "id", "team", "members", "--team-id", awid.BuildTeamID(w.founder.domain, "admin")).refused(t); code != "team_private" {
		t.Fatalf("the list of a private team that the person left: %s: %s", code, message)
	}
	w.program(t, &seat, "add", "reminders", "--team", "main")
	w.program(t, &struct{}{}, "remove", "reminders")

	// With no record that the member who left was this program, it is somebody
	// else's name.
	if err := os.Remove(filepath.Join(programs, ".reminders.ended.json")); err != nil {
		t.Fatal(err)
	}
	refused("reminders", "was the name of a member of main")
}

// The seat says which agent added it: the one in whose home or session the add
// ran, or whose identity was chosen. It says so too when no agent did.
func TestAProgramSaysWhichAgentAddedIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newProgramWorld(t, ctx)
	agent := filepath.Join(w.founder.directory, "agents", "reviewer", "instances", "reviewer-1")
	if err := os.MkdirAll(filepath.Join(agent, "work"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agent, "instance.json"), []byte(`{"instance":"reviewer-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ dir, env, want, says string }{
		"no agent":      {w.founder.directory, "", "", "added by no agent"},
		"its home":      {filepath.Join(agent, "work"), "", "reviewer-1", "added by reviewer-1"},
		"its session":   {w.founder.directory, "OATS_INSTANCE_HOME=" + agent, "reviewer-1", "added by reviewer-1"},
		"its identity":  {w.founder.directory, standinghome.EnvVar + "=" + filepath.Join(agent, programSeatHome), "reviewer-1", "added by reviewer-1"},
		"no known home": {w.founder.directory, "OATS_INSTANCE=reviewer-2", "reviewer-2", "added by reviewer-2"},
		// The name is the agent's own word: the list spells out what a terminal would obey.
		"a name with control characters": {w.founder.directory, "OATS_INSTANCE=r\x1b[2K\rx", "r\x1b[2K\rx", `added by r\u{1b}[2K\u{d}x`},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := w.command("program", "add", "reminders", "--json")
			cmd.Dir, cmd.Env = c.dir, append(slices.Clone(w.env), c.env)
			var added struct{ Result programSeatAnswer }
			w.run(t, cmd).ok(t, &added)
			var listed struct{ Programs []programSeatAnswer }
			w.program(t, &listed, "list")
			if added.Result.AddedByAgent != c.want || len(listed.Programs) != 1 || listed.Programs[0].AddedByAgent != c.want {
				t.Errorf("add says %q, and list %+v; want %q", added.Result.AddedByAgent, listed.Programs, c.want)
			}
			if out := string(w.aweb(t, "program", "list").stdout); !strings.Contains(out, "  "+c.says+"  ") {
				t.Errorf("the list for a person: %s; want %q", out, c.says)
			}
			w.program(t, &struct{}{}, "remove", "reminders")
		})
	}
}

// TestProgramSeatProof runs testdata/program-seat-proof.sh, which shows the
// whole of a program's seat in the shell of a person, and prints what it
// printed:
//
//	go test ./cmd/aweb -run TestProgramSeatProof -v
//
// AWEB_PROOF_CLIENT is another client to run it with, such as this package's
// test binary of a commit before the command (go test -c): the script then ends
// with exit 3, since that client makes no seat.
func TestProgramSeatProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	script, err := filepath.Abs("testdata/program-seat-proof.sh")
	if err != nil {
		t.Fatal(err)
	}
	w := newProgramWorld(t, ctx)
	agent := founderSeatStart(t, ctx, w.founder, w.team, nil)("agent", "false", routeFounderHome)
	if !agent.Result.OK {
		t.Fatalf("the agent's seat: %+v", agent)
	}
	var thread programThread
	w.as(t, filepath.Join(agent.Home, programSeatHome), "mail", "send", "--to", "founder", "--subject", "Work", "--body", "I start").ok(t, &thread)
	client, want := w.client, 0
	if other := os.Getenv("AWEB_PROOF_CLIENT"); other != "" {
		client, want = other, 3
	}
	cmd := exec.CommandContext(ctx, "bash", script)
	cmd.Dir = w.founder.directory
	cmd.Env = append(slices.Clone(w.env), "AWEB="+client, "PERSON=founder", "IN="+thread.ConversationID,
		"HUMAN=--human "+w.person+" --human-domain "+w.founder.domain)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	run := w.run(t, cmd)
	// The folder of the organisation is a new one in each run.
	printed := strings.ReplaceAll(string(run.stdout), w.founder.directory, "<organisation>")
	t.Logf("exit %d\n%s%s", run.exit, printed, run.stderr)
	if run.exit != want {
		t.Fatalf("the script ended with %d, want %d", run.exit, want)
	}
	if want != 0 {
		return
	}
	for what, times := range map[string]int{`"status":"added"`: 1, `"status":"exists"`: 1, `"result":"sent"`: 2, `"result":"sent_before"`: 1,
		`"code":"program_seat_only"`: 24, `"code":"E_INSTANCE_NAME_TAKEN"`: 2, `"status":"removed"`: 1} {
		if got := strings.Count(printed, what); got != times {
			t.Errorf("the script printed %s %d times, want %d", what, got, times)
		}
	}
}
