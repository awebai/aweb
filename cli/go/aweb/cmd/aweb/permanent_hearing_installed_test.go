//go:build linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// standInCodex keeps what is typed into it, which is how the wake service
// tells an agent on Codex of its messages.
const standInCodex = `const heard = PI_PRESENTED;
process.stdout.write('SYNTHETIC session ready\n> ');
process.stdin.setRawMode(true);
process.stdin.on('data', d => { require('fs').appendFileSync(heard, d); process.stdout.write(d); });
`

// Whoever runs hears: a mail and a chat arrive by themselves in the program of
// a running agent, through exactly what its start gave that program, on Claude
// Code, Pi and Codex, for a permanent agent and for any other; after its first
// start, after a stop and a start, and, for a permanent agent that is kept on,
// after it was killed and brought back. Nothing here reads an inbox for it.
//
// It runs where TestInstalledPairMakesAPermanentAgentByOneYes does, by the
// same inputs, in a run of its own: an agent's later starts run what the
// installed pair carries, which no test from source sees. The programs are
// stand-ins that take a message as the real ones do. Every miss is noted, and
// the case goes on, so that one run says who is deaf and when.
func TestInstalledPairAgentsHearTheirMessages(t *testing.T) {
	p := newInstalledPerson(t, 25*time.Minute)
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	// Each program first says which agent it runs, as the stand-in claude does.
	started := "require('fs').writeFileSync(" + strconv.Quote(p.markers+"/started-") + " + process.pid, (process.env.PWD || process.cwd()) + '\\n' + (process.env.OATS_INSTANCE_HOME || '') + '\\n');\n"
	for name, script := range map[string]string{"pi": standInPi, "codex": standInCodex} {
		installStandIn(t, p.home, name, "const PI_PRESENTED = "+strconv.Quote(filepath.Join(p.markers, "heard-"+name))+";\n"+started+script)
	}
	writeFileMode(t, filepath.Join(p.markers, "stays"), "", 0o600)

	// The person's file names this computer, so that an agent can be kept on here.
	file := filepath.Join(p.w.directory, "aweb-org.yaml")
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(p.ctx, "git", append([]string{"-C", p.w.directory, "-c", "user.name=journey", "-c", "user.email=journey@example.test"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	applied := func(definition string) {
		t.Helper()
		writeFileMode(t, file, definition, 0o644)
		git("add", "aweb-org.yaml")
		git("commit", "-qm", "the organization")
		if said, err := (foundedOrg{p.w}).apply(t, p.w.home); err != nil {
			t.Fatalf("apply: %q, %v", said, err)
		}
	}
	git("init", "-q")
	git("remote", "add", "origin", "https://github.com/acme/org.git")
	applied("organization: " + p.w.domain + "\nteams:\n  admin: {}\n  main:\n    souls: [aweb-agent]\n    machines: {build-1: {}}\n")
	writeFileMode(t, filepath.Join(p.w.directory, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: main/build-1\n", 0o644)

	h := newHearing(t, p)
	place, made, hears := h.place, h.made, h.hears
	// killed ends the program of name as a crash does.
	killed := func(name string) {
		t.Helper()
		home, found := canonicalOrSame(place(name)), false
		marks, _ := filepath.Glob(filepath.Join(p.markers, "started-*"))
		for _, mark := range marks {
			data, _ := os.ReadFile(mark)
			pid, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(mark), "started-"))
			lines := strings.Split(string(data), "\n")
			if err != nil || len(lines) < 2 || canonicalOrSame(lines[1]) != home || syscall.Kill(pid, syscall.SIGKILL) != nil {
				continue
			}
			found = true
			for syscall.Kill(pid, 0) == nil {
				if p.ctx.Err() != nil {
					t.Fatalf("%s still runs", name)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		if !found {
			t.Fatalf("no program of %s runs", name)
		}
	}

	harnesses := []string{"claude", "pi", "codex"}
	kept := ""
	for _, harness := range harnesses {
		permanent, ordinary := "standing-"+harness, "ordinary-"+harness
		made(permanent, "--harness", harness)
		p.installed(p.w.directory, "spawn", "aweb-agent", "--team", "main", "--harness", harness, "--name", ordinary, "--json")
		p.retires(t, ordinary)
		kept += "      desk-" + harness + ": {permanent-agent: " + permanent + ", runs: build-1}\n"
		for _, name := range []string{permanent, ordinary} {
			hears(name, harness, "after its first start")
			p.installed(p.w.directory, "stop", name, "--json")
			p.installed(p.w.directory, "start", name, "--json")
			hears(name, harness, "after a stop and a start")
		}
	}

	// Kept on, killed, and brought back by the timer's own step.
	definition, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	applied(strings.TrimRight(string(definition), "\n") + "\n    automations:\n" + kept)
	framework := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(p.ctx, "node", append([]string{filepath.Join(filepath.Dir(p.bin), "framework", "aweb-framework")}, args...)...)
		cmd.Env, cmd.Dir = p.env, p.w.directory
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("the pair's %v: %v %s", args, err, out)
		}
		return string(out)
	}
	framework("automations", "refresh", "--json")
	for _, harness := range harnesses {
		name := "standing-" + harness
		killed(name)
		if ran := framework("schedule", "run", "main/desk-"+harness, "--json"); !strings.Contains(ran, `"started"`) {
			t.Errorf("%s was not brought back: %s", name, ran)
			continue
		}
		hears(name, harness, "brought back after it was killed")
	}
	p.receipt["programs"] = map[string]string{"node": node, "are": "stand-ins"}
}

// heldRun is what the record of a permanent agent's home names of its run.
type heldRun struct {
	GrantID   string `json:"grant_id"`
	GrantHome string `json:"grant_home"`
}

// hearing is an installed person with a permanent agent, scribe, that writes
// to the others. place is an agent's working home, made makes a permanent one
// by one yes, and hears notes in the receipt whether a mail and a chat to name
// arrive by themselves in its program on harness.
type hearing struct {
	team  string
	place func(name string) string
	made  func(name string, words ...string)
	grant func(name string) heldRun
	// writes runs a mail or chat command as scribe.
	writes func(args ...string) []byte
	hears  func(name, harness, when string)
}

// retires ends the agent name when the test is over: one that still runs still
// listens, and the stack's server waits for it.
func (p installedPerson) retires(t *testing.T, name string) {
	t.Helper()
	t.Cleanup(func() {
		cmd := exec.CommandContext(p.ctx, p.bin, "retire", name, "--json")
		cmd.Env, cmd.Dir = p.env, p.w.directory
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("retire %s: %v %s", name, err, out)
		}
	})
}

func newHearing(t *testing.T, p installedPerson) hearing {
	t.Helper()
	team := awid.BuildTeamID(p.w.domain, "main")
	place := func(name string) string {
		return filepath.Join(p.w.directory, "agents", "aweb-agent", "instances", name)
	}
	made := func(name string, words ...string) {
		t.Helper()
		p.retires(t, name)
		if said, exit := p.answering(name, "y", words...); exit != 0 {
			t.Fatalf("make %s: exit %d\n%s", name, exit, said)
		}
	}

	// Who writes to them all.
	made("scribe")
	grant := func(name string) heldRun {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(place(name), "instance.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record struct{ CapabilityMeta map[string]heldRun }
		if err := json.Unmarshal(data, &record); err != nil || record.CapabilityMeta["aweb.messaging"].GrantHome == "" {
			t.Fatalf("the record of %s: %v %s", name, err, data)
		}
		return record.CapabilityMeta["aweb.messaging"]
	}
	writes := func(args ...string) []byte {
		t.Helper()
		return p.installed(place("scribe"), append([]string{"--identity-home", grant("scribe").GrantHome, "--team", team}, args...)...)
	}

	// hears writes a mail and a chat to name, and waits until its program on
	// harness has both. Each has a word of its own.
	arrivals := map[string]string{}
	p.receipt["arrivals"] = arrivals
	said := 0
	hears := func(name, harness, when string) {
		t.Helper()
		said++
		words := map[string]string{"mail": fmt.Sprintf("oats-by-mail-%d", said), "chat": fmt.Sprintf("oats-by-chat-%d", said)}
		writes("mail", "send", "--plaintext", "--to", name, "--subject", words["mail"], "--body", words["mail"], "--json")
		writes("chat", "send-and-leave", name, words["chat"], "--start-conversation", "--plaintext", "--json")
		until := time.Now().Add(time.Minute)
		for _, kind := range []string{"mail", "chat"} {
			what := name + " on " + harness + ", " + when + ", a " + kind
			for {
				heard, _ := os.ReadFile(filepath.Join(p.markers, "heard-"+harness))
				if strings.Contains(string(heard), words[kind]) {
					arrivals[what] = "arrived"
					break
				}
				if time.Now().After(until) {
					deaf, _ := os.ReadFile(filepath.Join(p.markers, "deaf-"+harness))
					arrivals[what] = "NOT in a minute"
					t.Errorf("%s: not in a minute; its program said: %s", what, deaf)
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
	}
	return hearing{team, place, made, grant, writes, hears}
}
