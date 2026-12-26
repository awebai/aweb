//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/creack/pty"
)

// A new organization as `aweb org create` leaves it, in a folder that is not
// in Git, on a computer whose Git has no name for the person: one command and
// one yes at a terminal, with the installed pair, and the agent runs. A second
// one reads what the first writes to it. A no before that leaves nothing. One more yes ends the second for good.
//
// It runs where TestInstalledPairRunsAPermanentAgent does, by the same inputs,
// in a run of its own. The harness is the stand-in claude: what a model
// answers is not shown here.
func TestInstalledPairMakesAPermanentAgentByOneYes(t *testing.T) {
	p := newInstalledPerson(t, 10*time.Minute)
	ctx, w, bin, env, screens, installed, answering := p.ctx, p.w, p.bin, p.env, p.screens, p.installed, p.answering
	file := filepath.Join(w.directory, "aweb-org.yaml")
	created, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.directory, ".git")); !os.IsNotExist(err) {
		t.Fatalf("the new organization's folder is in Git already: %v", err)
	}

	said, exit := answering("librarian", "n")
	held, err := os.ReadFile(file)
	if exit == 0 || !strings.Contains(said, "Cancelled.") || err != nil || !bytes.Equal(held, created) {
		t.Fatalf("a no: exit %d, %v\n%s", exit, err, said)
	}

	type run struct{ home, grantHome, address string }
	ended := map[string]bool{}
	started := func(name string) run {
		t.Helper()
		t.Cleanup(func() {
			if ended[name] {
				return
			}
			cmd := exec.CommandContext(ctx, bin, "retire", name, "--json")
			cmd.Env, cmd.Dir = env, w.directory
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("retire %s: %v %s", name, err, out)
			}
		})
		said, exit := answering(name, "y")
		if exit != 0 || strings.Count(said, "[y/N]") != 1 || !strings.Contains(said, "You created "+w.domain+"/"+name+" in team main.") {
			t.Fatalf("one yes for %s: exit %d\n%s", name, exit, said)
		}
		place := filepath.Join(w.directory, "agents", "aweb-agent", "instances", name)
		data, err := os.ReadFile(filepath.Join(place, "instance.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record struct {
			CapabilityMeta map[string]struct {
				Kind      string
				GrantHome string `json:"grant_home"`
				Binding   struct{ Address string }
			}
		}
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		meta := record.CapabilityMeta["aweb.messaging"]
		if meta.Kind != "permanent-run" || meta.GrantHome == "" || meta.Binding.Address != w.domain+"/"+name {
			t.Fatalf("%s runs as %+v", name, meta)
		}
		return run{place, meta.GrantHome, meta.Binding.Address}
	}
	librarian, scribe := started("librarian"), started("scribe")
	if !strings.Contains(screens["librarian y"], "I'll start a Git history in ") || strings.Contains(screens["scribe y"], "Git history") {
		t.Fatalf("the first starts the history, and only that:\n%s\n%s", screens["librarian y"], screens["scribe y"])
	}
	tracked, err := exec.CommandContext(ctx, "git", "-C", w.directory, "ls-files").Output()
	if err != nil || string(tracked) != "aweb-org.yaml\n" {
		t.Fatalf("in Git: %q, %v", tracked, err)
	}

	// The one writes, the other reads it, each by its own run's grant.
	team := awid.BuildTeamID(w.domain, "main")
	const body = "The oats have arrived"
	var sent sendAnswer
	if err := json.Unmarshal(installed(librarian.home, "--identity-home", librarian.grantHome, "--team", team, "mail", "send", "--plaintext",
		"--to-address", scribe.address, "--subject", "Oats", "--body", body, "--json"), &sent); err != nil {
		t.Fatal(err)
	}
	var inbox awid.InboxResponse
	if err := json.Unmarshal(installed(scribe.home, "--identity-home", scribe.grantHome, "--team", team, "mail", "inbox", "--show-all", "--json"), &inbox); err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(inbox.Messages, func(m awid.InboxMessage) bool { return m.MessageID == sent.MessageID })
	if at < 0 || inbox.Messages[at].VerificationStatus != awid.Verified || inbox.Messages[at].Body != body || inbox.Messages[at].FromAddress != librarian.address {
		t.Fatalf("the second agent's inbox: %+v", inbox)
	}

	// One yes ends the second for good, while it runs: its run, its place in
	// the file and its address go, and the first can't write to it any more.
	said, exit = p.atTerminal("scribe ends", "y", "retire", "scribe", "--for-good")
	ended["scribe"] = exit == 0
	if exit != 0 || strings.Count(said, "[y/N]") != 1 || !strings.Contains(said, "Stopped scribe here.") || !strings.Contains(said, scribe.address+" is ended for good.") {
		t.Fatalf("end scribe for good: exit %d\n%s", exit, said)
	}
	if _, err := os.Stat(scribe.home); !os.IsNotExist(err) {
		t.Errorf("its folder here is still there: %v", err)
	}
	if now, err := os.ReadFile(file); err != nil || strings.Contains(string(now), "scribe") || !strings.Contains(string(now), "librarian") {
		t.Errorf("the file, %v:\n%s", err, now)
	}
	write := exec.CommandContext(ctx, bin, "--identity-home", librarian.grantHome, "--team", team, "mail", "send", "--plaintext", "--to-address", scribe.address, "--subject", "Oats", "--body", "Are you there?", "--json")
	write.Env, write.Dir = env, librarian.home
	out, err := write.CombinedOutput()
	p.receipt["a mail to an ended agent"] = string(out)
	if err == nil {
		t.Errorf("a mail to an ended agent was taken: %s", out)
	}
}

// installedPerson is a new person on a disposable systemd machine, with the
// installed pair, their organization and this computer added, and the stand-in
// claude, whose markers are in markers. receipt is the case's own.
type installedPerson struct {
	ctx                context.Context
	w                  foundedWorld
	home, bin, markers string
	env                []string
	receipt            map[string]any
	screens            map[string]string
	// installed runs the installed aweb in dir; answering runs the one command
	// for a permanent agent at a terminal, with more words, and answers its
	// question.
	installed func(dir string, args ...string) []byte
	answering func(name, answer string, words ...string) (string, int)
	// atTerminal runs aweb with args at a terminal, in the organization's
	// directory, and gives answer to each question; the screen is kept as name.
	atTerminal func(name, answer string, args ...string) (string, int)
}

func newInstalledPerson(t *testing.T, limit time.Duration) installedPerson {
	t.Helper()
	pair := os.Getenv("AWEB_PERMANENT_JOURNEY_PAIR")
	home := os.Getenv("AWEB_PERMANENT_JOURNEY_HOME")
	receiptPath := os.Getenv("AWEB_PERMANENT_JOURNEY_RECEIPT")
	if pair == "" || home == "" || receiptPath == "" {
		t.Skip("runs on a disposable systemd machine with the installed pair")
	}
	if own, err := os.UserHomeDir(); err != nil || canonicalOrSame(own) != canonicalOrSame(home) {
		t.Fatalf("run it as the login whose home is %s, with HOME set to it (HOME is %s: %v)", home, own, err)
	}
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	// Not deferred: that would end it before the clean-up below, which uses it.
	t.Cleanup(cancel)
	receipt := map[string]any{"result": "fail"}
	screens := map[string]string{}
	t.Cleanup(func() {
		if !t.Failed() {
			receipt["result"] = "pass"
		}
		receipt["screens"] = screens
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	bin := filepath.Join(pair, "aweb")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin)}

	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	t.Chdir(w.directory)
	remote, _, mirror, _ := frameworkMirror(t, ctx, source, filepath.Join(pair, "framework"))
	env = append(env, "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=url.file://"+mirror+".insteadOf", "GIT_CONFIG_VALUE_0="+remote,
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	markers := canonicalDir(t)
	installStandInClaude(t, home, markers)
	installed := func(dir string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("aweb %v: %v\n%s%s", args, err, stdout.Bytes(), stderr.Bytes())
		}
		return stdout.Bytes()
	}

	// What a new person has done by now: the organization, its first team at
	// the service, its mail delivered there, and this computer added.
	resolver := w.stack.TXTResolver()
	if err := serveTeam(ctx, awid.BuildTeamID(w.domain, "main"), w.stack.ServerURL, false, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("serve the team: %v", err)
	}
	installed(w.directory, "org", "set-delivery-origin", "--domain", w.domain, "--origin", strings.TrimSuffix(w.stack.ServerURL, "/api"), "--founder-home", w.home, "--json")
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, resolver); err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	installed(home, "wake", "service", "install", "--json")
	t.Cleanup(func() {
		removing, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		cmd := exec.CommandContext(removing, bin, "wake", "service", "remove", "--json")
		cmd.Env, cmd.Dir = env, home
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("remove the wake service: %v %s", err, out)
		}
	})

	atTerminal := func(name, answer string, args ...string) (string, int) {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, w.directory
		tty, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 50, Cols: 160})
		if err != nil {
			t.Fatal(err)
		}
		defer tty.Close()
		var screen bytes.Buffer
		var shown sync.Mutex
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			buffer, asked := make([]byte, 4096), 0
			for {
				n, err := tty.Read(buffer)
				shown.Lock()
				screen.Write(buffer[:n])
				questions := strings.Count(screen.String(), "[y/N]")
				shown.Unlock()
				for ; asked < questions; asked++ {
					_, _ = io.WriteString(tty, answer+"\n")
				}
				if err != nil {
					return
				}
			}
		}()
		_ = cmd.Wait()
		// What the command started may keep the terminal open after it.
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
		}
		shown.Lock()
		defer shown.Unlock()
		screens[name] = strings.ReplaceAll(screen.String(), "\r\n", "\n")
		return screens[name], cmd.ProcessState.ExitCode()
	}
	answering := func(name, answer string, words ...string) (string, int) {
		t.Helper()
		return atTerminal(name+" "+answer, answer, append([]string{"spawn", "aweb-agent", "--team", "main", "--permanent", name}, words...)...)
	}
	return installedPerson{ctx, w, home, bin, markers, env, receipt, screens, installed, answering, atTerminal}
}
