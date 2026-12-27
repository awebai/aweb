//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// The permanent agent's journey (aweb-aegi.2, .3, .13, .16), by the commands
// a person runs and on the installed pair: a team declares a permanent
// agent, an admin applies the definition, the agent is started with
// `aweb --identity-home DIR spawn SOUL --team TEAM --permanent NAME`, receives
// the mail that was written before it ran and replies. It is stopped, and its
// grant ends with it; `aweb start NAME` runs it again in the same home, with
// the same did:aw, address and notes, a new grant and the mail written while
// it was stopped. Killed, it starts again the same way. `aweb retire NAME`
// ends its run and its files here, and the agent keeps its identity and mail.
//
// Nothing here is the fixture's: the machine's custody owner is the wake
// service the installed aweb installs under the real systemd user manager,
// and the owner is the person signed in on this machine.
//
// It runs only on a disposable Linux machine, as the ordinary login whose
// home is AWEB_PERMANENT_JOURNEY_HOME, with passwordless sudo for the stack's
// CA and the resolver route (installedPairStack), the pair installed at
// AWEB_PERMANENT_JOURNEY_PAIR, and tmux, git and node on PATH. It writes its
// receipt to AWEB_PERMANENT_JOURNEY_RECEIPT. The harness is the stand-in
// claude of the schedule witness: the journey is the agent's identity, mail
// and grants, not a model's work. Without its inputs it skips, and a skip
// witnesses nothing.
func TestInstalledPairRunsAPermanentAgent(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	// Not deferred: that would end it before the clean-up below, which uses it.
	t.Cleanup(cancel)
	receipt := map[string]any{"result": "fail"}
	steps := []string{}
	done := false
	t.Cleanup(func() {
		if done && !t.Failed() {
			receipt["result"] = "pass"
		}
		receipt["steps"] = steps
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	step := func(name string) {
		steps = append(steps, name)
		t.Log(name)
	}
	bin := filepath.Join(pair, "aweb")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin)}

	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	t.Chdir(w.directory)
	// The launch fetches the framework's package from the catalog's
	// repository, whose tag is cut at a release: git fetches it from a mirror
	// of this source instead.
	remote, _, mirror, _ := frameworkMirror(t, ctx, source, filepath.Join(pair, "framework"))
	env = append(env, "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=url.file://"+mirror+".insteadOf", "GIT_CONFIG_VALUE_0="+remote,
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always")
	markers := canonicalDir(t)
	standIn := installStandInClaude(t, home, markers)
	// The agent's program stays until somebody ends it.
	writeFileMode(t, filepath.Join(markers, "stays"), "", 0o600)
	marker := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(markers, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	installed := func(t *testing.T, args ...string) awebRun {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, w.directory
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
			t.Fatalf("installed aweb %v: %v", args, err)
		}
		return awebRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: cmd.ProcessState.ExitCode()}
	}
	must := func(what string, run awebRun, into any) {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("%s: exit %d\n%s%s", what, run.exit, run.stdout, run.stderr)
		}
		if into != nil {
			if err := json.Unmarshal(run.stdout, into); err != nil {
				t.Fatalf("%s: %v in %s", what, err, run.stdout)
			}
		}
	}

	// 1. The team declares the agent and the admin applies the definition.
	const soul = "oats.framework/aweb-agent"
	d := declarePermanentAgent(t, ctx, w, soul, installed)
	receipt["declared"] = map[string]string{"organization": w.domain, "team": d.teamID, "agent": d.identity.StableID,
		"address": d.identity.Address, "owner": d.owner.ID, "definition_commit": d.commit}
	step("declared and applied")

	// 2. This machine is the owner's: added, with the wake service that holds
	// a permanent agent's custody run by the user's systemd.
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	added, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	cmd := exec.CommandContext(ctx, bin, "wake", "service", "install", "--json")
	cmd.Env, cmd.Dir = env, home
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install the wake service: %v %s", err, out)
	}
	t.Cleanup(func() {
		removing, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		cmd := exec.CommandContext(removing, bin, "wake", "service", "remove", "--json")
		cmd.Env, cmd.Dir = env, home
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("remove the wake service: %v %s", err, out)
		}
	})
	step("machine added, wake service installed")

	// 3. Mail written to the agent's address before it has ever run.
	const before = "Written before any run"
	first := d.send(t, before, "")

	type run struct {
		instance, home, id, grantHome string
		grant                         aweb.IdentityGrantView
	}
	t.Cleanup(func() {
		if standing := installed(t, "status", "--json"); strings.Contains(string(standing.stdout), d.name) {
			if retired := installed(t, "retire", d.name, "--json"); retired.exit != 0 {
				t.Errorf("retire %s: %s%s", d.name, retired.stdout, retired.stderr)
			}
		}
	})
	grantRow := func(id string) aweb.IdentityGrantView {
		t.Helper()
		var row aweb.IdentityGrantView
		must("the agent reads its grant", installed(t, "--identity-home", d.home.Root, "--team", d.teamID, "id", "grant", "show", id, "--json"), &row)
		if row.GrantID != id || row.TeamID != d.teamID || row.SubjectDIDAW != d.identity.StableID {
			t.Fatalf("grant %s is another grant, team or agent: %+v", id, row)
		}
		return row
	}
	// current is the run that the agent's one working home records.
	var place string
	current := func() run {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(place, "instance.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record struct {
			CapabilityMeta map[string]struct {
				Kind        string
				RunID       string `json:"run_id"`
				GrantID     string `json:"grant_id"`
				GrantHome   string `json:"grant_home"`
				RuntimeHome string `json:"runtime_home"`
				Binding     struct {
					TeamID string `json:"team_id"`
					DID    string `json:"did_aw"`
					Owner  string `json:"owner_did_aw"`
					Addr   string `json:"address"`
				}
			}
		}
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		meta := record.CapabilityMeta["aweb.messaging"]
		// The run is the declared agent: its did:aw, address, owner and team.
		if meta.Kind != "permanent-run" || meta.RunID == "" || meta.GrantID == "" || meta.RuntimeHome != place ||
			meta.GrantHome == "" || meta.Binding.TeamID != d.teamID || meta.Binding.DID != d.identity.StableID ||
			meta.Binding.Owner != d.owner.ID || meta.Binding.Addr != d.identity.Address {
			t.Fatalf("the run's record does not bind the declared agent, owner and team: %+v", meta)
		}
		state, err := awconfig.LoadGrantHome(meta.GrantHome)
		if err != nil {
			t.Fatal(err)
		}
		scopes := slices.Clone(state.Scopes)
		slices.Sort(scopes)
		if state.GrantID != meta.GrantID || state.TeamID != d.teamID || state.Subject.DIDAW != d.identity.StableID ||
			state.Subject.Address != d.identity.Address || !slices.Equal(scopes, slices.Sorted(slices.Values(permanentWorkerScopes))) {
			t.Fatalf("the run's grant: %+v", state)
		}
		// The run holds a session key of its own, never the agent's.
		grant := grantRow(meta.GrantID)
		if grant.Status != "active" || grant.GrantDIDKey == "" || grant.GrantDIDKey == d.identity.DID {
			t.Fatalf("the run's grant at the service: %+v", grant)
		}
		return run{d.name, place, meta.RunID, meta.GrantHome, grant}
	}
	launch := func() run {
		t.Helper()
		var answer struct {
			OK     bool
			Result struct {
				Instance string
				Home     string
				Launched bool
			}
		}
		must("launch the permanent agent", installed(t, "--identity-home", d.home.Root, "spawn", soul, "--team", d.team, "--permanent", d.name, "--json"), &answer)
		result := answer.Result
		rel, err := filepath.Rel(w.directory, result.Home)
		if !answer.OK || !result.Launched || result.Instance != d.name || err != nil || !filepath.IsLocal(rel) || rel == "." {
			t.Fatalf("the launch's answer: %+v", answer)
		}
		place = result.Home
		return current()
	}
	ended := func(what string, r run) {
		t.Helper()
		if row := grantRow(r.grant.GrantID); row.Status != "revoked" || row.RevokedAt == "" {
			t.Fatalf("the grant after %s: %+v", what, row)
		}
	}
	again := func(what string, before run) run {
		t.Helper()
		must(what, installed(t, "start", d.name, "--json"), nil)
		next := current()
		if next.id == before.id || next.grant.GrantID == before.grant.GrantID || next.grant.GrantDIDKey == before.grant.GrantDIDKey {
			t.Fatalf("%s reused the run's id, grant or key before: %+v after %+v", what, next, before)
		}
		ended(what, before)
		return next
	}
	worker := func(grantHome string, args ...string) awebRun {
		return installed(t, append(append([]string{"--identity-home", grantHome, "--team", d.teamID}, args...), "--json")...)
	}
	received := func(grantHome string, sent sendAnswer, body string) {
		t.Helper()
		var inbox awid.InboxResponse
		must("the run reads its inbox", worker(grantHome, "mail", "inbox", "--show-all"), &inbox)
		got := message(t, inbox, sent.MessageID)
		if got.VerificationStatus != awid.Verified || got.Body != body || got.ConversationID != sent.ConversationID ||
			got.FromStableID != d.sender.StableID || got.FromDID != d.sender.DID ||
			got.ToStableID != d.identity.StableID || got.ToAddress != d.identity.Address {
			t.Fatalf("the run did not receive the verified mail to its address: %+v", got)
		}
	}

	// 4. Launched for a run, it receives the mail that waited, and replies as
	// itself: the sender verifies the agent's address, did:aw and key.
	one := launch()
	step("first run launched")
	received(one.grantHome, first, before)
	step("first run received the mail written before it ran")
	const reply = "Reply from the permanent agent"
	var answered sendAnswer
	must("the run replies", worker(one.grantHome, "mail", "reply", first.MessageID, "--plaintext", "--body", reply), &answered)
	var senderInbox awid.InboxResponse
	must("the sender reads the reply", d.aweb(t, "as-sender", "mail", "inbox", "--show-all", "--json"), &senderInbox)
	got := message(t, senderInbox, answered.MessageID)
	if got.VerificationStatus != awid.Verified || got.Body != reply || got.FromDID != d.identity.DID ||
		got.FromStableID != d.identity.StableID || got.FromAddress != d.identity.Address ||
		got.ConversationID != first.ConversationID || answered.ConversationID != first.ConversationID {
		t.Fatalf("the reply is not the agent's, verified, in the conversation: %+v", got)
	}
	step("the sender verified the agent's reply")

	// 5. Stopped: its home stays, with what it wrote there, and its grant is
	// ended. A copy kept from before is refused by the service, with nothing
	// returned.
	stale := copiedHome(t, one.grantHome)
	note := filepath.Join(one.home, "notes-of-its-own.md")
	writeFileMode(t, note, "Oats arrive on Tuesday.\n", 0o600)
	must("stop the agent", installed(t, "stop", d.name, "--json"), nil)
	ended("the stop", one)
	refusedStale := func(when string) {
		t.Helper()
		refused := worker(stale.Root, "mail", "inbox", "--show-all")
		var refusal cliErrorEnvelope
		var returned awid.InboxResponse
		if refused.exit != 2 || json.Unmarshal(refused.stdout, &refusal) != nil || refusal.Error.HTTPStatus != 403 ||
			refusal.Error.Detail != "grant revoked" || json.Unmarshal(refused.stdout, &returned) != nil || len(returned.Messages) != 0 {
			t.Fatalf("the first run's grant %s: exit %d\n%s%s", when, refused.exit, refused.stdout, refused.stderr)
		}
	}
	refusedStale("after the stop")
	step("stopped, its grant refused, its home kept")

	// Its home is its own: a second one is refused, with the command that
	// starts it.
	if second := installed(t, "--identity-home", d.home.Root, "spawn", soul, "--team", d.team, "--permanent", d.name, "--json"); second.exit == 0 ||
		!strings.Contains(string(second.stdout)+string(second.stderr), "aweb start "+d.name) {
		t.Fatalf("a second working home: exit %d\n%s%s", second.exit, second.stdout, second.stderr)
	}

	// 6. Mail written while the agent is stopped, then it runs again: the
	// same agent in the same home, with its note, a new run and a new grant,
	// the stopped-period mail and its history.
	const stopped = "Written while the agent was stopped"
	later := d.send(t, stopped, first.ConversationID)
	if later.ConversationID != first.ConversationID {
		t.Fatalf("the later mail is in another conversation: %+v", later)
	}
	two := again("start it again", one)
	if kept, err := os.ReadFile(note); err != nil || string(kept) != "Oats arrive on Tuesday.\n" {
		t.Fatalf("the agent's own note after a stop and a start: %q, %v", kept, err)
	}
	step("started again: the same did:aw, address, home and note, a new grant")
	received(two.grantHome, later, stopped)
	received(two.grantHome, first, before)
	refusedStale("during the second run")
	step("second run received the mail written while it was stopped, and its history")

	// 7. Killed, with nobody there to end its grant: the next start does.
	killed := func() {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "pkill", "-KILL", "-f", standIn).CombinedOutput(); err != nil {
			t.Fatalf("kill the agent's program: %v %s", err, out)
		}
		for exec.CommandContext(ctx, "pgrep", "-f", standIn).Run() == nil {
			if ctx.Err() != nil {
				t.Fatal("the killed program still runs")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	killed()
	three := again("start it after it was killed", two)
	step("started after it was killed: the grant that was left is ended")
	// However often it starts, the machine keeps one entry for the agent.
	store, err := wakeStore("", false)
	if err != nil || store == nil {
		t.Fatalf("the machine's wake store: %v", err)
	}
	if index, err := readMachineCustodyIndex(store.Dir()); err != nil || len(index.Runs) != 1 || index.Runs[three.id].Request.RunID != three.id {
		t.Fatalf("the machine's custody after three starts: %+v, %v", index.Runs, err)
	}

	// 8. The file's automation runs it: stopped, it is started in its own home
	// with a new grant, and then told its work.
	must("stop it before its schedule", installed(t, "stop", d.name, "--json"), nil)
	if out, err := exec.CommandContext(ctx, "git", "-C", w.directory, "remote", "add", "origin", "https://github.com/acme/org.git").CombinedOutput(); err != nil {
		t.Fatalf("name the organisation's repository: %v %s", err, out)
	}
	writeFileMode(t, filepath.Join(w.directory, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: "+d.team+"/build-1\n", 0o644)
	framework := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "node", append([]string{filepath.Join(pair, "framework", frameworkbundle.LauncherName)}, args...)...)
		cmd.Env, cmd.Dir = env, w.directory
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("the pair's %v: %v %s", args, err, out)
		}
		return out
	}
	framework("automations", "refresh", "--json")
	scheduled := func(want string) {
		t.Helper()
		var ran struct {
			Result struct {
				Schedule struct {
					LastRun struct{ Outcome, Reason, Home string }
				}
			}
		}
		raw := framework("schedule", "run", d.team+"/nightly", "--json")
		if err := json.Unmarshal(raw, &ran); err != nil || ran.Result.Schedule.LastRun.Outcome != want || ran.Result.Schedule.LastRun.Home != place {
			t.Fatalf("the scheduled run, want %s in %s: %s, %v", want, place, raw, err)
		}
	}
	scheduled("started")
	nightly := current()
	if nightly.id == three.id || nightly.grant.GrantID == three.grant.GrantID {
		t.Fatalf("the scheduled run reused the last one: %+v after %+v", nightly, three)
	}
	ended("the stop before the schedule", three)
	received(nightly.grantHome, later, stopped)
	scheduled("delivered")
	step("its schedule started it in its own home, with a new grant, and told it its work")

	// Its other automation keeps it on. While it runs, nothing is done. Killed,
	// it is started again; stopped by its owner, it stays stopped.
	keptOn := func(action, reason string) {
		t.Helper()
		var ran struct {
			Result struct {
				Considered []struct{ Action, Reason string }
			}
		}
		raw := framework("schedule", "run", d.team+"/desk", "--json")
		if err := json.Unmarshal(raw, &ran); err != nil || len(ran.Result.Considered) != 1 || ran.Result.Considered[0].Action != action || !strings.Contains(ran.Result.Considered[0].Reason, reason) {
			t.Fatalf("keeping it on, want %s, %q: %s, %v", action, reason, raw, err)
		}
	}
	keptOn("skipped", "it runs")
	conversation := marker("conversation")
	killed()
	const meanwhile = "Written while nobody ran the agent"
	third := d.send(t, meanwhile, first.ConversationID)
	keptOn("started", "goes on in its last conversation")
	kept := current()
	if kept.id == nightly.id || kept.grant.GrantID == nightly.grant.GrantID {
		t.Fatalf("it goes on with the last grant: %+v after %+v", kept, nightly)
	}
	if went := marker("resumed"); went != conversation {
		t.Fatalf("it went on in conversation %q, want its last one, %q", went, conversation)
	}
	ended("the kill that it was started after", nightly)
	received(kept.grantHome, third, meanwhile)
	keptOn("skipped", "it runs")
	must("stop it while it is kept on", installed(t, "stop", d.name, "--json"), nil)
	keptOn("skipped", d.name+" was stopped, and stays so")
	ended("the stop of one that is kept on", kept)
	step("kept on: killed, it went on in the same conversation with a new grant and read its mail; and stopped for as long as its owner wants")

	// Its owner starts and stops it with signed acts, as the website sends
	// them: the same home, name and mail, and a stop that holds as their own.
	shim := filepath.Join(canonicalDir(t), "oats")
	words := []string{"exec", "env"}
	for _, word := range append(slices.Clone(env), "node", filepath.Join(pair, "framework", frameworkbundle.LauncherName)) {
		words = append(words, shellQuote(word))
	}
	writeFileMode(t, shim, "#!/bin/sh\n"+strings.Join(words, " ")+" \"$@\"\n", 0o700)
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	acts := founderActs(t, ctx, w, selection, d.team, added.ID)
	acts.acts = &machineActs{home: resolvedHome(t, root), directory: w.directory, seen: filepath.Join(canonicalDir(t), "machine-acts"),
		resolver: w.stack.TXTResolver(), framework: frameworktest.Write(t, shim), now: time.Now, logf: t.Logf}
	asked := func(name string, own map[string]any, outcome, code string) {
		t.Helper()
		own["team_id"], own["name"] = d.teamID, d.name
		if answer := acts.asks(ctx, acts.signed(acts.ownerKey, acts.act(name, own, nil))); answer.Outcome != outcome || answer.Code != code {
			t.Fatalf("%s: answered %s %s, want %s %s", name, answer.Outcome, answer.Code, outcome, code)
		}
	}
	started := func() map[string]any { return map[string]any{"soul": "aweb-agent", "harness": "claude"} }
	asked("agent.start", started(), awid.MachineActStarted, "")
	site := current()
	if site.id == kept.id || site.grant.GrantID == kept.grant.GrantID {
		t.Fatalf("a start from the website goes on with the last grant: %+v after %+v", site, kept)
	}
	received(site.grantHome, third, meanwhile)
	asked("agent.start", started(), awid.MachineActRefused, awid.MachineActAlreadyRunning)
	keptOn("skipped", "it runs")
	asked("agent.stop", map[string]any{}, awid.MachineActStopped, "")
	keptOn("skipped", d.name+" was stopped, and stays so")
	ended("the stop from the website", site)
	step("started and stopped by its owner's signed acts, in its own home, and the stop held over a tick")

	// 9. Its owner ends it here: the run, its grant and its files. The agent
	// keeps its identity and its mail, and can be started afresh.
	must("retire the agent", installed(t, "retire", d.name, "--json"), nil)
	ended("the retire", site)
	if _, err := os.Stat(place); !os.IsNotExist(err) {
		t.Fatalf("the retired agent's home is still there: %v", err)
	}
	four := launch()
	received(four.grantHome, later, stopped)
	must("retire the agent again", installed(t, "retire", d.name, "--json"), nil)
	ended("the second retire", four)
	step("retired; a new home of the same agent has its mail")
	starts, _ := filepath.Glob(filepath.Join(markers, "started-*"))
	receipt["harness_starts"] = len(starts)
	receipt["runs"] = []map[string]string{
		{"run": one.id, "grant": one.grant.GrantID}, {"run": two.id, "grant": two.grant.GrantID},
		{"run": three.id, "grant": three.grant.GrantID}, {"run": nightly.id, "grant": nightly.grant.GrantID}, {"run": kept.id, "grant": kept.grant.GrantID}, {"run": site.id, "grant": site.grant.GrantID}, {"run": four.id, "grant": four.grant.GrantID},
	}
	done = true
}
