//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The organisation-automation witness (aweb-adyk.24): on a disposable Linux
// machine with the installed pair, an organisation applies an aweb-org.yaml
// whose team declares a schedule that runs on this machine; `aweb machine
// add`, run by the installed aweb in the organisation's directory, installs
// the timer under the real systemd user manager; the timer's tick runs the
// schedule; and `aweb schedule show` reads the run back.
//
// It runs only as the ordinary login whose home is AWEB_ORG_TICK_HOME, with
// passwordless sudo for the stack's CA and the resolver route
// (installedPairStack), the pair installed at AWEB_ORG_TICK_PAIR, and tmux and
// git on PATH. It writes its receipt to AWEB_ORG_TICK_RECEIPT, after its
// cleanup. The agent's harness is a stand-in `claude` that leaves a marker
// when it starts, waits and exits: the witness is the scheduler's run on the
// installed pair, not a model's work. The run counted is one that started
// after the registration and whose harness left its marker in the run's home.
//
// Run it with `go test -timeout 20m` (the case's context is twelve minutes,
// and cleanup is bounded on its own). It is witnessed only by the test's
// PASS together with a receipt whose result is "pass": without its inputs it
// skips, and a skip witnesses nothing.
func TestInstalledPairRunsTheOrganisationsSchedule(t *testing.T) {
	pair := os.Getenv("AWEB_ORG_TICK_PAIR")
	home := os.Getenv("AWEB_ORG_TICK_HOME")
	receiptPath := os.Getenv("AWEB_ORG_TICK_RECEIPT")
	if pair == "" || home == "" || receiptPath == "" {
		t.Skip("runs on a disposable systemd machine with the installed pair")
	}
	// The machine's identity is made in this process and read by the installed
	// aweb: both are the login's.
	if own, err := os.UserHomeDir(); err != nil || canonicalOrSame(own) != canonicalOrSame(home) {
		t.Fatalf("run it as the login whose home is %s, with HOME set to it (HOME is %s: %v)", home, own, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	// The receipt is written by the first cleanup registered, so last: after
	// the service is removed, with the removal's output and the final verdict.
	receipt := map[string]any{"result": "fail"}
	witnessed := false
	t.Cleanup(func() {
		if witnessed && !t.Failed() {
			receipt["result"] = "pass"
		}
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	bin := filepath.Join(pair, "aweb")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin)}

	// The organisation applies a file, committed, whose team product runs a
	// schedule on its machine build-1 every minute; everything after the
	// apply is the installed pair's.
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	// The mirror serves the commit the installed pair's catalog fetches.
	world := scheduleIn(t, ctx, w, source, filepath.Join(filepath.Dir(bin), "framework"))
	receipt["applied"] = map[string]string{"organization": w.domain, "definition_commit": world.commit}
	// The framework names its cache of a repository by its key
	// (framework/lib/remote.mjs cacheDirOf); a failed git call's cache is
	// named by what it holds.
	keys, err := exec.CommandContext(ctx, "node", "--input-type=module", "-e",
		"import {parseRepoRef} from "+strconv.Quote(filepath.Join(filepath.Dir(bin), "framework", "lib", "remote.mjs"))+
			"; for (const u of process.argv.slice(1)) console.log(parseRepoRef(u).key)", world.remote, world.souls).Output()
	if err != nil {
		t.Fatalf("the framework's repository keys: %v", err)
	}
	caches := map[string]string{}
	for i, key := range strings.Split(strings.TrimSpace(string(keys)), "\n") {
		sum := sha256.Sum256([]byte(key))
		caches[hex.EncodeToString(sum[:])] = []string{"package", "souls"}[min(i, 1)]
	}
	// What the login's framework cache held before this case ran.
	remotes := filepath.Join(home, ".cache", "oats", "remotes")
	receipt["cache_before"] = cacheInventory(remotes)
	// The timer's tick fetches the framework's package from the catalog's
	// repository, whose tag is cut at a release: git fetches it from the
	// mirror of this source instead, through the environment this user's
	// systemd gives the units it starts.
	if out, err := exec.CommandContext(ctx, "systemctl", append([]string{"--user", "set-environment"}, world.mirror...)...).CombinedOutput(); err != nil {
		t.Fatalf("give the units the mirror: %v %s", err, out)
	}
	t.Cleanup(func() {
		names := make([]string, 0, len(world.mirror))
		for _, entry := range world.mirror {
			names = append(names, strings.SplitN(entry, "=", 2)[0])
		}
		unsetting, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		if out, err := exec.CommandContext(unsetting, "systemctl", append([]string{"--user", "unset-environment"}, names...)...).CombinedOutput(); err != nil {
			t.Errorf("take the mirror from the units: %v %s", err, out)
		}
	})
	receipt["package_mirror"] = world.mirror

	// The stand-in harness, on the PATH the installed aweb runs with: the
	// timer's unit records that PATH.
	// It leaves a marker when it starts, naming the directory it started in
	// and the instance home it was given, so the run read back is one whose
	// harness ran.
	harness, markers := canonicalDir(t), canonicalDir(t)
	// The timer's unit takes this PATH, so its git, and the framework's
	// under it, is one that also records each call in fixed words.
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	gitCalls := filepath.Join(canonicalDir(t), "git-calls")
	writeFileMode(t, filepath.Join(harness, "git"), gitRecorder(realGit, gitCalls), 0o755)
	standIn := installStandInClaude(t, home, markers)
	// The framework's own capture of the login's PATH, and its own lookup on
	// it, reach the stand-in. A capture that fails is kept as that fact only.
	framework := filepath.Join(filepath.Dir(bin), "framework", "lib")
	loginPath := exec.CommandContext(ctx, "node", "--input-type=module", "-e",
		"import {captureLoginEnvironment} from "+strconv.Quote(filepath.Join(framework, "login-environment.mjs"))+
			"; import {lookupOnPath} from "+strconv.Quote(filepath.Join(framework, "instance-listing.mjs"))+
			"; const r = captureLoginEnvironment(); if (r.failure) { console.log('capture-failed'); process.exit(0) }"+
			" const hit = lookupOnPath('claude', r.env.PATH, r.env.HOME);"+
			" console.log(hit === null ? 'absent' : hit === process.argv[1] ? 'stand-in' : 'another')", standIn)
	loginPath.Env, loginPath.Dir = env, home
	reach, err := loginPath.Output()
	answer := strings.TrimSpace(string(reach))
	if !slices.Contains([]string{"stand-in", "another", "absent", "capture-failed"}, answer) {
		answer = "unreadable"
	}
	receipt["harness_on_login_path"] = answer
	if err != nil || answer != "stand-in" {
		t.Fatalf("the login shell's PATH does not reach the stand-in harness at %s: %s (%v)", standIn, answer, err)
	}
	for i, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			env[i] = "PATH=" + harness + ":" + strings.TrimPrefix(entry, "PATH=")
		}
	}
	// This case's own commands take the mirror as the timer's units do, so
	// none of them reads the catalog's repository itself.
	env = append(env, world.mirror...)
	installed := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, w.directory
		out, err := cmd.Output()
		if err != nil {
			var stderr []byte
			if exit, ok := err.(*exec.ExitError); ok {
				stderr = exit.Stderr
			}
			t.Fatalf("installed aweb %v: %v %s %s", args, err, out, stderr)
		}
		return out
	}

	// The machine added: its identity here, then the installed aweb's add in
	// the organisation's directory, which installs the wake service and the
	// timer under this user's systemd.
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	t.Cleanup(func() {
		removing, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		cmd := exec.CommandContext(removing, bin, "wake", "service", "remove", "--json")
		cmd.Env, cmd.Dir = env, home
		out, err := cmd.CombinedOutput()
		receipt["remove"] = string(out)
		if err != nil {
			t.Errorf("remove the service: %v %s", err, out)
		}
		// The organisation's directory is still registered, so the timer stays
		// (docs/design/aweb-cli.md section 2.8.2) until the guest is discarded.
		// Its own bound, from now: the removal may have taken its full two minutes.
		reading, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		after, err := exec.CommandContext(reading, "systemctl", "--user", "show", "--no-pager", "-p", "ActiveState", "oats-schedule-tick.timer").CombinedOutput()
		observed := map[string]string{"expected": "ActiveState=active: a directory is still registered", "observed": strings.TrimSpace(string(after))}
		if err != nil {
			observed["error"] = err.Error()
			t.Errorf("read the timer after removal: %v %s", err, after)
		} else if observed["observed"] != "ActiveState=active" {
			t.Errorf("the timer after removal: %s, not ActiveState=active", after)
		}
		receipt["timer_after_remove"] = observed
	})
	// tmux, as the process that runs the installed pair finds it.
	probe := exec.CommandContext(ctx, "sh", "-c", "command -v tmux && tmux -V")
	probe.Env = env
	tmux, err := probe.CombinedOutput()
	receipt["tmux"] = strings.TrimSpace(string(tmux))
	if err != nil {
		t.Fatalf("tmux under the installed pair's PATH: %v %s", err, tmux)
	}
	registered := time.Now().UTC().Truncate(time.Second)
	receipt["registered_at"] = registered.Format(time.RFC3339)
	var added machineAddOutput
	raw := installed("machine", "add", "--json")
	receipt["machine_add"] = json.RawMessage(raw)
	if err := json.Unmarshal(raw, &added); err != nil || added.Status != "already_added" || !added.Tick.Installed ||
		added.Tick.Directory != w.directory || added.Tick.Machine != "product/build-1" {
		t.Fatalf("machine add in the organisation's directory: %s, %v", raw, err)
	}
	timer, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "--no-pager", "-p", "Id,LoadState,ActiveState", "oats-schedule-tick.timer").Output()
	if err != nil || !strings.Contains(string(timer), "ActiveState=active") {
		t.Fatalf("the timer under systemd: %v %s", err, timer)
	}
	service, err := os.ReadFile(filepath.Join(home, ".config", "systemd", "user", "oats-schedule-tick.service"))
	if err != nil || !strings.Contains(string(service), filepath.Join(pair, "framework", "aweb-framework")) {
		t.Fatalf("the timer's unit does not run the installed pair's launcher: %v\n%s", err, service)
	}
	receipt["timer"], receipt["unit"] = string(timer), string(service)

	// The timer's tick runs the schedule after the registration, its harness
	// starts, and aweb schedule show reads that run back. What the receipt
	// and the log keep of each answer is its screened form (screenShow).
	instances := filepath.Join(w.directory, "agents", "reviewer", "instances")
	failed := []string{"launch-failed", "failed", "unknown", "refused", "invalid", "blocked", "skipped"}
	// A run is fresh by when it started; a launch that failed may have no home.
	fresh := func(r *scheduledRun) bool {
		if r == nil {
			return false
		}
		started, err := time.Parse(time.RFC3339Nano, r.StartedAt)
		return err == nil && !started.Before(registered)
	}
	// started is whether a harness that ran in home left its marker.
	started := func(home string) bool {
		if home == "" {
			return false
		}
		entries, _ := os.ReadDir(markers)
		for _, entry := range entries {
			raw, err := os.ReadFile(filepath.Join(markers, entry.Name()))
			if err != nil {
				continue
			}
			for _, dir := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if dir != "" && (dir == home || strings.HasPrefix(dir, home+"/")) {
					return true
				}
			}
		}
		return false
	}
	failureClassOf := func(err error) string {
		if err == nil {
			return ""
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Sprintf("exit %d", exit.ExitCode())
		}
		return failureClass(err.Error())
	}
	screened := func(a scheduleAnswer) string {
		data, _ := json.Marshal(screenShow(a, instances))
		return string(data)
	}
	// show is the installed schedule show; one that has no snapshot yet is
	// an answer to wait on, and any other failure ends the case.
	show := func() scheduleAnswer {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, "schedule", "show", "product/nightly", "--json")
		cmd.Env, cmd.Dir = env, w.directory
		raw, err := cmd.Output()
		var answer scheduleAnswer
		if json.Unmarshal(raw, &answer) != nil {
			t.Fatalf("installed aweb schedule show: %s, and an answer that is not JSON", failureClassOf(err))
		}
		receipt["schedule_show"] = screenShow(answer, instances)
		if err != nil && !answer.pending() {
			t.Fatalf("installed aweb schedule show: %s, %s", failureClassOf(err), screened(answer))
		}
		return answer
	}
	// diagnose records, for a run that failed or never came, what the timer's
	// tick did for this job since the registration, whether this user's
	// systemd gives its units the mirror's settings, and what git answers in
	// such a unit, as the tick does (mirrorProbe); each screened, so that no
	// other value of either environment or log is kept.
	diagnose := func() {
		bounded := func(limit time.Duration, name string, args ...string) (string, error) {
			running, done := context.WithTimeout(context.Background(), limit)
			defer done()
			cmd := exec.CommandContext(running, name, args...)
			// A child that keeps the pipes open cannot hold the case past the bound.
			cmd.WaitDelay = 5 * time.Second
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		journal, err := bounded(30*time.Second, "journalctl", "--user", "--no-pager", "-o", "cat", "-u", "oats-schedule-tick.service",
			"--since", fmt.Sprintf("@%d", registered.Unix()))
		receipt["cache_at_failure"] = cacheInventory(remotes)
		calls, _ := os.ReadFile(gitCalls)
		receipt["git_calls"] = screenGitCalls(string(calls), caches, map[string]string{world.tagCommit: "tag"})
		marked, _ := os.ReadDir(markers)
		receipt["harness_markers"] = len(marked)
		receipt["tick_journal"] = map[string]any{"since": registered.Format(time.RFC3339), "ticks": screenJournal(journal, "product~nightly"), "error": failureClassOf(err)}
		manager, err := bounded(30*time.Second, "systemctl", "--user", "show-environment")
		receipt["unit_environment"] = map[string]any{"mirror": mirrorPresence(manager, world.mirror), "error": failureClassOf(err)}
		// systemd stops the probe's unit, with its git children, after a
		// minute; the client's own bound comes after that.
		script := filepath.Join(t.TempDir(), "mirror-probe.sh")
		if err := os.WriteFile(script, []byte(mirrorProbe(world.remote, world.ref, world.mirror)), 0o600); err != nil {
			t.Fatal(err)
		}
		probeUnit := probeUnitCommand(script)
		probe, err := bounded(90*time.Second, probeUnit[0], probeUnit[1:]...)
		receipt["unit_git_probe"] = map[string]any{"screened": screenProbe(probe, world.ref, world.mirror), "error": failureClassOf(err)}
	}
	var last scheduleAnswer
	for until := time.Now().Add(4 * time.Minute); ; time.Sleep(10 * time.Second) {
		last = show()
		if last.OK {
			schedule := last.Result.Schedule
			candidates := []*scheduledRun{schedule.LastRun}
			if len(schedule.RecentRuns) > 0 {
				candidates = append(candidates, &schedule.RecentRuns[0]) // newest first
			}
			var observed *scheduledRun
			for _, candidate := range candidates {
				if candidate != nil && fresh(candidate) {
					observed = candidate
					break
				}
			}
			if observed != nil {
				if slices.Contains(failed, observed.Outcome) {
					diagnose()
					data, _ := json.Marshal(screenRun(observed, instances))
					t.Fatalf("the run after the registration did not launch: %s", data)
				}
				if observed.RunID != "" && started(observed.Home) {
					// The agent still runs, and so its channel still listens: it
					// is ended before the service and the stack are.
					t.Cleanup(func() {
						ending, done := context.WithTimeout(context.Background(), 2*time.Minute)
						defer done()
						cmd := exec.CommandContext(ending, bin, "retire", observed.Instance, "--json")
						cmd.Env, cmd.Dir = env, w.directory
						if out, err := cmd.CombinedOutput(); err != nil {
							t.Errorf("retire the agent that the timer started: %v %s", err, out)
						}
					})
					if !schedule.RunsHere {
						t.Fatalf("the schedule ran, though it does not run here: %s", screened(last))
					}
					// The run's screened values, flat under run as the gate's readers
					// take them, with where its harness left its marker.
					receipt["run"] = struct {
						*screenedRun
						HarnessMarker string `json:"harness_marker"`
					}{screenRun(observed, instances), "in the run's home"}
					break
				}
			}
		}
		if time.Now().After(until) {
			diagnose()
			entries, _ := os.ReadDir(markers)
			receipt["markers"] = len(entries)
			t.Fatalf("no run of product/nightly after %s whose harness started, in four minutes: %s", registered.Format(time.RFC3339), screened(last))
		}
	}
	witnessed = true
}

// installStandInClaude puts the stand-in harness where the native installer
// puts claude: ~/.local/bin, which a login shell's profile puts on PATH. A
// pane runs its harness from the login shell's PATH, not the unit's
// (framework/lib/login-environment.mjs captureLoginEnvironment; core.mjs
// launchLookup). It is created only if nothing is there, and removed only
// while it is still the file this case created.
func installStandInClaude(t *testing.T, home, markers string) string {
	t.Helper()
	return installStandIn(t, home, "claude", standInClaude(markers))
}

// installStandIn is installStandInClaude for the harness name, whose program
// is script.
func installStandIn(t *testing.T, home, name, script string) string {
	t.Helper()
	localBin := filepath.Join(home, ".local", "bin")
	standIn := filepath.Join(localBin, name)
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	created, err := os.OpenFile(standIn, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatalf("this case puts its stand-in harness at %s: %v", standIn, err)
	}
	ours, err := created.Stat()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		now, err := os.Lstat(standIn)
		if err != nil || !os.SameFile(ours, now) {
			t.Errorf("the stand-in harness at %s is no longer the file this case created; left as it is: %v", standIn, err)
			return
		}
		if err := os.Remove(standIn); err != nil {
			t.Errorf("remove the stand-in harness: %v", err)
		}
	})
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	_, werr := created.WriteString("#!" + node + "\n" + script)
	if cerr := created.Close(); werr != nil || cerr != nil {
		t.Fatalf("write the stand-in harness: %v %v", werr, cerr)
	}
	return standIn
}

// standInClaude is the stand-in harness: it leaves its marker (the directory it
// started in and the instance home it was given), then does what Claude does
// for a start the framework watches. Launched with the development-channel
// flag, it draws the confirmation for the channel it was given, and on Enter
// a session screen; the kernel answers that confirmation and completes the
// start only on it (framework/lib/launch-prompts.mjs claudeDevChannelScreens).
// A bare prompt, which is all it drew before, holds still as an unexpected
// screen and ends the start E_SPAWN_INCOMPLETE. The confirmation is the
// framework's own synthetic one (framework/test/launch-prompt-integration.test.mjs
// confirm-stub).
//
// As Claude does, it keeps its conversation under ~/.claude/projects, and goes
// on in the one that --resume names; the markers conversation and resumed say
// which. It ends by itself after 20 seconds, unless there is a marker stays.
//
// And as Claude does, it starts the servers that the plugin of --plugin-dir
// names, once the channel is confirmed, and hears what they push: the marker
// heard-claude has each push as a line, and deaf-claude why there is none.
func standInClaude(markers string) string {
	return `const fs = require('fs');
fs.writeFileSync(` + strconv.Quote(markers) + ` + '/started-' + process.pid, (process.env.PWD || process.cwd()) + '\n' + (process.env.OATS_INSTANCE_HOME || '') + '\n' + (process.env.AWEB_STANDING_IDENTITY_HOME || '') + '\n');
const markers = ` + strconv.Quote(markers) + ` + '/', resumes = process.argv.indexOf('--resume');
if (resumes > 0) fs.writeFileSync(markers + 'resumed', process.argv[resumes + 1]);
else if (process.env.OATS_INSTANCE_HOME) {
  const id = require('crypto').randomUUID(), dir = (process.env.CLAUDE_CONFIG_DIR || process.env.HOME + '/.claude') + '/projects/stand-in';
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(dir + '/' + id + '.jsonl', JSON.stringify({ type: 'user', cwd: fs.realpathSync(process.env.OATS_INSTANCE_HOME), sessionId: id }) + '\n');
  fs.writeFileSync(markers + 'conversation', id);
}
setTimeout(() => process.exit(0), fs.existsSync(markers + 'stays') ? 1200000 : 20000);
const flag = process.argv.indexOf('--dangerously-load-development-channels');
if (flag < 0) { process.stdout.write('> '); return; }
const paragraphs = ['WARNING: Loading development channels',
  '--dangerously-load-development-channels is for local channel development only. Do not use this option to run channels you have downloaded off the internet.',
  'Please use --channels to run a list of approved channels.', 'Channels: ' + process.argv[flag + 1],
  '\u276f 1. I am using this for local development', '  2. Exit', 'Enter to confirm \u00b7 Esc to cancel'];
const cols = process.stdout.columns || 80;
const wrap = p => { const rows = []; let row = ''; for (const w of p.split(' ')) { if (row && row.length + 1 + w.length > cols - 2) { rows.push('  ' + row); row = w; } else row += (row ? ' ' : '') + w; } rows.push('  ' + row); return rows; };
process.stdout.write(['\u2500'.repeat(cols), ...paragraphs.flatMap(p => [...wrap(p), ''])].join('\n'));
process.stdin.setRawMode(true); process.stdin.resume();
const listen = () => {
  const plugin = process.argv[process.argv.indexOf('--plugin-dir') + 1], deaf = why => fs.appendFileSync(markers + 'deaf-claude', why + '\n');
  try {
    for (const server of Object.values(JSON.parse(fs.readFileSync(plugin + '/.mcp.json', 'utf8')).mcpServers)) {
      const child = require('child_process').spawn(server.command, server.args.map(a => a.replaceAll('${CLAUDE_PLUGIN_ROOT}', plugin)), { stdio: ['pipe', 'pipe', 'ignore'] });
      const say = message => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
      child.on('error', error => deaf(String(error)));
      child.on('exit', code => deaf('the channel ended: ' + code));
      child.stdin.on('error', () => {});
      require('readline').createInterface({ input: child.stdout }).on('line', line => {
        const message = JSON.parse(line);
        if (message.id === 1) say({ method: 'notifications/initialized' });
        if (message.method === 'notifications/claude/channel') fs.appendFileSync(markers + 'heard-claude', JSON.stringify({ ...message.params, instance: process.env.OATS_INSTANCE_HOME }) + '\n');
      });
      say({ id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: { experimental: { 'claude/channel': {} } }, clientInfo: { name: 'stand-in', version: '1' } } });
    }
  } catch (error) { deaf(String(error)); }
};
let confirmed = false;
process.stdin.on('data', d => {
  if (!d.includes(13)) return;
  process.stdout.write('\x1b[2J\x1b[Hsession ready\n> ');
  if (!confirmed) listen();
  confirmed = true;
});
`
}
