//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// An organisation's schedule, run by the native pair's framework as its timer
// runs it, starts the soul's agent on the organisation's path: the scheduler's
// children are the pair's too.
func TestAnOrganisationsScheduleStartsItsAgent(t *testing.T) {
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	pair := fixtureFrameworkPair(t)
	// The pair as scripts/build-aweb-dev-pair.sh builds it: its catalog's
	// oats.framework is the build's own commit, which the framework fetches.
	devPairCatalog(t, filepath.Join(pair, "framework"), source)
	world := scheduledOrganisation(t, t.Context(), source, filepath.Join(pair, "framework"))
	w := world.w

	// The machine is the person's, as aweb machine add makes it.
	selection, _ := selectedFounder(t, w)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if out, err := executeMachineAdd(t.Context(), person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %+v, %v", out, err)
	}
	// The soul's harness, a stand-in.
	harness := canonicalDir(t)
	writeFileMode(t, filepath.Join(harness, "claude"), "#!/bin/sh\nexec sleep 30\n", 0o755)
	env := append(os.Environ(), clientZoneEnv+"="+w.stack.zoneAddress(), "OATS_HOME_DIR="+canonicalDir(t), "PATH="+harness+":"+os.Getenv("PATH"))
	env = append(env, world.mirror...)
	framework := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "node", append([]string{filepath.Join(pair, "framework", frameworkbundle.LauncherName)}, args...)...)
		cmd.Env, cmd.Dir = env, w.directory
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("the pair's %v: %v %s", args, err, out)
		}
		return out
	}
	framework("automations", "refresh", "--json")
	var ran struct {
		Result struct {
			Schedule struct {
				LastRun struct {
					Outcome string `json:"outcome"`
					Error   string `json:"error"`
				} `json:"lastRun"`
			} `json:"schedule"`
		} `json:"result"`
	}
	raw := framework("schedule", "run", "product/nightly", "--json")
	if err := json.Unmarshal(raw, &ran); err != nil {
		t.Fatalf("schedule run: %s, %v", raw, err)
	}
	// This module's tests run no tmux (internal/testhome), so the start
	// stops at reading the session's tmux server. Before that it took the
	// organisation's path, which only the pair's framework takes: its seat in
	// the team (lib/seat-settings.mjs). The session, admitted by the team's
	// key holder, runs in the gate's case (installed_org_tick_witness_test.go).
	run := ran.Result.Schedule.LastRun
	if run.Outcome != "launch-failed" || !strings.Contains(run.Error, "could not read the OATS tmux server") ||
		!strings.Contains(run.Error, "test tmux refused") {
		t.Fatalf("the organisation's schedule did not reach its agent's session: %+v", run)
	}
	// The file says that carla answers for this one, and the machine is not
	// hers: an agent started here would answer to somebody else. The test of
	// the schedule says so before its day comes.
	const crossed = "this automation answers to carla, and an agent started here answers to founder ("
	var tested struct {
		Result struct{ Test struct{ Problems []string } }
	}
	if raw := framework("schedule", "test", "product/weekly", "--json"); json.Unmarshal(raw, &tested) != nil ||
		len(tested.Result.Test.Problems) != 1 || !strings.HasPrefix(tested.Result.Test.Problems[0], crossed+selection.ID+")") {
		t.Fatalf("the test of another person's automation: %s", raw)
	}
	raw = framework("schedule", "run", "product/weekly", "--json")
	if err := json.Unmarshal(raw, &ran); err != nil {
		t.Fatalf("schedule run: %s, %v", raw, err)
	}
	if run := ran.Result.Schedule.LastRun; run.Outcome != "launch-failed" || !strings.Contains(run.Error, crossed+selection.ID+")") {
		t.Fatalf("an automation of another person's: %+v", run)
	}
}

// scheduledWorld is an organisation, founded in w, that applied a committed
// aweb-org.yaml whose team product runs the soul reviewer every minute on its
// machine build-1, which w.directory's aweb-local.yaml names. mirror is the
// environment that has git fetch the framework's package from frameworkMirror.
type scheduledWorld struct {
	w      foundedWorld
	commit string
	mirror []string
	// remote and ref are the catalog's oats.framework repository and tag.
	remote, ref string
	// souls is the organisation's souls repository; tagCommit the commit the
	// mirror's tag names.
	souls, tagCommit string
}

func scheduledOrganisation(t *testing.T, ctx context.Context, source, pairFramework string) scheduledWorld {
	t.Helper()
	useFramework(t, newOrgClient(t).framework)
	w := newFoundedWorld(t, ctx)
	return scheduleIn(t, ctx, w, source, pairFramework)
}

// scheduleIn applies the organisation of scheduledWorld in w; its file is read
// by the repository's framework in this process, as org apply's own tests do.
// The mirror serves the package the pair at pairFramework asks for.
func scheduleIn(t *testing.T, ctx context.Context, w foundedWorld, source, pairFramework string) scheduledWorld {
	t.Helper()
	o := foundedOrg{w}
	t.Chdir(w.directory)
	git := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", dir, "-c", "user.name=witness", "-c", "user.email=witness@example.test"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	souls := canonicalDir(t)
	if err := os.MkdirAll(filepath.Join(souls, "souls", "reviewer"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(souls, "souls", "reviewer", "soul.yaml"), "schemaVersion: 2\nname: reviewer\ndescription: Reviews.\nwork: directory\nlaunch:\n  harness: claude\n", 0o644)
	writeFileMode(t, filepath.Join(souls, "souls", "reviewer", "AGENTS.md"), "# reviewer\n", 0o644)
	git(souls, "init", "-q")
	git(souls, "add", "-A")
	git(souls, "commit", "-q", "-m", "reviewer")

	// A founding with a service serves each team it creates
	// (serveFounderTeam); this one has none, so product is served here, as
	// that does.
	o.createTeam(t, "product")
	resolver := w.stack.TXTResolver()
	if err := serveTeam(ctx, awid.BuildTeamID(w.domain, "product"), w.stack.ServerURL, false, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("serve the team product: %v", err)
	}
	definition := "organization: " + w.domain + "\nrepositories: [" + souls + "]\nteams:\n  admin: {}\n  main: {}\n" +
		"  product: { souls: [reviewer], machines: { build-1: {} }, automations: {\n" +
		"    nightly: { soul: reviewer, owner: founder, runs: build-1, schedule: \"* * * * *\" },\n" +
		"    weekly: { soul: reviewer, owner: carla, runs: build-1, schedule: \"0 6 * * 1\" } } }\n"
	writeFileMode(t, filepath.Join(w.directory, "aweb-org.yaml"), definition, 0o644)
	git(w.directory, "init", "-q")
	git(w.directory, "remote", "add", "origin", "https://github.com/acme/org.git")
	git(w.directory, "add", "aweb-org.yaml")
	git(w.directory, "commit", "-q", "-m", "the organisation")
	if applied, err := o.apply(t, ""); err != nil {
		t.Fatalf("apply: %q, %v", applied, err)
	}
	commit := git(w.directory, "rev-parse", "HEAD")
	if got := o.published(t)["definition_commit"]; got != commit {
		t.Fatalf("applied from %v, not the commit %s", got, commit)
	}
	writeFileMode(t, filepath.Join(w.directory, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: product/build-1\n", 0o644)
	remote, ref, mirror, tagCommit := frameworkMirror(t, ctx, source, pairFramework)
	return scheduledWorld{w: w, commit: commit, remote: remote, ref: ref, souls: souls, tagCommit: tagCommit, mirror: []string{"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=url.file://" + mirror + ".insteadOf", "GIT_CONFIG_VALUE_0=" + remote,
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always"}}
}

// frameworkMirror is a repository on this machine holding the commit of
// source's repository that the catalog at pairFramework fetches oats.framework
// at: its pair's own commit (scripts/build-aweb-dev-pair.sh, which the
// framework fetches as is; framework/lib/packages.mjs catalogRefFor), else
// source's HEAD, which the catalog's tag names when it is cut there. The tag
// names that commit in the mirror too. remote is the catalog's repository,
// which git is to fetch from mirror instead.
func frameworkMirror(t *testing.T, ctx context.Context, source, pairFramework string) (remote, ref, mirror, commit string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pairFramework, "package-catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Packages map[string]struct {
			URL, Ref, Path string
			Pair           *struct{ Commit string } `json:"pair"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	pkg := catalog.Packages["oats.framework"]
	if pkg.URL == "" || pkg.Ref == "" || pkg.Path != "framework/oats-package" {
		t.Fatalf("the catalog's oats.framework: %+v", pkg)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	repository := git("-C", source, "rev-parse", "--show-toplevel")
	commit = git("-C", source, "rev-parse", "HEAD")
	if pkg.Pair != nil {
		commit = pkg.Pair.Commit
	}
	mirror = filepath.Join(canonicalDir(t), "aweb.git")
	git("init", "-q", "--bare", mirror)
	git("-C", mirror, "fetch", "-q", "--depth", "1", "--no-tags", "file://"+repository, commit)
	git("-C", mirror, "update-ref", "refs/tags/"+pkg.Ref, commit)
	return pkg.URL, pkg.Ref, mirror, commit
}

// devPairCatalog gives the catalog at pairFramework's oats.framework the pair
// entry scripts/build-aweb-dev-pair.sh writes into the pair it builds from
// source's HEAD: "<component version>+<its first 12 digits>" and the commit.
func devPairCatalog(t *testing.T, pairFramework, source string) {
	t.Helper()
	head, err := exec.CommandContext(t.Context(), "git", "-C", source, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.TrimSpace(string(head))
	var component struct{ Version string }
	if raw, err := os.ReadFile(filepath.Join(source, "oats-package", "oats-package.json")); err != nil || json.Unmarshal(raw, &component) != nil || component.Version == "" {
		t.Fatalf("the package's version: %v", err)
	}
	file := filepath.Join(pairFramework, "package-catalog.json")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[string]any
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog["packages"].(map[string]any)["oats.framework"].(map[string]any)
	if entry == nil {
		t.Fatal("the catalog has no oats.framework")
	}
	entry["pair"] = map[string]string{"version": component.Version + "+" + commit[:12], "commit": commit}
	out, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// mirrorPresence is, for each expected NAME=VALUE, whether environment (one
// NAME=VALUE a line, as systemctl --user show-environment prints it) has it:
// "matches", "differs" or "absent". No value of environment is kept.
func mirrorPresence(environment string, expected []string) map[string]string {
	have := map[string]string{}
	for _, line := range strings.Split(environment, "\n") {
		if name, value, ok := strings.Cut(line, "="); ok {
			have[name] = value
		}
	}
	presence := map[string]string{}
	for _, entry := range expected {
		name, want, _ := strings.Cut(entry, "=")
		switch got, ok := have[name]; {
		case !ok:
			presence[name] = "absent"
		case got == want:
			presence[name] = "matches"
		default:
			presence[name] = "differs"
		}
	}
	return presence
}

// mirrorProbe is a shell script that says what git sees where it runs: for
// each expected NAME=VALUE whether it is there, the lookup of remote's tag ref
// with git's exit and its error text apart, and, only for a valid object id of
// that tag, a shallow fetch of it into a temporary repository it removes on
// any exit. It prints no value of its environment.
func mirrorProbe(remote, ref string, expected []string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	var script strings.Builder
	script.WriteString("d=$(mktemp -d) || exit 1\ntrap 'rm -rf \"$d\"' EXIT\ntrap 'exit 143' TERM INT\n")
	for _, entry := range expected {
		name, want, _ := strings.Cut(entry, "=")
		script.WriteString("if [ \"${" + name + "+set}\" != set ]; then echo " + q(name+" absent") +
			"; elif [ \"$" + name + "\" = " + q(want) + " ]; then echo " + q(name+" matches") + "; else echo " + q(name+" differs") + "; fi\n")
	}
	tag := "refs/tags/" + ref
	script.WriteString("git ls-remote " + q(remote) + " " + q(tag) + " >\"$d/out\" 2>\"$d/err\"; rc=$?\n" +
		"echo \"ls-remote exit $rc\"; sed 's/^/ls-remote stderr: /' \"$d/err\"\n" +
		"oid=$(awk -v ref=" + q(tag) + " '$2 == ref {print $1}' \"$d/out\")\n" +
		"valid=no\ncase \"$oid\" in *[!0-9a-f]*|'') ;; *) if [ ${#oid} -eq 40 ] || [ ${#oid} -eq 64 ]; then valid=yes; fi ;; esac\n" +
		"if [ \"$rc\" -eq 0 ] && [ \"$valid\" = yes ]; then\n" +
		"  echo \"tag " + ref + " $oid\"\n" +
		"  git init -q \"$d/repo\" && git -C \"$d/repo\" fetch -q --depth 1 --no-tags " + q(remote) + " \"$oid\" 2>\"$d/ferr\"; echo \"fetch exit $?\"; sed 's/^/fetch stderr: /' \"$d/ferr\"\n" +
		"else\n  echo " + q("fetch skipped: no valid object id for "+tag) + "\nfi\n")
	return script.String()
}

// probeUnitCommand runs the probe script at path in a transient unit of this
// user's systemd, as the tick's unit runs: bounded by systemd, and with the
// script in a file, since systemd expands ${...} in a command line it is
// given, the shell's own included.
func probeUnitCommand(path string) []string {
	return []string{"systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
		"--property=RuntimeMaxSec=60s", "--property=TimeoutStopSec=10s", "--", "/bin/sh", path}
}

// The gate case's diagnostics keep whether the mirror's settings are there
// and what git answers through them, never another value of the environment:
// not an unrelated setting, and not a git configuration value.
func TestTheGateCaseDiagnosticsKeepOnlyTheMirror(t *testing.T) {
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	remote, ref, mirror, _ := frameworkMirror(t, t.Context(), source, source)
	expected := []string{"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=url.file://" + mirror + ".insteadOf", "GIT_CONFIG_VALUE_0=" + remote,
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always"}
	const secret = "s3cret-not-for-a-receipt"

	manager := strings.Join(append([]string{"UNRELATED_TOKEN=" + secret, "GIT_CONFIG_PARAMETERS='credential.token=" + secret + "'"}, expected[:4]...), "\n") + "\nGIT_CONFIG_VALUE_1=never\n"
	presence := mirrorPresence(manager, expected)
	if data, _ := json.Marshal(presence); strings.Contains(string(data), secret) || len(presence) != 5 ||
		presence["GIT_CONFIG_VALUE_0"] != "matches" || presence["GIT_CONFIG_VALUE_1"] != "differs" {
		t.Fatalf("the manager's environment as recorded: %s", data)
	}
	if got := mirrorPresence("", expected)["GIT_CONFIG_COUNT"]; got != "absent" {
		t.Fatalf("an empty environment: %s", got)
	}

	rawProbe := func(ref string, env []string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", mirrorProbe(remote, ref, expected))
		cmd.Env = append(append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + canonicalDir(t), "UNRELATED_TOKEN=" + secret, "GIT_SECRET_TOKEN=" + secret}, env...),
			"GIT_CONFIG_PARAMETERS='credential.token="+secret+"'")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("probe of %s: %v\n%s", ref, err, out)
		}
		return string(out)
	}
	probe := func(ref string, env []string) string {
		t.Helper()
		out := rawProbe(ref, env)
		if strings.Contains(out, secret) {
			t.Fatalf("probe of %s printed a value of its environment:\n%s", ref, out)
		}
		return out
	}
	if out := probe(ref, expected); strings.Count(out, " matches\n") != 5 || !strings.Contains(out, "ls-remote exit 0\n") ||
		!strings.Contains(out, "tag "+ref+" ") || !strings.Contains(out, "fetch exit 0\n") {
		t.Fatalf("probe through the mirror:\n%s", out)
	}
	if out := probe("framework/v0.0.0-absent", expected); !strings.Contains(out, "ls-remote exit 0\n") ||
		!strings.Contains(out, "fetch skipped: no valid object id for refs/tags/framework/v0.0.0-absent\n") || strings.Contains(out, "fetch exit") {
		t.Fatalf("probe of a tag the mirror lacks:\n%s", out)
	}
	missing := slices.Clone(expected)
	missing[1] = "GIT_CONFIG_KEY_0=url.file:///nonexistent/aweb.git.insteadOf"
	if out := probe(ref, missing); !strings.Contains(out, "ls-remote exit 128\n") || !strings.Contains(out, "does not appear to be a git repository") ||
		!strings.Contains(out, "fetch skipped") {
		t.Fatalf("probe through a mirror that is not there:\n%s", out)
	}

	// The probe reaches the unit as a file: systemd's command line carries no
	// expansion of its own (a ${NAME+set} there is an unset name to systemd).
	for _, arg := range probeUnitCommand(filepath.Join(t.TempDir(), "mirror-probe.sh")) {
		if strings.Contains(arg, "$") {
			t.Fatalf("systemd would expand the probe's command line: %q", arg)
		}
	}

	// What reaches a receipt is screened: a value git reflects in its error
	// (a differing setting naming a path) is a failure class there.
	reflected := slices.Clone(expected)
	reflected[1] = "GIT_CONFIG_KEY_0=url.file:///nonexistent/" + secret + "/aweb.git.insteadOf"
	raw := rawProbe(ref, reflected)
	if !strings.Contains(raw, secret) {
		t.Fatalf("git did not reflect the setting, so this control shows nothing:\n%s", raw)
	}
	screened := strings.Join(screenProbe(raw, ref, expected), "\n")
	if strings.Contains(screened, secret) || !strings.Contains(screened, "GIT_CONFIG_KEY_0 differs") ||
		!strings.Contains(screened, "ls-remote stderr: not-a-repository") || !strings.Contains(screened, "fetch skipped") {
		t.Fatalf("the screened probe:\n%s", screened)
	}
	if screened := strings.Join(screenProbe(probe(ref, expected)+"GIT_CONFIG_KEY_9 matches\n", ref, expected), "\n"); !strings.Contains(screened, "fetch exit 0") ||
		strings.Contains(screened, "GIT_CONFIG_KEY_9") || !strings.HasSuffix(screened, "other output") ||
		!regexp.MustCompile(`tag `+regexp.QuoteMeta(ref)+` [0-9a-f]{40}`).MatchString(screened) {
		t.Fatalf("the screened probe through the mirror:\n%s", screened)
	}
	// And so is the journal: of the expected job, a tick's error as its class,
	// a minute that parses and an action a tick takes; a tick's error that
	// names no job as the host's class; other jobs and lines as counts.
	journal := `{"schemaVersion":1,"ok":true,"result":{"considered":[` +
		`{"workspace":"/tmp/` + secret + `","id":"product~nightly","minute":"2026-12-21T17:34","action":"launch-failed","error":"cannot read remote /tmp/` + secret + ` (not-found)"},` +
		`{"id":"product~nightly","minute":"` + secret + `","action":"` + secret + `"},` +
		`{"id":"` + secret + `","minute":"` + secret + `","action":"` + secret + `"},` +
		`{"workspace":"/tmp/` + secret + `","action":"error","error":"automations refresh: ` + secret + ` exited 1"}]}}` +
		"\nnode: something " + secret + "\n"
	record := screenJournal(journal, "product~nightly")
	want := tickRecord{Considered: []tickEntry{
		{ID: "product~nightly", Minute: "2026-12-21T17:34", Action: "launch-failed", Error: "not-found", Form: "git-not-found"},
		{ID: "product~nightly", Minute: "invalid", Action: "other"},
		{ID: "host", Action: "error", Error: "other", Form: "other"},
	}, OtherJobs: 1, OtherLines: 1}
	if data, _ := json.Marshal(record); strings.Contains(string(data), secret) || !reflect.DeepEqual(record, want) {
		t.Fatalf("the screened journal: %s", data)
	}

	// And so is what schedule show answers: a run's values in their fixed
	// forms, its home only as the instance's own or not, its error as a class.
	instances := "/tmp/org/agents/reviewer/instances"
	var answer scheduleAnswer
	shown := `{"ok":true,"result":{"schedule":{"runsHere":true,"lastRun":` +
		`{"runId":"6830e3fc7111a7139569fc92","outcome":"launch-failed","scheduledFor":"2026-12-21T17:34:00.000Z","startedAt":"2026-12-21T17:34:00.263Z","error":"cannot read remote ` + secret + ` (not-found)","errorCode":"E_REMOTE_UNREADABLE"},` +
		`"recentRuns":[{"runId":"` + secret + `","outcome":"` + secret + `","scheduledFor":"` + secret + `","startedAt":"2026-12-21T17:35:00Z","instance":"` + secret + `","home":"/tmp/` + secret + `","errorCode":"E_SCREENING_SENTINEL"},` +
		`{"runId":"0123456789abcdef01234567","outcome":"launched","scheduledFor":"2026-12-21T17:36:00Z","startedAt":"2026-12-21T17:36:01Z","instance":"reviewer-nightly-202612211736","home":"` + instances + `/reviewer-nightly-202612211736"}]}}}`
	if err := json.Unmarshal([]byte(shown), &answer); err != nil {
		t.Fatal(err)
	}
	screenedShown := screenShow(answer, instances)
	if data, _ := json.Marshal(screenedShown); strings.Contains(string(data), secret) || strings.Contains(string(data), "SENTINEL") || screenedShown.State != "shown" ||
		*screenedShown.LastRun != (screenedRun{RunID: "6830e3fc7111a7139569fc92", Outcome: "launch-failed", ScheduledFor: "2026-12-21T17:34:00Z", StartedAt: "2026-12-21T17:34:00.263Z", Error: "not-found", Form: "git-not-found", Code: "E_REMOTE_UNREADABLE"}) ||
		*screenedShown.Newest != (screenedRun{RunID: "invalid", Outcome: "other", ScheduledFor: "invalid", StartedAt: "2026-12-21T17:35:00Z", Instance: "other", Home: "other", Code: "other"}) {
		t.Fatalf("the screened answer: %s", data)
	}
	answer.Result.Schedule.RecentRuns = answer.Result.Schedule.RecentRuns[1:]
	if newest := screenShow(answer, instances).Newest; *newest != (screenedRun{RunID: "0123456789abcdef01234567", Outcome: "launched",
		ScheduledFor: "2026-12-21T17:36:00Z", StartedAt: "2026-12-21T17:36:01Z", Instance: "reviewer-nightly-202612211736", Home: "expected"}) {
		t.Fatalf("the screened run that launched: %+v", *newest)
	}
	for raw, state := range map[string]string{
		`{"ok":false,"error":{"code":"E_SCHEDULE_UNKNOWN","message":"no schedule (no automations snapshot yet: run oats sync) ` + secret + `"}}`: "no-snapshot-yet",
		`{"ok":false,"error":{"code":"` + secret + `","message":"` + secret + `"}}`:                                                              "refused",
		`{"ok":false,"error":{"code":"E_SCREENING_SENTINEL","message":"` + secret + `"}}`:                                                        "refused",
	} {
		var refused scheduleAnswer
		if err := json.Unmarshal([]byte(raw), &refused); err != nil {
			t.Fatal(err)
		}
		if data, _ := json.Marshal(screenShow(refused, instances)); strings.Contains(string(data), secret) || strings.Contains(string(data), "SENTINEL") || screenShow(refused, instances).State != state {
			t.Fatalf("the screened refusal: %s", data)
		}
	}

	// A run's error keeps the form of the framework's message, never its words.
	oid := strings.Repeat("ab", 20)
	for text, form := range map[string]string{
		"remote https://" + secret + "/aweb.git has no ref matching framework/v1.32.0":                                       "no-ref",
		"remote https://" + secret + "/aweb.git returned a non-OID for framework/v1.32.0":                                    "non-oid",
		oid + " in https://" + secret + "/aweb.git is missing, not a commit":                                                 "not-a-commit",
		"cannot read remote https://" + secret + " (not-found): blob " + oid + " at " + oid + " was not fetched":             "blob-not-fetched",
		"cannot fetch commit 5adadada98ef of oats.framework into the clone /tmp/" + secret + " from its remote":              "clone-fetch",
		"spawn: cannot read remote https://github.com/awebai/aweb.git (not-found)":                                           "git-not-found",
		"cannot read remote https://" + secret + " (unknown): " + secret:                                                     "git-unknown",
		"claude is not available to its pane: claude was not found on " + secret + ", and a pane looks its harness up there": "harness-not-on-pane-path",
		"spawn failed: " + secret + "; rollback INCOMPLETE: " + secret:                                                       "retained-effects",
		"claude is not installed on this machine (" + secret + "); the host default chose it":                                "harness-not-installed",
		secret: "other",
	} {
		if got := errorForm(text); got != form {
			t.Errorf("errorForm(%q) = %s, want %s", text, got, form)
		}
	}
	// And the framework's cache as counts and its known records.
	cache := filepath.Join(t.TempDir(), "remotes")
	if got := cacheInventory(cache); got.Error != "absent" || got.Repositories != 0 {
		t.Fatalf("an absent cache: %+v", got)
	}
	for _, dir := range []string{strings.Repeat("0a", 32), strings.Repeat("1b", 32), ".observed", ".locks", secret} {
		if err := os.MkdirAll(filepath.Join(cache, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := cacheInventory(cache)
	if data, _ := json.Marshal(got); got.Repositories != 2 || !reflect.DeepEqual(got.Records, []string{".locks", ".observed", "other"}) || strings.Contains(string(data), secret) {
		t.Fatalf("the cache: %s", data)
	}

	// A recording git keeps each call in fixed words; its streams pass through.
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	recorder, log := filepath.Join(t.TempDir(), "git"), filepath.Join(t.TempDir(), "calls")
	writeFileMode(t, recorder, gitRecorder(realGit, log), 0o755)
	runRecorded := func(args ...string) (string, string, error) {
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(t.Context(), recorder, args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	repoDir := filepath.Join(t.TempDir(), "r")
	if _, _, err := runRecorded("init", "-q", repoDir); err != nil {
		t.Fatal(err)
	}
	if out, _, err := runRecorded("-C", repoDir, "-c", "core.quotepath=off", "rev-parse", "--git-dir"); err != nil || strings.TrimSpace(out) != ".git" {
		t.Fatalf("a recorded rev-parse: %q, %v", out, err)
	}
	absentRepo := filepath.Join(t.TempDir(), secret, "aweb.git")
	if _, stderr, err := runRecorded("ls-remote", absentRepo); err == nil || !strings.Contains(stderr, secret) {
		t.Fatalf("a recorded ls-remote of a missing repository: %v, %q", err, stderr)
	}
	// A fetch, in a directory named as a framework cache is, of an object its
	// remote does not hold: what the tick's failed fetch was.
	cacheName, wanted, unknown := strings.Repeat("c4", 32), strings.Repeat("ab", 20), strings.Repeat("cd", 20)
	cacheDir := filepath.Join(t.TempDir(), cacheName)
	if _, _, err := runRecorded("init", "-q", "--bare", cacheDir); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := runRecorded("-C", cacheDir, "fetch", "-q", "file://"+repoDir, wanted); err == nil || !strings.Contains(stderr, "not our ref") {
		t.Fatalf("a recorded fetch of an object its remote lacks: %v, %q", err, stderr)
	}
	if _, _, err := runRecorded("-C", cacheDir, "fetch", "-q", "file://"+repoDir, unknown); err == nil {
		t.Fatal("a recorded fetch of another object its remote lacks succeeded")
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	recorded := screenGitCalls(string(calls)+secret+"\nfetchx 1 not-found - -\nfetch 1 s3cret-reason - -\nfetch 1 - "+secret+" -\n",
		map[string]string{cacheName: "package"}, map[string]string{wanted: "tag"})
	if strings.Contains(string(calls), secret) || recorded.Calls != 6 || recorded.Other != 4 ||
		!reflect.DeepEqual(recorded.Failed, []string{"ls-remote 128 not-a-repository - -", "fetch 128 not-our-ref package tag", "fetch 128 not-our-ref package other"}) {
		t.Fatalf("the recorded calls: %q, %+v", calls, recorded)
	}
	if data, _ := json.Marshal(recorded); strings.Contains(string(data), cacheName) || strings.Contains(string(data), wanted) {
		t.Fatalf("the screened calls keep a cache's name or an object id: %s", data)
	}

	// The recorder passes git's stderr through as it is written, and a kill of
	// its group leaves no scratch behind.
	slowDir := t.TempDir()
	slowGit := filepath.Join(slowDir, "slow-git")
	writeFileMode(t, slowGit, "#!/bin/sh\nprintf 'live-marker\\n' >&2\nexec sleep 30\n", 0o755)
	slowLog := filepath.Join(slowDir, "calls")
	writeFileMode(t, filepath.Join(slowDir, "git"), gitRecorder(slowGit, slowLog), 0o755)
	slow := exec.Command(filepath.Join(slowDir, "git"), "fetch", "origin")
	slow.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderrPipe, err := slow.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := slow.Start(); err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stderrPipe).ReadString('\n')
		seen <- line
	}()
	select {
	case line := <-seen:
		if line != "live-marker\n" {
			t.Fatalf("the recorder's live stderr: %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the recorder held git's stderr back")
	}
	if err := syscall.Kill(-slow.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = slow.Wait()
	if left, _ := filepath.Glob(filepath.Join(slowDir, "git-stderr.*")); len(left) != 0 {
		t.Fatalf("a killed recorder left its scratch: %v", left)
	}
}

// failureClass is git's or the kernel's failure text (its reasons, such as
// "(not-found)", included) as one of a fixed set of classes, so that no word
// of it reaches a receipt.
func failureClass(text string) string {
	text = strings.ToLower(text)
	for _, class := range []struct{ name, pattern string }{
		{"not-a-repository", "does not appear to be a git repository|no such file or directory"},
		{"transport-refused", "transport .* not allowed"},
		{"auth", `\(auth\)|authentication|permission denied|could not read username|403|forbidden`},
		{"network", `\((network|timeout)\)|could not resolve|unable to access|connection|timed out`},
		{"not-found", `not[ -]found|not our ref|couldn't find remote ref|no ref matching|bad object|not a valid object`},
	} {
		if regexp.MustCompile(class.pattern).MatchString(text) {
			return class.name
		}
	}
	return "other"
}

// screenProbe keeps of mirrorProbe's output for ref only its fixed forms:
// each expected setting's presence, the exits, the expected tag with a valid
// object id, a skipped fetch, and git's error lines as their failure class.
// Anything else is "other output".
func screenProbe(out, ref string, expected []string) []string {
	names := make([]string, 0, len(expected))
	for _, entry := range expected {
		name, _, _ := strings.Cut(entry, "=")
		names = append(names, regexp.QuoteMeta(name))
	}
	kept := regexp.MustCompile(`^((` + strings.Join(names, "|") + `) (matches|differs|absent)|ls-remote exit [0-9]{1,3}|fetch exit [0-9]{1,3}|fetch skipped: no valid object id for refs/tags/` +
		regexp.QuoteMeta(ref) + `|tag ` + regexp.QuoteMeta(ref) + ` ([0-9a-f]{40}|[0-9a-f]{64}))$`)
	var screened []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		switch {
		case kept.MatchString(line):
			screened = append(screened, line)
		case strings.HasPrefix(line, "ls-remote stderr: "), strings.HasPrefix(line, "fetch stderr: "):
			step, text, _ := strings.Cut(line, " stderr: ")
			screened = append(screened, step+" stderr: "+failureClass(text))
		case line != "":
			screened = append(screened, "other output")
		}
	}
	return screened
}

// errorForm is which of the framework's remote-read failures a run's error
// is, by the fixed form of its message (framework/lib/remote.mjs and
// lib/core.mjs), with a git failure's reason; "other" for any other text.
func errorForm(text string) string {
	for _, form := range []struct{ name, pattern string }{
		{"no-ref", `remote \S+ has no ref matching `},
		{"non-oid", `remote \S+ returned a non-OID for `},
		{"not-a-commit", `[0-9a-f]{40,64} in \S+ is (a [a-z]+|missing), not a commit`},
		{"blob-not-fetched", `cannot read remote \S+ \(not-found\): blob [0-9a-f]{40,64} at [0-9a-f]{40,64} was not fetched`},
		{"clone-fetch", `cannot fetch commit [0-9a-f]+ of \S+ into the clone `},
		{"harness-not-on-pane-path", `^\S+ is not available to its pane: `},
		{"harness-not-installed", `^\S+ is not installed on this machine \(`},
		// A spawn whose rollback kept effects it could not undo
		// (framework/lib/schedule.mjs reportsRetainedEffects).
		{"retained-effects", `(?i)INCOMPLETE|quarantin|retain|could not (be )?(verif|confirm)`},
	} {
		if regexp.MustCompile(form.pattern).MatchString(text) {
			return form.name
		}
	}
	if m := regexp.MustCompile(`cannot read remote \S+ \((not-found|auth|network|timeout|unknown|killed|cache)\)`).FindStringSubmatch(text); m != nil {
		return "git-" + m[1]
	}
	return "other"
}

// cacheEntry is how a receipt keeps the framework's remote cache: how many
// repositories it holds and which of its records are there.
type cacheEntry struct {
	Repositories int      `json:"repositories"`
	Records      []string `json:"records"`
	Error        string   `json:"error,omitempty"`
}

var cacheRepositoryForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

func cacheInventory(dir string) cacheEntry {
	entries, err := os.ReadDir(dir)
	inventory := cacheEntry{Records: []string{}}
	if err != nil {
		inventory.Error = "absent"
		if !errors.Is(err, fs.ErrNotExist) {
			inventory.Error = "unreadable"
		}
		return inventory
	}
	for _, entry := range entries {
		switch name := entry.Name(); {
		case cacheRepositoryForm.MatchString(name):
			inventory.Repositories++
		case slices.Contains([]string{".locks", ".observed", ".parsed"}, name):
			inventory.Records = append(inventory.Records, name)
		default:
			inventory.Records = append(inventory.Records, "other")
		}
	}
	return inventory
}

// The subcommands gitRecorder names, and the framework's not-found texts
// (framework/lib/remote.mjs classifyText) it names a failed call's error by,
// most particular first; anything else is "other" and "-".
var (
	gitRecorderVerbs = []string{"fetch", "ls-remote", "cat-file", "init", "config", "rev-parse", "ls-tree", "rev-list", "remote",
		"show-ref", "update-ref", "for-each-ref", "clone", "worktree", "checkout", "archive", "hash-object", "merge-base", "log",
		"show", "diff", "status", "branch", "tag", "commit", "add", "symbolic-ref", "other"}
	gitRecorderReasons = []struct{ name, pattern string }{
		{"repository-not-found", "repository not found"}, {"not-a-repository", "does not appear to be a git repository"},
		{"no-such-file", "no such file or directory"}, {"not-our-ref", "not our ref"}, {"unadvertised-object", "unadvertised object"},
		{"no-remote-ref", "couldn.t find remote ref"}, {"no-remote-ref", "remote ref .* not found"},
		{"not-a-valid-object", "not a valid object name"}, {"not-a-tree", "not a tree object"}, {"bad-object", "bad object"},
		{"not-a-valid-revision", "is not a valid revision"}, {"no-such-ref", "no such ref"}, {"not-found", "not found"},
	}
)

// hexGlob is a shell pattern for n lowercase hexadecimal characters.
func hexGlob(n int) string { return strings.Repeat("[0-9a-f]", n) }

// gitRecorder is a git that runs real and appends, for each call, a line to
// log in fixed words only: the subcommand (gitRecorderVerbs), git's exit,
// which of gitRecorderReasons its error matched, or "-", and for a failed
// call the name of its -C directory when that is a framework cache's
// (64 hex characters) and the object id it names, each or "-". Its streams pass
// through as git writes them: stderr through tee into a scratch file in
// log's directory, which a trap removes, as the case's own directory does if
// the recorder is killed outright.
func gitRecorder(real, log string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	var reasons []string
	for _, r := range gitRecorderReasons {
		reasons = append(reasons, q(r.name+":"+r.pattern))
	}
	scratch := q(filepath.Join(filepath.Dir(log), "git-stderr.XXXXXX"))
	return "#!/bin/sh\n" +
		"err=; rcf=\ntrap 'rm -f \"$err\" \"$rcf\"' EXIT\ntrap 'exit 143' TERM INT HUP\n" +
		"verb=other; cache=-; oid=-; prev=\nfor a in \"$@\"; do case \"$prev\" in -C) case \"${a##*/}\" in " + hexGlob(64) + ") cache=${a##*/} ;; esac ;; esac; prev=\"$a\"\n" +
		"  case \"$a\" in " + hexGlob(40) + "|" + hexGlob(64) + ") oid=\"$a\" ;; esac\ndone\n" +
		"for a in \"$@\"; do case \"$skip\" in 1) skip=; continue ;; esac\n" +
		"  case \"$a\" in -C|-c) skip=1 ;; -*) ;; *) verb=\"$a\"; break ;; esac\ndone\n" +
		"case \"$verb\" in " + strings.Join(gitRecorderVerbs, "|") + ") ;; *) verb=other ;; esac\n" +
		"err=$(mktemp " + scratch + ") && rcf=$(mktemp " + scratch + ") || exit 1\n" +
		"{ { " + q(real) + " \"$@\"; echo $? >\"$rcf\"; } 2>&1 1>&3 3>&- | tee \"$err\" >&2 3>&-; } 3>&1\n" +
		"rc=$(cat \"$rcf\"); [ -n \"$rc\" ] || rc=1\nwhy=-\n" +
		"if [ \"$rc\" -ne 0 ]; then t=$(tr 'A-Z' 'a-z' <\"$err\")\n  for p in " + strings.Join(reasons, " ") + "; do\n" +
		"    if printf '%s' \"$t\" | grep -Eq \"${p#*:}\"; then why=${p%%:*}; break; fi\n  done\nfi\n" +
		"[ \"$rc\" -ne 0 ] || { cache=-; oid=-; }\n" +
		"printf '%s %s %s %s %s\\n' \"$verb\" \"$rc\" \"$why\" \"$cache\" \"$oid\" >>" + q(log) + "\nexit \"$rc\"\n"
}

// gitCallRecord is the git calls gitRecorder logged: how many, and the
// failed ones in its fixed words, their cache and object as what they are.
type gitCallRecord struct {
	Calls  int      `json:"calls"`
	Failed []string `json:"failed"`
	Other  int      `json:"other_lines"`
}

// screenGitCalls keeps of gitRecorder's log only lines in its form whose
// subcommand and reason are its own; any other line is counted. A failed
// call's cache is named by caches (a cache's directory name to what it
// holds) and its object by objects (an object id to what it is), else
// "other"; neither name nor id is kept.
func screenGitCalls(log string, caches, objects map[string]string) gitCallRecord {
	reasons := []string{"-"}
	for _, r := range gitRecorderReasons {
		reasons = append(reasons, r.name)
	}
	hex := regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	named := func(value string, known map[string]string) (string, bool) {
		switch {
		case value == "-":
			return "-", true
		case !hex.MatchString(value):
			return "", false
		case known[value] != "":
			return known[value], true
		}
		return "other", true
	}
	record := gitCallRecord{Failed: []string{}}
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 5 || strings.Join(fields, " ") != line || !slices.Contains(gitRecorderVerbs, fields[0]) ||
			!regexp.MustCompile(`^[0-9]{1,3}$`).MatchString(fields[1]) || !slices.Contains(reasons, fields[2]) {
			record.Other++
			continue
		}
		cache, okCache := named(fields[3], caches)
		object, okObject := named(fields[4], objects)
		if !okCache || !okObject {
			record.Other++
			continue
		}
		record.Calls++
		if fields[1] != "0" {
			record.Failed = append(record.Failed, strings.Join([]string{fields[0], fields[1], fields[2], cache, object}, " "))
		}
	}
	return record
}

// allowed is value when allow has it, else "other".
func allowed(allow []string, value string) string {
	if slices.Contains(allow, value) {
		return value
	}
	return "other"
}

// The actions a tick says it took for a job, and the outcomes a run records
// (framework/lib/schedule.mjs).
var (
	tickActions = []string{"launched", "launch-failed", "skipped", "error", "deregistered", "would-deregister", "due", "started", "delivered"}
	runOutcomes = []string{"launched", "launch-failed", "starting", "active", "ended", "stopped", "invalid", "unknown",
		"delivered", "skipped", "blocked", "failed", "refused", "completed"}
)

// tickEntry is one job the timer's tick considered, as screenJournal keeps it.
type tickEntry struct {
	ID     string `json:"id"`
	Minute string `json:"minute,omitempty"`
	Action string `json:"action"`
	Error  string `json:"error_class,omitempty"`
	Form   string `json:"error_form,omitempty"`
}

// tickRecord is the tick's journal as a receipt keeps it.
type tickRecord struct {
	Considered []tickEntry `json:"considered"`
	OtherJobs  int         `json:"other_jobs"`
	OtherLines int         `json:"other_lines"`
}

// screenJournal keeps of the tick's journal what each tick considered for
// the job id (its minute, if it parses, its action, if a tick takes it, and
// its error's class) and the class of a tick's error that names no job, as
// the job "host". Other jobs and other lines are counted.
func screenJournal(journal, id string) tickRecord {
	record := tickRecord{Considered: []tickEntry{}}
	for _, line := range strings.Split(journal, "\n") {
		var tick struct {
			Result struct {
				Considered []struct{ ID, Minute, Action, Error string } `json:"considered"`
			} `json:"result"`
		}
		if json.Unmarshal([]byte(line), &tick) != nil {
			if strings.TrimSpace(line) != "" {
				record.OtherLines++
			}
			continue
		}
		for _, c := range tick.Result.Considered {
			var entry tickEntry
			switch c.ID {
			case id:
				entry = tickEntry{ID: id, Minute: "invalid", Action: allowed(tickActions, c.Action)}
				if _, err := time.Parse("2006-01-02T15:04", c.Minute); err == nil {
					entry.Minute = c.Minute
				}
			case "":
				entry = tickEntry{ID: "host", Action: allowed(tickActions, c.Action)}
			default:
				record.OtherJobs++
				continue
			}
			if c.Error != "" {
				entry.Error, entry.Form = failureClass(c.Error), errorForm(c.Error)
			}
			record.Considered = append(record.Considered, entry)
		}
	}
	return record
}

// scheduledRun is a run as aweb schedule show answers it.
type scheduledRun struct {
	RunID        string `json:"runId"`
	Outcome      string `json:"outcome"`
	ScheduledFor string `json:"scheduledFor"`
	StartedAt    string `json:"startedAt"`
	Instance     string `json:"instance"`
	Home         string `json:"home"`
	Error        string `json:"error"`
	ErrorCode    string `json:"errorCode"`
}

// scheduleAnswer is aweb schedule show --json's answer.
type scheduleAnswer struct {
	OK    bool `json:"ok"`
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Result struct {
		Schedule struct {
			RunsHere   bool           `json:"runsHere"`
			LastRun    *scheduledRun  `json:"lastRun"`
			RecentRuns []scheduledRun `json:"recentRuns"`
		} `json:"schedule"`
	} `json:"result"`
}

// pending is whether the answer says the organisation's automations have no
// snapshot yet, which the timer's first tick takes.
func (a scheduleAnswer) pending() bool {
	return !a.OK && a.Error.Code == "E_SCHEDULE_UNKNOWN" && strings.Contains(a.Error.Message, "no automations snapshot yet")
}

// screenedRun is a run as a receipt keeps it: each value in its fixed form,
// or the word for a value that has none; the home only as whether it is the
// instance's own under instances.
type screenedRun struct {
	RunID        string `json:"run_id"`
	Outcome      string `json:"outcome"`
	ScheduledFor string `json:"scheduled_for"`
	StartedAt    string `json:"started_at"`
	Instance     string `json:"instance,omitempty"`
	Home         string `json:"home,omitempty"`
	Error        string `json:"error_class,omitempty"`
	Form         string `json:"error_form,omitempty"`
	// Code is the framework's error code, a fixed vocabulary (lib/errors.mjs).
	Code string `json:"error_code,omitempty"`
}

var (
	runIDForm    = regexp.MustCompile(`^[0-9a-f]{24}$`)
	instanceForm = regexp.MustCompile(`^reviewer-nightly-[0-9]{12}(-[0-9]{1,3})?$`)
)

func screenRun(r *scheduledRun, instances string) *screenedRun {
	if r == nil {
		return nil
	}
	when := func(value string) string {
		if at, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return at.UTC().Format(time.RFC3339Nano)
		}
		return "invalid"
	}
	screened := &screenedRun{RunID: "invalid", Outcome: allowed(runOutcomes, r.Outcome), ScheduledFor: when(r.ScheduledFor), StartedAt: when(r.StartedAt)}
	if runIDForm.MatchString(r.RunID) {
		screened.RunID = r.RunID
	}
	if r.Instance != "" {
		screened.Instance = "other"
		if instanceForm.MatchString(r.Instance) {
			screened.Instance = r.Instance
		}
	}
	if r.Home != "" {
		screened.Home = "other"
		if screened.Instance != "other" && r.Home == filepath.Join(instances, r.Instance) {
			screened.Home = "expected"
		}
	}
	if r.Error != "" {
		screened.Error, screened.Form = failureClass(r.Error), errorForm(r.Error)
	}
	if r.ErrorCode != "" {
		screened.Code = "other"
		if frameworkErrorCodes()[r.ErrorCode] {
			screened.Code = r.ErrorCode
		}
	}
	return screened
}

// screenedShow is a schedule show answer as a receipt keeps it.
type screenedShow struct {
	State    string       `json:"state"`
	Code     string       `json:"code,omitempty"`
	RunsHere bool         `json:"runs_here,omitempty"`
	LastRun  *screenedRun `json:"last_run,omitempty"`
	Newest   *screenedRun `json:"newest_run,omitempty"`
}

// frameworkErrorCodes is the framework's error codes, every E_ literal of
// its source: a receipt keeps a code only when it is exactly one of them. The
// installed pair is built from this same source, read from the package's own
// directory (processDirectory) whatever directory a case has moved to since.
var frameworkErrorCodes = sync.OnceValue(func() map[string]bool {
	known := map[string]bool{}
	literal := regexp.MustCompile("[\"'`](E_[A-Z0-9_]+)[\"'`]")
	for _, dir := range []string{"lib", "bin"} {
		files, _ := filepath.Glob(filepath.Join(processDirectory, "../../../../../framework", dir, "*.mjs"))
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				continue
			}
			for _, m := range literal.FindAllStringSubmatch(string(raw), -1) {
				known[m[1]] = true
			}
		}
	}
	return known
})

func screenShow(a scheduleAnswer, instances string) screenedShow {
	switch {
	case a.pending():
		return screenedShow{State: "no-snapshot-yet"}
	case !a.OK:
		code := "other"
		if frameworkErrorCodes()[a.Error.Code] {
			code = a.Error.Code
		}
		return screenedShow{State: "refused", Code: code}
	}
	schedule := a.Result.Schedule
	show := screenedShow{State: "shown", RunsHere: schedule.RunsHere, LastRun: screenRun(schedule.LastRun, instances)}
	if len(schedule.RecentRuns) > 0 {
		show.Newest = screenRun(&schedule.RecentRuns[0], instances)
	}
	return show
}

// The screen keeps the framework's codes when the first read of them comes
// after a case has moved to another directory, as the installed case does:
// in a process of its own, so that nothing has read them before.
func TestTheErrorCodeScreenReadsTheSourceAfterAMove(t *testing.T) {
	if os.Getenv("AWEB_ERROR_CODES_COLD") == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTheErrorCodeScreenReadsTheSourceAfterAMove$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "AWEB_ERROR_CODES_COLD=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestTheErrorCodeScreenReadsTheSourceAfterAMove") {
			t.Fatalf("the screen in a fresh process after a move: %v\n%s", err, out)
		}
		return
	}
	t.Chdir(t.TempDir())
	run := screenRun(&scheduledRun{RunID: "0123456789abcdef01234567", Outcome: "unknown", ScheduledFor: "2026-12-21T20:38:00Z", StartedAt: "2026-12-21T20:38:01Z", Error: "spawn failed", ErrorCode: "E_REMOTE_UNREADABLE"}, "/tmp/instances")
	if run.Code != "E_REMOTE_UNREADABLE" {
		t.Fatalf("a known run code after a move: %q", run.Code)
	}
	for code, want := range map[string]string{"E_REMOTE_UNREADABLE": "E_REMOTE_UNREADABLE", "E_SCREENING_SENTINEL": "other"} {
		var refused scheduleAnswer
		if err := json.Unmarshal([]byte(`{"ok":false,"error":{"code":"`+code+`","message":"refused"}}`), &refused); err != nil {
			t.Fatal(err)
		}
		if got := screenShow(refused, "/tmp/instances"); got.State != "refused" || got.Code != want {
			t.Fatalf("a refusal coded %s after a move: %+v", code, got)
		}
	}
}
