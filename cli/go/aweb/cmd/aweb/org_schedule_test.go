//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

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
	world := scheduledOrganisation(t, t.Context(), source)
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
}

func scheduledOrganisation(t *testing.T, ctx context.Context, source string) scheduledWorld {
	t.Helper()
	useFramework(t, newOrgClient(t).framework)
	w := newFoundedWorld(t, ctx)
	return scheduleIn(t, ctx, w, source)
}

// scheduleIn applies the organisation of scheduledWorld in w; its file is read
// by the repository's framework in this process, as org apply's own tests do.
func scheduleIn(t *testing.T, ctx context.Context, w foundedWorld, source string) scheduledWorld {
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
		"  product: { souls: [reviewer], machines: { build-1: {} }, automations: { nightly: { soul: reviewer, owner: founder, runs: build-1, schedule: \"* * * * *\" } } }\n"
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
	remote, ref, mirror := frameworkMirror(t, ctx, source)
	return scheduledWorld{w: w, commit: commit, remote: remote, ref: ref, mirror: []string{"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=url.file://" + mirror + ".insteadOf", "GIT_CONFIG_VALUE_0=" + remote,
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always"}}
}

// frameworkMirror is a repository on this machine holding the oats.framework
// package of the framework at source, at the tag source's catalog pins: what
// that tag holds when it is cut from this source. remote is the catalog's
// repository, which git is to fetch from mirror instead, and ref its tag.
func frameworkMirror(t *testing.T, ctx context.Context, source string) (remote, ref, mirror string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(source, "package-catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Packages map[string]struct{ URL, Ref, Path string } `json:"packages"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	pkg := catalog.Packages["oats.framework"]
	if pkg.URL == "" || pkg.Ref == "" || pkg.Path != "framework/oats-package" {
		t.Fatalf("the catalog's oats.framework: %+v", pkg)
	}
	work := canonicalDir(t)
	if err := os.Mkdir(filepath.Join(work, "framework"), 0o755); err != nil {
		t.Fatal(err)
	}
	// cp -a keeps the package's own links (a soul's CLAUDE.md to its AGENTS.md).
	if out, err := exec.CommandContext(ctx, "cp", "-a", filepath.Join(source, "oats-package"), filepath.Join(work, pkg.Path)).CombinedOutput(); err != nil {
		t.Fatalf("copy the package: %v %s", err, out)
	}
	mirror = filepath.Join(canonicalDir(t), "aweb.git")
	for _, args := range [][]string{{"-C", work, "init", "-q"}, {"-C", work, "add", "-A"},
		{"-C", work, "-c", "user.name=witness", "-c", "user.email=witness@example.test", "commit", "-q", "-m", "oats.framework"},
		{"-C", work, "tag", pkg.Ref}, {"clone", "-q", "--bare", "--no-local", work, mirror}} {
		if out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return pkg.URL, pkg.Ref, mirror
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

// The gate case's diagnostics keep whether the mirror's settings are there
// and what git answers through them, never another value of the environment:
// not an unrelated setting, and not a git configuration value.
func TestTheGateCaseDiagnosticsKeepOnlyTheMirror(t *testing.T) {
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	remote, ref, mirror := frameworkMirror(t, t.Context(), source)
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

	// What reaches a receipt is screened: a value git reflects in its error
	// (a differing setting naming a path) is a failure class there.
	reflected := slices.Clone(expected)
	reflected[1] = "GIT_CONFIG_KEY_0=url.file:///nonexistent/" + secret + "/aweb.git.insteadOf"
	raw := rawProbe(ref, reflected)
	if !strings.Contains(raw, secret) {
		t.Fatalf("git did not reflect the setting, so this control shows nothing:\n%s", raw)
	}
	screened := strings.Join(screenProbe(raw, ref), "\n")
	if strings.Contains(screened, secret) || !strings.Contains(screened, "GIT_CONFIG_KEY_0 differs") ||
		!strings.Contains(screened, "ls-remote stderr: not-a-repository") || !strings.Contains(screened, "fetch skipped") {
		t.Fatalf("the screened probe:\n%s", screened)
	}
	if screened := strings.Join(screenProbe(probe(ref, expected), ref), "\n"); !strings.Contains(screened, "fetch exit 0") ||
		!regexp.MustCompile(`tag `+regexp.QuoteMeta(ref)+` [0-9a-f]{40}`).MatchString(screened) {
		t.Fatalf("the screened probe through the mirror:\n%s", screened)
	}
	// And so is the journal: a tick's error text, and any other line.
	journal := `{"schemaVersion":1,"ok":true,"result":{"considered":[{"workspace":"/tmp/` + secret + `","id":"product~nightly","minute":"2026-12-21T17:34","action":"launch-failed","error":"cannot read remote /tmp/` + secret + ` (not-found)"}]}}` +
		"\nnode: something " + secret + "\n"
	entries, other := screenJournal(journal)
	if data, _ := json.Marshal(entries); strings.Contains(string(data), secret) || other != 1 || len(entries) != 1 ||
		entries[0] != (tickEntry{ID: "product~nightly", Minute: "2026-12-21T17:34", Action: "launch-failed", Error: "not-found"}) {
		t.Fatalf("the screened journal: %s, %d other", data, other)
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
// each setting's presence, the exits, the expected tag with a valid object id,
// a skipped fetch, and git's error lines as their failure class.
func screenProbe(out, ref string) []string {
	kept := regexp.MustCompile(`^(GIT_CONFIG_[A-Z0-9_]+ (matches|differs|absent)|ls-remote exit [0-9]+|fetch exit [0-9]+|fetch skipped: no valid object id for refs/tags/` +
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

// tickEntry is one job the timer's tick considered, as screenJournal keeps it.
type tickEntry struct {
	ID     string `json:"id"`
	Minute string `json:"minute"`
	Action string `json:"action"`
	Error  string `json:"error_class,omitempty"`
}

// screenJournal keeps of the tick's journal only what each tick considered:
// the job, the minute, its action and its error's class. Other lines are
// counted.
func screenJournal(journal string) (entries []tickEntry, other int) {
	for _, line := range strings.Split(journal, "\n") {
		var tick struct {
			Result struct {
				Considered []struct{ ID, Minute, Action, Error string } `json:"considered"`
			} `json:"result"`
		}
		if json.Unmarshal([]byte(line), &tick) != nil {
			if strings.TrimSpace(line) != "" {
				other++
			}
			continue
		}
		for _, c := range tick.Result.Considered {
			entry := tickEntry{ID: c.ID, Minute: c.Minute, Action: c.Action}
			if c.Error != "" {
				entry.Error = failureClass(c.Error)
			}
			entries = append(entries, entry)
		}
	}
	return entries, other
}
