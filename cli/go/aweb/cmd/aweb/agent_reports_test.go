package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// The applied file decides, read by the real framework at the commit that the
// real registry's record names; the file that lies in the directory does not.
// Where none was applied, the machine's own choice does. What is not known is no.
func TestTheAppliedFileDecidesWhetherAgentsAreReported(t *testing.T) {
	o := foundOrg(t)
	framework, err := foregroundFramework()
	if err != nil {
		t.Fatal(err)
	}
	clock, chosen, logged := time.Now(), false, []string{}
	rule := func() *agentReports {
		return &agentReports{resolver: o.stack.TXTResolver(), framework: framework, now: func() time.Time { return clock },
			chosen: func() (bool, error) { return chosen, nil }, logf: func(format string, args ...any) { logged = append(logged, format) }}
	}
	kept := rule()
	expect := func(what string, want bool) {
		t.Helper()
		clock = clock.Add(reportsAsked)
		for name, r := range map[string]*agentReports{"a rule that ran before": kept, "a new one": rule()} {
			if got := r.allows(t.Context(), o.domain, []string{o.directory}); got.agents != want || got.automations {
				t.Fatalf("%s: %s says %+v, want %v of the agents alone; it said %q", what, name, got, want, logged)
			}
		}
	}
	git := func(args ...string) { t.Helper(); gitHere(t, args...) }
	teams := "  admin: {}\n  main: {}\n"
	apply := func(what string) {
		t.Helper()
		if out, err := o.apply(t, ""); err != nil {
			t.Fatalf("%s: %v %s", what, err, out)
		}
	}
	expect("no file applied, and nothing chosen here", false)
	chosen = true
	expect("no file applied, and yes chosen here", true)

	// What org create wrote says yes, and counts once it is applied.
	written, err := os.ReadFile(orgDefinitionFile)
	if err != nil || !bytes.Contains(written, []byte("  report-agents: true\n")) || !bytes.Contains(written, []byte("\n  # report-automations: true\n")) || bytes.Contains(written, []byte("\n  report-automations")) {
		t.Fatalf("a new organization's file: %v\n%s", err, written)
	}
	chosen = false
	git("init", "-q")
	git("add", orgDefinitionFile)
	expect("a new file that is not applied", false)
	git("commit", "-q", "-m", "the organization")
	says := func(what string, output string, err error, want string) {
		t.Helper()
		saysThat(t, what, output, err, want)
	}
	planned, err := o.plan(t)
	says("plan of a yes that is committed", planned, err, "let each team see whether its agents work, and when they ran (report-agents); it holds once")
	apply("the new file")
	planned, err = o.plan(t)
	says("plan of the applied file", planned, err, "There is nothing to apply.")
	expect("the new file applied", true)

	// Taking the yes back is said, and does not fail in silence.
	o.define(t, teams)
	planned, err = o.plan(t)
	says("plan of a yes taken back", planned, err, "stop telling teams whether the organization's agents work, and when they ran (report-agents); it holds once")
	said, err := o.apply(t, "")
	says("apply of one that is not committed", said, err, "Commit it, then run aweb org apply again. Nothing was applied")
	expect("a yes taken back without a commit", true)
	git("commit", "-qam", "silence")
	chosen = true
	expect("a file that is not applied changes nothing", true)
	apply("a silent file")
	expect("a silent file is no, whatever is chosen here", false)
	o.define(t, teams+"rules:\n  report-agents: false\n")
	git("commit", "-qam", "no")
	apply("no")
	expect("a file that says no", false)
	o.define(t, teams+"rules:\n  report-agents: true\n")
	planned, err = o.plan(t)
	says("plan of a yes that is not committed", planned, err, "report-agents: true (nothing is told yet; it holds once")
	git("commit", "-qam", "yes")
	apply("yes")
	expect("a file that says yes", true)

	// A machine without the organisation's directory cannot read the file.
	if got := rule().allows(t.Context(), o.domain, nil); got != (reportsAllowed{unknown: true}) {
		t.Error("a file that is not here counts as yes")
	}
	// An answer holds for an hour, no longer.
	kept.resolver = failingTXTResolver{}
	clock = clock.Add(reportsAsked)
	if !kept.allows(t.Context(), o.domain, []string{o.directory}).agents {
		t.Error("the last answer is dropped at once when the registry is away")
	}
	clock = clock.Add(reportsHold)
	if got := kept.allows(t.Context(), o.domain, []string{o.directory}); got != (reportsAllowed{unknown: true}) {
		t.Error("the last answer holds for more than an hour")
	}

	// A newer file that this machine cannot read ends the answer at once.
	kept.resolver = o.stack.TXTResolver()
	clock = clock.Add(reportsAsked)
	if !kept.allows(t.Context(), o.domain, nil).agents {
		t.Fatalf("the file that was read says yes, and the record names it still; it said %q", logged)
	}
	o.define(t, teams)
	git("commit", "-qam", "silence again")
	apply("silence again")
	clock = clock.Add(reportsAsked)
	if got := kept.allows(t.Context(), o.domain, nil); got != (reportsAllowed{unknown: true}) {
		t.Error("an older file's yes holds although a newer one was applied")
	}
	// What only a person can change is asked for once an hour.
	o.define(t, teams+"rules:\n  report-agents: true\n")
	git("commit", "-qam", "yes again")
	apply("yes again")
	clock = clock.Add(reportsAskedSeldom - time.Minute)
	if kept.allows(t.Context(), o.domain, []string{o.directory}).agents {
		t.Error("a file that could not be read is asked for again within the hour")
	}
	clock = clock.Add(time.Minute)
	if !kept.allows(t.Context(), o.domain, []string{o.directory}).agents {
		t.Errorf("a file that can be read now is not, after an hour; it said %q", logged)
	}
	// Nobody signed that a domain has no organisation: that is not known.
	chosen = true
	if rule().allows(t.Context(), "nobody."+o.domain, nil).agents {
		t.Error("a domain of no organisation counts as one that never applied a file")
	}
}

// gitHere runs git in the working directory, as somebody.
func gitHere(t *testing.T, args ...string) {
	t.Helper()
	run := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func saysThat(t *testing.T, what, output string, err error, want string) {
	t.Helper()
	if err != nil {
		output += err.Error()
	}
	if !strings.Contains(output, want) {
		t.Fatalf("%s: %q does not say %q", what, output, want)
	}
}

// The automations have a line of their own, which counts only beside a yes to
// the agents; the plan says what each change of it does.
func TestTheAppliedFileDecidesWhetherAutomationsAreReported(t *testing.T) {
	o := foundOrg(t)
	framework, err := foregroundFramework()
	if err != nil {
		t.Fatal(err)
	}
	gitHere(t, "init", "-q")
	applied := func(rules string, want reportsAllowed, plans ...string) {
		t.Helper()
		o.define(t, "  admin: {}\n  main: {}\nrules:\n"+rules)
		gitHere(t, "add", orgDefinitionFile)
		gitHere(t, "commit", "-q", "-m", "rules")
		planned, err := o.plan(t)
		for _, plan := range plans {
			saysThat(t, "the plan of "+rules, planned, err, plan)
		}
		if out, err := o.apply(t, ""); err != nil {
			t.Fatalf("%s: %v %s", rules, err, out)
		}
		r := &agentReports{resolver: o.stack.TXTResolver(), framework: framework, now: time.Now, chosen: func() (bool, error) { return true, nil }, logf: t.Logf}
		if got := r.allows(t.Context(), o.domain, []string{o.directory}); got != want {
			t.Fatalf("%s: %+v, want %+v", rules, got, want)
		}
	}
	applied("  report-agents: true\n  report-automations: true\n", reportsAllowed{agents: true, automations: true},
		startsReportsChange, "the watched repositories by their full names", "an aweb before 0.1.12 can't read a file with this line; it holds once")
	applied("  report-agents: false\n  report-automations: true\n", reportsAllowed{}, idleAutomationReports, stopsAutomationReportsChange, stopsReportsChange)
	// The line of 0.1.11 covers the agents alone.
	applied("  report-agents: true\n", reportsAllowed{agents: true}, startsReportsChange)
}

// A record without a commit that holds what only a file can say.
func TestARecordOfAFileThatWasNotCommitted(t *testing.T) {
	record := orgcreate.InitialOrganisationRecord("acme.com", "https://registry.example", true)
	if recordOfAFile(record) {
		t.Error("a new organization's record is taken for a file's")
	}
	record["teams"].([]any)[1].(map[string]any)["machine_ids"] = []any{"laptop"}
	if !recordOfAFile(record) {
		t.Error("a record that declares a machine is taken for a new organization's")
	}
}

// aweb machine report-agents keeps the choice beside the machine's home.
func TestAMachineChoosesWhetherItsAgentsAreReported(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	answer, asked := true, 0
	run := func(arg string) (string, error) {
		command := newMachineReportAgentsCommand(func(question string) (bool, error) {
			if asked++; !strings.HasPrefix(question, reportsSeen) {
				t.Errorf("a person is asked %q", question)
			}
			return answer, nil
		})
		var out bytes.Buffer
		command.SetOut(&out)
		command.SetErr(&out)
		command.SetArgs([]string{arg})
		err := command.Execute()
		return out.String(), err
	}
	if out, err := run("on"); err == nil || !strings.Contains(err.Error(), "not added") || asked != 0 {
		t.Fatalf("on a computer that is not added: %v %s", err, out)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(root, "id-chain.json"), "{}", 0o600)
	for _, choice := range []struct {
		said string
		want bool
	}{{"", false}, {"on", true}, {"off", false}} {
		if choice.said != "" {
			if out, err := run(choice.said); err != nil {
				t.Fatalf("%s: %v %s", choice.said, err, out)
			}
		}
		if yes, err := machineReportsAgents(); err != nil || yes != choice.want {
			t.Errorf("after %q: %v, %v", choice.said, yes, err)
		}
	}
	if out, err := run("maybe"); err == nil {
		t.Errorf("maybe is taken: %s", out)
	}
	// Only a person says yes; anybody may say no.
	if asked != 1 {
		t.Errorf("a person was asked %d times, want once, for on", asked)
	}
	answer = false
	_, err = run("on")
	if yes, readErr := machineReportsAgents(); err == nil || yes || readErr != nil {
		t.Errorf("a person who said no: %v; the choice is %v, %v", err, yes, readErr)
	}
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"machine", "report-agents", "on"}, &stdout, &stderr); exit == 0 || !strings.Contains(stderr.String(), "must be run by you") {
		t.Errorf("with no person there: exit %d %s", exit, stderr.String())
	}
}

// At a machine add only the person at the terminal turns the reports on. A
// machine that it adds has the choice of this command alone; one that was added
// before keeps its own, unless a yes is given now.
func TestAMachineAddKeepsTheChoiceThatItGot(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	previous := confirmReports
	t.Cleanup(func() { confirmReports = previous })
	const no, nobody = "The computer is added; its agents are not reported.\n", "The computer is added; its agents are not reported. Only a person at its terminal can allow that.\n"
	for _, c := range []struct {
		what          string
		before, added bool
		flags         string
		yes           bool
		err           error
		asks          int
		want          bool
		says          string
	}{
		{what: "added with no word", before: true, added: true},
		{what: "added, nobody at the terminal", before: true, added: true, flags: "--report-agents", err: errors.New("nobody"), asks: 1, says: nobody},
		{what: "added, a no", before: true, added: true, flags: "--report-agents", asks: 1, says: no},
		{what: "added, a yes", added: true, flags: "--report-agents", yes: true, asks: 1, want: true},
		{what: "added before, no word", before: true, want: true},
		{what: "added before, yes already", before: true, flags: "--report-agents", want: true},
		{what: "added before, a no now", flags: "--report-agents", asks: 1, says: no},
		{what: "added before, a yes now", flags: "--report-agents", yes: true, asks: 1, want: true},
		{what: "an enrolment", before: true, added: true, flags: "--report-agents --enrolment-stdin", want: true},
	} {
		if err := chooseReportAgents(c.before); err != nil {
			t.Fatal(err)
		}
		asked := 0
		confirmReports = func(string) (bool, error) { asked++; return c.yes, c.err }
		var stderr bytes.Buffer
		add, _, err := newMachineCommand().Find([]string{"add"})
		if err == nil {
			err = add.ParseFlags(strings.Fields(c.flags))
		}
		add.SetErr(&stderr)
		if err == nil {
			err = choiceOfAdd(add, c.added)
		}
		yes, readErr := machineReportsAgents()
		if err != nil || readErr != nil || asked != c.asks || yes != c.want || stderr.String() != c.says {
			t.Errorf("%s: asked %d times, reports %v; it said %q; %v, %v", c.what, asked, yes, stderr.String(), err, readErr)
		}
	}
}
