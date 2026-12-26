package main

import (
	"bytes"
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
	clock, chosen, said := time.Now(), false, []string{}
	rule := func() *agentReports {
		return &agentReports{resolver: o.stack.TXTResolver(), framework: framework, now: func() time.Time { return clock },
			chosen: func() (bool, error) { return chosen, nil }, logf: func(format string, args ...any) { said = append(said, format) }}
	}
	kept := rule()
	expect := func(what string, want bool) {
		t.Helper()
		clock = clock.Add(reportsAsked)
		for name, r := range map[string]*agentReports{"a rule that ran before": kept, "a new one": rule()} {
			if got := r.allows(t.Context(), o.domain, []string{o.directory}); got != want {
				t.Fatalf("%s: %s says %v, want %v; it said %q", what, name, got, want, said)
			}
		}
	}
	git := func(args ...string) {
		t.Helper()
		run := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := run.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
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
	if err != nil || !bytes.Contains(written, []byte("  report-agents: true\n")) {
		t.Fatalf("a new organization's file: %v\n%s", err, written)
	}
	chosen = false
	git("init", "-q")
	git("add", orgDefinitionFile)
	expect("a new file that is not applied", false)
	git("commit", "-q", "-m", "the organization")
	apply("the new file")
	expect("the new file applied", true)

	o.define(t, teams)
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
	git("commit", "-qam", "yes")
	apply("yes")
	expect("a file that says yes", true)

	// A machine without the organisation's directory cannot read the file.
	if r := rule(); r.allows(t.Context(), o.domain, nil) {
		t.Error("a file that is not here counts as yes")
	}
	// An answer holds for an hour, no longer.
	kept.resolver = failingTXTResolver{}
	clock = clock.Add(reportsAsked)
	if !kept.allows(t.Context(), o.domain, []string{o.directory}) {
		t.Error("the last answer is dropped at once when the registry is away")
	}
	clock = clock.Add(reportsHold)
	if kept.allows(t.Context(), o.domain, []string{o.directory}) {
		t.Error("the last answer holds for more than an hour")
	}

	// A newer file that this machine cannot read ends the answer at once.
	kept.resolver = o.stack.TXTResolver()
	clock = clock.Add(reportsAsked)
	if !kept.allows(t.Context(), o.domain, nil) {
		t.Fatalf("the file that was read says yes, and the record names it still; it said %q", said)
	}
	o.define(t, teams)
	git("commit", "-qam", "silence again")
	apply("silence again")
	clock = clock.Add(reportsAsked)
	if kept.allows(t.Context(), o.domain, nil) {
		t.Error("an older file's yes holds although a newer one was applied")
	}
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
	run := func(args ...string) (string, int) {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append([]string{"machine", "report-agents"}, args...), &stdout, &stderr)
		return stdout.String() + stderr.String(), exit
	}
	if out, exit := run("on"); exit == 0 || !strings.Contains(out, "not added") {
		t.Fatalf("on a computer that is not added: exit %d %s", exit, out)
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
			if out, exit := run(choice.said); exit != 0 {
				t.Fatalf("%s: exit %d %s", choice.said, exit, out)
			}
		}
		if yes, err := machineReportsAgents(); err != nil || yes != choice.want {
			t.Errorf("after %q: %v, %v", choice.said, yes, err)
		}
	}
	if out, exit := run("maybe"); exit == 0 {
		t.Errorf("maybe is taken: %s", out)
	}
}
