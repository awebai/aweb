//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
)

// Somebody who joins a team is left a directory their agents start in, as
// the founder is, and told how; never in an organisation's directory, and
// not for a team where no agent starts.
func TestWhoJoinsCanStartAnAgent(t *testing.T) {
	o := foundOrg(t)
	resolver := o.stack.TXTResolver()
	main := awid.BuildTeamID(o.domain, "main")
	joiner := personTerminal(o.person)
	start := func(teamID string) string {
		t.Helper()
		var said bytes.Buffer
		startJoined(t.Context(), joiner, teamID, resolver, &said)
		return said.String()
	}
	founders, err := os.ReadFile(orgDefinitionFile)
	if err != nil {
		t.Fatal(err)
	}
	if said := start(main); said != "" {
		t.Fatalf("in the organisation's own directory: %s", said)
	}

	mine := canonicalDir(t)
	t.Chdir(mine)
	for _, teamID := range []string{"admin:" + o.domain, "Main_1:" + o.domain, "main:nobody.example"} {
		if said := start(teamID); said != "" {
			t.Fatalf("%s: %s", teamID, said)
		}
	}
	// The founder, who may apply a definition, is left none that names one
	// team.
	member := joiner
	selection, _ := selectedFounder(t, o.foundedWorld)
	joiner = &personSelection{ID: selection.ID, Domain: selection.Domain}
	if said := start(main); said != "" {
		t.Fatalf("a member of the admin team: %s", said)
	}
	joiner = member
	if found := treeOf(t, mine); len(found) != len(treeOf(t, canonicalDir(t))) {
		t.Fatalf("left %v", found)
	}
	if said := start(main); said != "To run agents of yours on this computer:\n\n  aweb machine add\n"+foundercli.FirstAgent()+"\n" {
		t.Fatalf("said %q", said)
	}
	// Whether the organisation's agents are reported is the organisation's to
	// say: the founder's file has the lines, the joiner's has not, and the rest is
	// the same.
	rest := regexp.MustCompile(`(?m)^  (#.*|report-agents: true|report-automations: false)\n`).ReplaceAll(founders, nil)
	if left, err := os.ReadFile(orgDefinitionFile); err != nil || !bytes.Contains(founders, []byte("\n  report-agents: true\n")) || bytes.Contains(left, []byte("  report-")) || !bytes.Equal(afterFirstLine(left), afterFirstLine(rest)) {
		t.Fatalf("left %s, %v; the founder has %s", left, err, founders)
	}
	if out, err := o.plan(t); err != nil || !strings.HasPrefix(out, nothingToApply+"\n") {
		t.Fatalf("the file they are left: %q, %v", out, err)
	}
	if err := os.Mkdir("below", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir("below")
	if said := start(main); said != "" {
		t.Fatalf("below an organisation's directory: %s", said)
	}

	// In the person's home, it is a directory of its own.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(home)
	name, _, _ := strings.Cut(o.domain, ".")
	own := filepath.Join(home, name)
	for range 2 {
		if said := start("work:" + o.domain); !strings.Contains(said, "  cd ") || !strings.Contains(said, own) {
			t.Fatalf("in their home: %s", said)
		}
	}
	// A directory of that name which is another team's is not where theirs start.
	if said := start(main); !strings.Contains(said, "is another team's") || strings.Contains(said, "spawn") {
		t.Fatalf("where another team's directory is: %s", said)
	}
	if left, err := os.ReadFile(filepath.Join(own, orgDefinitionFile)); err != nil || !strings.Contains(string(left), "\n  work: {souls: [aweb-agent]}\n") {
		t.Fatalf("left %s, %v", left, err)
	}
	if _, err := os.Lstat(filepath.Join(home, orgDefinitionFile)); !os.IsNotExist(err) {
		t.Fatalf("their home is an organisation's: %v", err)
	}
}

func afterFirstLine(text []byte) []byte {
	_, rest, _ := bytes.Cut(text, []byte("\n"))
	return rest
}
