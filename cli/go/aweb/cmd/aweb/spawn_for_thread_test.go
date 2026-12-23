//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testParentConvID = "0d3f6c1e-8a57-4b0e-9a36-5f2f1f0c7b12"

func TestSpawnForThreadRejectsInvalidUUIDMissingTitleUnknownFlagAndTruncatesTitle(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runCLI([]string{"spawn", "weasley", "--for-thread", "not-a-uuid", "--thread-title", "Valid title"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for invalid --for-thread UUID")
	}
	if !strings.Contains(errOut.String(), "--for-thread must be a lowercase conversation UUID") {
		t.Fatalf("stderr = %q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = runCLI([]string{"spawn", "weasley", "--for-thread", testParentConvID}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when --thread-title is missing with --for-thread")
	}
	if !strings.Contains(errOut.String(), "--for-thread requires --thread-title") {
		t.Fatalf("stderr = %q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = runCLI([]string{"spawn", "weasley", "--thread-title", "Orphan title"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when --thread-title is given without --for-thread")
	}
	if !strings.Contains(errOut.String(), "--thread-title requires --for-thread") {
		t.Fatalf("stderr = %q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = runCLI([]string{"spawn", "weasley", "--unknown-future-flag", "val", "--for-thread", testParentConvID, "--thread-title", "T"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for unknown flag under --for-thread")
	}
	if !strings.Contains(errOut.String(), "unknown flag --unknown-future-flag") {
		t.Fatalf("stderr = %q, want unknown flag refusal", errOut.String())
	}

	longTitle := strings.Repeat("a", 80)
	line := formatStartingLine("weasley-1", longTitle)
	rest := strings.TrimPrefix(line, "starting: weasley-1 | ")
	if len(rest) != 60 {
		t.Fatalf("title len = %d, want 60 (%q)", len(rest), line)
	}
}

func TestSpawnForThreadShellQuotesSpecialTitle(t *testing.T) {
	special := "Cost $(x) `y` Bob's"
	block := forThreadTaskBlock(testParentConvID, special, "")
	wantQuoted := `'Cost $(x) ` + "`y`" + ` Bob'\''s'`
	if !strings.Contains(block, "--subject "+wantQuoted+" --parent "+testParentConvID) {
		t.Fatalf("block did not POSIX-single-quote title:\n%s", block)
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", "printf '%s' "+posixShellQuote(special)).CombinedOutput()
	if err != nil {
		t.Fatalf("sh evaluation failed: %v (%s)", err, string(out))
	}
	if string(out) != special {
		t.Fatalf("shell evaluated %q, want exact %q", string(out), special)
	}
}

func TestSpawnForThreadFlagsMatchFrameworkCommandFlags(t *testing.T) {
	cmdFlagsPath, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", "framework", "lib", "command-flags.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	node := testHostNode(t)
	script := `import { COMMAND_FLAGS } from ` + `"` + "file://" + cmdFlagsPath + `"` + `;
const row = COMMAND_FLAGS.find((r) => r.command === "spawn");
console.log(JSON.stringify({ values: row.values, switches: row.switches, arity: row.arity || {} }));`
	out, err := exec.CommandContext(t.Context(), node, "--input-type=module", "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("read framework command-flags.mjs: %v\n%s", err, string(out))
	}
	var fw struct {
		Values   []string       `json:"values"`
		Switches []string       `json:"switches"`
		Arity    map[string]int `json:"arity"`
	}
	if err := json.Unmarshal(out, &fw); err != nil {
		t.Fatalf("parse command-flags JSON %q: %v", string(out), err)
	}
	wantValues := make(map[string]bool, len(fw.Values))
	for _, v := range fw.Values {
		wantValues[v] = true
	}
	wantSwitches := make(map[string]bool, len(fw.Switches))
	for _, s := range fw.Switches {
		wantSwitches[s] = true
	}
	if !reflect.DeepEqual(spawnValueFlags, wantValues) {
		t.Fatalf("spawnValueFlags drifted from framework/lib/command-flags.mjs:\ngot  = %v\nwant = %v", spawnValueFlags, wantValues)
	}
	if !reflect.DeepEqual(spawnSwitchFlags, wantSwitches) {
		t.Fatalf("spawnSwitchFlags drifted from framework/lib/command-flags.mjs:\ngot  = %v\nwant = %v", spawnSwitchFlags, wantSwitches)
	}
	if !reflect.DeepEqual(spawnArityFlags, fw.Arity) {
		t.Fatalf("spawnArityFlags drifted from framework/lib/command-flags.mjs:\ngot  = %v\nwant = %v", spawnArityFlags, fw.Arity)
	}
}
