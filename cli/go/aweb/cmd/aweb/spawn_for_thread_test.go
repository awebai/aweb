//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

const testParentConvID = "0d3f6c1e-8a57-4b0e-9a36-5f2f1f0c7b12"

func fakeSpawnOats(t *testing.T, body string) (oats, taskCopyPath string) {
	t.Helper()
	dir := t.TempDir()
	taskCopyPath = filepath.Join(dir, "captured-task.md")
	oats = filepath.Join(dir, "oats")
	script := "#!/bin/sh\n" +
		"prev=\"\"\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"--task-file\" ]; then cp \"$arg\" '" + taskCopyPath + "'; fi\n" +
		"  prev=\"$arg\"\n" +
		"done\n" +
		body + "\n"
	if err := os.WriteFile(oats, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return oats, taskCopyPath
}

func TestSpawnForThreadPrependsBlockAndSendsStartingLineWithSameTitle(t *testing.T) {
	oats, taskCopy := fakeSpawnOats(t, `
echo '{"ok":true,"result":{"instance":"weasley-auth","agent":"weasley","home":"/tmp/agents/weasley/instances/weasley-auth"}}'
`)
	useFramework(t, frameworktest.Write(t, oats))

	var sentConv, sentBody string
	prevSend := sendStartingLine
	sendStartingLine = func(_ context.Context, convID, body string) error {
		sentConv = convID
		sentBody = body
		return nil
	}
	t.Cleanup(func() { sendStartingLine = prevSend })

	var out, errOut bytes.Buffer
	code := runCLI([]string{
		"spawn", "weasley", "--team", "main", "--name", "weasley-auth",
		"--for-thread", testParentConvID,
		"--thread-title", "Fix login flow",
		"--task", "Spec: detailed login flow work",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}

	taskBytes, err := os.ReadFile(taskCopy)
	if err != nil {
		t.Fatalf("task file was not passed to framework: %v", err)
	}
	task := string(taskBytes)
	if !strings.HasPrefix(task, "## Parent thread\n") {
		t.Fatalf("task does not start with parent thread block:\n%s", task)
	}
	if !strings.Contains(task, `--subject 'Fix login flow' --parent `+testParentConvID) {
		t.Fatalf("task block does not carry exact title and --parent command:\n%s", task)
	}
	if !strings.Contains(task, "Do not open a thread with the person without `--parent "+testParentConvID+"`.") {
		t.Fatalf("task missing no-thread-without-parent rule:\n%s", task)
	}
	if !strings.Contains(task, "Spec: detailed login flow work") {
		t.Fatalf("task missing original task body:\n%s", task)
	}

	if sentConv != testParentConvID {
		t.Fatalf("sentConv = %q, want %q", sentConv, testParentConvID)
	}
	if sentBody != "starting: weasley-auth | Fix login flow" {
		t.Fatalf("sentBody = %q, want %q", sentBody, "starting: weasley-auth | Fix login flow")
	}
}

func TestSpawnForThreadPreviewShowsBlockAndSendsNothing(t *testing.T) {
	oats, taskCopy := fakeSpawnOats(t, `
echo '{"ok":true,"result":{"instance":"weasley-auth","agent":"weasley"}}'
`)
	useFramework(t, frameworktest.Write(t, oats))

	sent := false
	prevSend := sendStartingLine
	sendStartingLine = func(_ context.Context, _, _ string) error {
		sent = true
		return nil
	}
	t.Cleanup(func() { sendStartingLine = prevSend })

	var out, errOut bytes.Buffer
	code := runCLI([]string{
		"spawn", "weasley", "--team", "main", "--thread-title", "Login page",
		"--for-thread", testParentConvID, "--preview",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	if sent {
		t.Fatalf("preview must not send starting line")
	}
	if _, err := os.ReadFile(taskCopy); err != nil {
		t.Fatalf("preview did not pass combined task file: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "## Parent thread") ||
		!strings.Contains(got, `--subject 'Login page' --parent `+testParentConvID) ||
		!strings.Contains(got, "would send to thread "+testParentConvID+": starting: weasley-auth | Login page") {
		t.Fatalf("preview output = %q, want block with title and would-send line", got)
	}

	out.Reset()
	errOut.Reset()
	code = runCLI([]string{
		"--json", "spawn", "weasley", "--team", "main", "--thread-title", "Login page",
		"--for-thread", testParentConvID, "--preview",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("json preview exit=%d stderr=%q", code, errOut.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("parse json preview: %v", err)
	}
	if doc["for_thread"] != testParentConvID || doc["title"] != "Login page" || doc["sent"] != false || doc["starting_line"] != "starting: weasley-auth | Login page" {
		t.Fatalf("unexpected json preview: %+v", doc)
	}
}

func TestSpawnForThreadFailureAndMissingInstanceSendNothing(t *testing.T) {
	t.Run("failed spawn sends nothing", func(t *testing.T) {
		oats, _ := fakeSpawnOats(t, `
echo '{"ok":false,"error":{"code":"E_SOUL_UNKNOWN","message":"unknown soul nope"}}'
exit 1
`)
		useFramework(t, frameworktest.Write(t, oats))

		sent := false
		prevSend := sendStartingLine
		sendStartingLine = func(_ context.Context, _, _ string) error {
			sent = true
			return nil
		}
		t.Cleanup(func() { sendStartingLine = prevSend })

		var out, errOut bytes.Buffer
		code := runCLI([]string{
			"spawn", "nope", "--team", "main", "--for-thread", testParentConvID, "--thread-title", "Do work",
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit on spawn failure")
		}
		if sent {
			t.Fatalf("failed spawn must not send starting line")
		}
		if !strings.Contains(errOut.String(), "unknown soul nope") {
			t.Fatalf("stderr = %q, want framework error", errOut.String())
		}
	})

	t.Run("missing instance name warns and sends nothing", func(t *testing.T) {
		oats, _ := fakeSpawnOats(t, `
echo '{"ok":true,"result":{"agent":"weasley"}}'
`)
		useFramework(t, frameworktest.Write(t, oats))

		sent := false
		prevSend := sendStartingLine
		sendStartingLine = func(_ context.Context, _, _ string) error {
			sent = true
			return nil
		}
		t.Cleanup(func() { sendStartingLine = prevSend })

		var out, errOut bytes.Buffer
		code := runCLI([]string{
			"spawn", "weasley", "--team", "main", "--for-thread", testParentConvID, "--thread-title", "Do work",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, errOut.String())
		}
		if sent {
			t.Fatalf("missing instance name must not send starting line")
		}
		if !strings.Contains(errOut.String(), "no starting line was sent") {
			t.Fatalf("stderr = %q, want warning", errOut.String())
		}
	})
}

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
	block := forThreadTaskBlock(testParentConvID, special)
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
