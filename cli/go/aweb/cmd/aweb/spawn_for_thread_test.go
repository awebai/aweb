//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
		if want := "warning: thread_line_not_sent: the agent is spawned, and its tie to thread " + testParentConvID +
			" holds, but its starting line was not sent there: the spawn's answer does not name the agent\n"; errOut.String() != want {
			t.Fatalf("stderr = %q, want %q", errOut.String(), want)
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

// spawnArgsCapture is a fake framework that writes each argument of its
// spawn on a line of argsPath, and answers with instance.
func spawnArgsCapture(t *testing.T, instance string) (argsPath string) {
	t.Helper()
	argsPath = filepath.Join(t.TempDir(), "args")
	oats, _ := fakeSpawnOats(t, `printf '%s\n' "$@" > '`+argsPath+`'
echo '{"ok":true,"result":{"instance":"`+instance+`","agent":"weasley","home":"/tmp/agents/weasley/instances/`+instance+`"}}'`)
	useFramework(t, frameworktest.Write(t, oats))
	return argsPath
}

func capturedArgs(t *testing.T, argsPath string) []string {
	t.Helper()
	data, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("the framework was not run: %v", err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// hasArgs reports whether want is in args, in a row.
func hasArgs(args []string, want ...string) bool {
	for i := 0; i+len(want) <= len(args); i++ {
		if reflect.DeepEqual(args[i:i+len(want)], want) {
			return true
		}
	}
	return false
}

func captureThreadLine(t *testing.T) (conv, body *string) {
	t.Helper()
	conv, body = new(string), new(string)
	prevSend := sendStartingLine
	sendStartingLine = func(_ context.Context, convID, line string) error {
		*conv, *body = convID, line
		return nil
	}
	t.Cleanup(func() { sendStartingLine = prevSend })
	return conv, body
}

// An agent that works for a thread and opens none: the spawn hands the tie
// to the framework, which records it, gives the task as it was given, and
// sends the agent line, with its task line, into the thread.
func TestSpawnForThreadDoingSendsTheAgentLineAndRecordsTheTie(t *testing.T) {
	argsPath := spawnArgsCapture(t, "weasley-fix")
	conv, body := captureThreadLine(t)
	var out, errOut bytes.Buffer
	code := runCLI([]string{
		"spawn", "weasley", "--team", "main", "--name", "weasley-fix",
		"--for-thread", testParentConvID,
		"--doing", "  The fix of\nthe count ",
		"--for-task", "task-d13-28",
		"--task", "Spec: fix the count",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	args := capturedArgs(t, argsPath)
	if !hasArgs(args, "--for-thread", testParentConvID, "--doing", "The fix of the count", "--for-task", "task-d13-28") {
		t.Fatalf("the tie was not handed to the framework: %q", args)
	}
	if !hasArgs(args, "--task", "Spec: fix the count") || hasArgs(args, "--task-file") || hasArgs(args, "--thread-title") {
		t.Fatalf("the task was not given as it was: %q", args)
	}
	if *conv != testParentConvID || *body != "agent: weasley-fix | The fix of the count\ntask: task-d13-28" {
		t.Fatalf("sent %q to %q", *body, *conv)
	}
	if !strings.Contains(out.String(), "sent to thread "+testParentConvID+": agent: weasley-fix | The fix of the count") {
		t.Fatalf("stdout = %q", out.String())
	}

	// --json says what was sent; with no --for-task, no task line, and a
	// task file is handed on as it is.
	taskFile := filepath.Join(t.TempDir(), "task.md")
	if err := os.WriteFile(taskFile, []byte("Review the fix"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = runCLI([]string{"spawn", "moody", "--name", "weasley-fix", "--for-thread", testParentConvID, "--doing=Review of the fix", "--task-file", taskFile, "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	var answer map[string]any
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	if answer["agent_line"] != "agent: weasley-fix | Review of the fix" || answer["agent_sent"] != true || answer["doing"] != "Review of the fix" ||
		answer["task"] != nil || answer["for_thread"] != testParentConvID || answer["starting_line"] != nil {
		t.Fatalf("--json answer %v", answer)
	}
	if args := capturedArgs(t, argsPath); !hasArgs(args, "--task-file", taskFile) || hasArgs(args, "--for-task") {
		t.Fatalf("args %q", args)
	}
	if *body != "agent: weasley-fix | Review of the fix" {
		t.Fatalf("sent %q", *body)
	}
}

// The agent that opens its own thread: the framework gets the tie with the
// title, and the starting line goes as before.
func TestSpawnForThreadTitleHandsTheTieToTheFramework(t *testing.T) {
	argsPath := spawnArgsCapture(t, "luna-threads")
	conv, body := captureThreadLine(t)
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"spawn", "luna", "--for-thread", testParentConvID, "--thread-title", "Threads in aweb"}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if args := capturedArgs(t, argsPath); !hasArgs(args, "--for-thread", testParentConvID, "--thread-title", "Threads in aweb") || hasArgs(args, "--doing") {
		t.Fatalf("args %q", args)
	}
	if *conv != testParentConvID || *body != "starting: luna-threads | Threads in aweb" {
		t.Fatalf("sent %q to %q", *body, *conv)
	}
}

// An agent that opens its own thread for a Task (--thread-title with
// --for-task): the Task goes into its task's block, beside the parent and the
// title, so that the thread it opens has its task line from the start; the
// framework gets the title tie without --for-task, so the record is as
// before; the starting line goes as before.
func TestSpawnForThreadTitleWithTaskWritesTheTaskIntoTheBlock(t *testing.T) {
	argsPath := filepath.Join(t.TempDir(), "args")
	oats, taskCopy := fakeSpawnOats(t, `printf '%s\n' "$@" > '`+argsPath+`'
echo '{"ok":true,"result":{"instance":"luna-threads","agent":"luna","home":"/tmp/agents/luna/instances/luna-threads"}}'`)
	useFramework(t, frameworktest.Write(t, oats))
	conv, body := captureThreadLine(t)
	var out, errOut bytes.Buffer
	code := runCLI([]string{
		"spawn", "luna", "--for-thread", testParentConvID, "--thread-title", "Threads in aweb",
		"--for-task", " task-d13-28 ", "--task", "Spec: the threads",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	args := capturedArgs(t, argsPath)
	if !hasArgs(args, "--for-thread", testParentConvID, "--thread-title", "Threads in aweb") || hasArgs(args, "--for-task") || hasArgs(args, "--doing") {
		t.Fatalf("the framework's tie: %q", args)
	}
	data, err := os.ReadFile(taskCopy)
	if err != nil {
		t.Fatalf("task file was not passed to framework: %v", err)
	}
	want := "## Parent thread\n" +
		"You work for thread `" + testParentConvID + "`, on the Task `task-d13-28`.\n" +
		"When you open a thread with the person, use the title \"Threads in aweb\", make it a child of that thread, and give it that Task:\n" +
		"  aweb mail send --to <person> --subject 'Threads in aweb' --parent " + testParentConvID + " --task task-d13-28 --body-file <file>\n" +
		"Do not open a thread with the person without `--parent " + testParentConvID + " --task task-d13-28`.\n\n" +
		"Spec: the threads"
	if string(data) != want {
		t.Fatalf("task:\n%s\nwant:\n%s", data, want)
	}
	if *conv != testParentConvID || *body != "starting: luna-threads | Threads in aweb" {
		t.Fatalf("sent %q to %q", *body, *conv)
	}

	// The preview shows the block with the Task, and sends nothing.
	*body = ""
	out.Reset()
	errOut.Reset()
	code = runCLI([]string{"--json", "spawn", "luna", "--for-thread", testParentConvID, "--thread-title", "Threads in aweb", "--for-task", "task-d13-28", "--preview"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("preview exit=%d stderr=%q", code, errOut.String())
	}
	var answer map[string]any
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	if block, _ := answer["task_block"].(string); !strings.Contains(block, "--parent "+testParentConvID+" --task task-d13-28 --body-file") || answer["sent"] != false {
		t.Fatalf("--json preview %v", answer)
	}
	if *body != "" {
		t.Fatalf("a preview sent %q", *body)
	}
}

// A preview of --doing shows the agent line and sends nothing.
func TestSpawnForThreadDoingPreviewSendsNothing(t *testing.T) {
	spawnArgsCapture(t, "weasley-fix")
	_, body := captureThreadLine(t)
	var out, errOut bytes.Buffer
	code := runCLI([]string{"spawn", "weasley", "--for-thread", testParentConvID, "--doing", "The fix", "--for-task", "task-d13-28", "--preview", "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	var answer map[string]any
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	if answer["agent_line"] != "agent: weasley-fix | The fix\ntask: task-d13-28" || answer["sent"] != false || answer["task"] != "task-d13-28" || answer["task_block"] != nil {
		t.Fatalf("--json answer %v", answer)
	}
	if *body != "" {
		t.Fatalf("a preview sent %q", *body)
	}
}

// With --for-thread, exactly one of --thread-title and --doing; --for-task
// with either, as a Task's slug; none of them without --for-thread.
func TestSpawnForThreadDoingUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--doing", "The fix"}, "--doing requires --for-thread"},
		{[]string{"--for-task", "task-d13-28"}, "--for-task requires --for-thread"},
		{[]string{"--for-thread", testParentConvID, "--thread-title", "T", "--doing", "The fix"}, "not both"},
		{[]string{"--for-thread", testParentConvID, "--thread-title", "T", "--for-task", "none"}, "--for-task must be a Task's slug"},
		{[]string{"--thread-title", "T", "--for-task", "task-d13-28"}, "--thread-title requires --for-thread"},
		{[]string{"--for-thread", testParentConvID, "--doing", "  "}, "--doing requires what the agent does"},
		{[]string{"--for-thread", testParentConvID, "--doing", "The fix", "--for-task", "none"}, "--for-task must be a Task's slug"},
		{[]string{"--for-thread", testParentConvID, "--doing", "The fix", "--for-task", "Task D13"}, "--for-task must be a Task's slug"},
		{[]string{"--for-thread", testParentConvID, "--doing"}, "--doing requires a value"},
		{[]string{"--for-thread", testParentConvID}, "--for-thread requires --thread-title <title> or --doing <what it does>"},
	} {
		var out, errOut bytes.Buffer
		code := runCLI(append([]string{"spawn", "weasley"}, tc.args...), &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%q: exit=%d stderr=%q; want exit 2 and %q", tc.args, code, errOut.String(), tc.want)
		}
	}
}

// A line that did not go into the thread, for whatever reason, changes
// nothing of the spawn: it exits 0, and the framework has the tie. The spawn
// says so in one line on stderr, with the code, and --json has the same fact
// as `warning`. A line that went prints nothing of this.
func TestSpawnForThreadSaysThatTheLineWasNotSent(t *testing.T) {
	const refused = "mail: http 404: {\"detail\":\"Conversation not found\"}\nCheck the conversation."
	const why = "mail: http 404: {\"detail\":\"Conversation not found\"} Check the conversation."
	for _, tc := range []struct {
		name, launched, state, kind, line, sentKey string
		flags                                      []string
	}{
		{"--doing", "true", "runs", "agent line", "agent: weasley-fix | The fix\ntask: task-d13-37", "agent_sent",
			[]string{"--doing", "The fix", "--for-task", "task-d13-37"}},
		{"--doing, not started", "false", "is spawned and not started", "agent line", "agent: weasley-fix | The fix", "agent_sent",
			[]string{"--doing", "The fix", "--no-launch"}},
		{"--thread-title", "true", "runs", "starting line", "starting: weasley-fix | The fix", "starting_sent",
			[]string{"--thread-title", "The fix"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argsPath := filepath.Join(t.TempDir(), "args")
			oats, _ := fakeSpawnOats(t, `printf '%s\n' "$@" > '`+argsPath+`'
echo '{"ok":true,"result":{"instance":"weasley-fix","agent":"weasley","home":"/h/weasley-fix","launched":`+tc.launched+`}}'`)
			useFramework(t, frameworktest.Write(t, oats))
			var sendErr error
			var sent []string
			prevSend := sendStartingLine
			sendStartingLine = func(_ context.Context, _, line string) error {
				sent = append(sent, line)
				return sendErr
			}
			t.Cleanup(func() { sendStartingLine = prevSend })
			spawn := func(more ...string) (stdout, stderr string) {
				t.Helper()
				sent = nil
				var out, errOut bytes.Buffer
				args := append([]string{"spawn", "weasley", "--name", "weasley-fix", "--task", "Fix it", "--for-thread", testParentConvID}, tc.flags...)
				if code := runCLI(append(args, more...), &out, &errOut); code != 0 {
					t.Fatalf("exit %d: %s", code, errOut.String())
				}
				if !reflect.DeepEqual(sent, []string{tc.line}) {
					t.Fatalf("the spawn sent %q, want one time %q", sent, tc.line)
				}
				if args := capturedArgs(t, argsPath); !hasArgs(args, append([]string{"--for-thread", testParentConvID}, tc.flags[:2]...)...) {
					t.Fatalf("the framework did not get the tie: %q", args)
				}
				return out.String(), errOut.String()
			}
			answer := func(stdout string) map[string]any {
				t.Helper()
				var answer map[string]any
				if err := json.Unmarshal([]byte(stdout), &answer); err != nil {
					t.Fatalf("stdout %q: %v", stdout, err)
				}
				return answer
			}

			// The line went: as before.
			stdout, stderr := spawn()
			if want := "spawned weasley-fix (/h/weasley-fix)\nsent to thread " + testParentConvID + ": " + tc.line + "\n"; stdout != want || stderr != "" {
				t.Fatalf("a line that was sent: stdout %q, want %q; stderr %q", stdout, want, stderr)
			}
			stdout, stderr = spawn("--json")
			if got := answer(stdout); got[tc.sentKey] != true || stderr != "" {
				t.Fatalf("a line that was sent: %v; stderr %q", got, stderr)
			} else if _, there := got["warning"]; there {
				t.Fatalf("a line that was sent has a warning: %v", got)
			}

			// The line was refused.
			sendErr = errors.New(refused)
			message := "weasley-fix " + tc.state + ", and its tie to thread " + testParentConvID + " holds, but its " + tc.kind + " was not sent there: " + why
			warning := "warning: thread_line_not_sent: " + message + "\n"
			if stdout, stderr = spawn(); stdout != "spawned weasley-fix (/h/weasley-fix)\n" || stderr != warning {
				t.Fatalf("a refused line: stdout %q; stderr %q, want %q", stdout, stderr, warning)
			}
			stdout, stderr = spawn("--json")
			got := answer(stdout)
			if got[tc.sentKey] != false || !reflect.DeepEqual(got["warning"], map[string]any{"code": "thread_line_not_sent", "message": message}) || stderr != warning {
				t.Fatalf("a refused line: %v; stderr %q", got, stderr)
			}
		})
	}
}

// A spawn's answer with no agent's name has no line to send: the report says
// so, and exits 0 as the spawn succeeded.
func TestSpawnReportWithNoName(t *testing.T) {
	var out, errOut bytes.Buffer
	p := forThreadParsed{conversationID: testParentConvID, title: "Threads", jsonOutput: true}
	if err := p.report(t.Context(), &out, &errOut, json.RawMessage(`{"agent":"weasley"}`)); err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Sent    *bool         `json:"starting_sent"`
		Line    string        `json:"starting_line"`
		Warning *spawnWarning `json:"warning"`
	}
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil || answer.Sent == nil || *answer.Sent || answer.Line != "" || answer.Warning == nil ||
		answer.Warning.Code != "thread_line_not_sent" || !strings.HasSuffix(answer.Warning.Message, "its starting line was not sent there: the spawn's answer does not name the agent") {
		t.Fatalf("the report: %v: %s", err, out.String())
	}
	if want := "warning: thread_line_not_sent: " + answer.Warning.Message + "\n"; errOut.String() != want {
		t.Fatalf("stderr %q; want %q", errOut.String(), want)
	}
}

// The warning of a line that was not sent says on one line what is true of the
// agent, by the framework's answer, and why the line did not go.
func TestThreadLineWarning(t *testing.T) {
	const why = "mail: http 404: {\"detail\":\"Conversation not found\"}\nCheck the conversation."
	for _, tc := range []struct{ name, result, says string }{
		{"started", `{"instance":"weasley-fix","launched":true}`, "weasley-fix runs"},
		{"not started", `{"instance":"weasley-fix","launched":false}`, "weasley-fix is spawned and not started"},
		{"the framework does not say", `{"instance":"weasley-fix"}`, "weasley-fix is spawned"},
		{"the framework says it is not known", `{"launched":"unknown","instance":"weasley-fix"}`, "weasley-fix is spawned"},
		{"no name", `{}`, "the agent is spawned"},
	} {
		var spawned spawnJSONResult
		_ = json.Unmarshal([]byte(tc.result), &spawned)
		got := threadLineWarning(spawned, testParentConvID, "agent line", why)
		want := tc.says + ", and its tie to thread " + testParentConvID +
			" holds, but its agent line was not sent there: mail: http 404: {\"detail\":\"Conversation not found\"} Check the conversation."
		if got.Code != "thread_line_not_sent" || got.Message != want {
			t.Errorf("%s: %s: %q; want %q", tc.name, got.Code, got.Message, want)
		}
	}
}
