//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

func scriptedOats(t *testing.T, body string) (oats, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	oats = filepath.Join(dir, "oats")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> '" + logPath + "'\n" +
		body + "\n"
	if err := os.WriteFile(oats, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return oats, logPath
}

func readCalls(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func TestRefreshRefusesSelf(t *testing.T) {
	oats, logPath := scriptedOats(t, `echo '{"ok":true,"result":{}}'`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "writer-1")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "writer-1"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for self-refresh; stdout=%q", out.String())
	}
	if !strings.Contains(errOut.String(), "cannot refresh writer-1 from inside its own turn") {
		t.Fatalf("stderr = %q, want self-refresh refusal", errOut.String())
	}
	if calls := readCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("framework ran on self-refresh: %v", calls)
	}

	out.Reset()
	errOut.Reset()
	code = runCLI([]string{"--json", "refresh", "writer-1"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for --json self-refresh")
	}
	var env cliErrorEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("parse json error %q: %v", out.String(), err)
	}
	if env.Error.Code != codeRefreshSelfRefused {
		t.Fatalf("error.code = %q, want %q", env.Error.Code, codeRefreshSelfRefused)
	}
}

func TestRefreshPlanStoppedAndRunning(t *testing.T) {
	t.Run("stopped agent prints plan and makes no changes", func(t *testing.T) {
		oats, logPath := scriptedOats(t, `
echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev123","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":true,"from":{"commit":"111111111111"},"to":{"commit":"222222222222"}}}}'
`)
		useFramework(t, frameworktest.Write(t, oats))
		t.Setenv("OATS_INSTANCE", "")

		var out, errOut bytes.Buffer
		code := runCLI([]string{"refresh", "dev-1", "--plan"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), "local.rules (member)") || !strings.Contains(out.String(), "soul dev:") {
			t.Fatalf("stdout = %q, want module and soul lines", out.String())
		}
		calls := readCalls(t, logPath)
		if len(calls) != 1 || calls[0] != "instance upgrade dev-1 --members --plan --json" {
			t.Fatalf("calls = %q", calls)
		}
	})

	t.Run("running agent says stop it first or run without --plan", func(t *testing.T) {
		oats, _ := scriptedOats(t, `
echo '{"ok":false,"error":{"code":"E_SESSION_RUNNING","message":"dev-1 is running"}}'
exit 1
`)
		useFramework(t, frameworktest.Write(t, oats))
		t.Setenv("OATS_INSTANCE", "")

		var out, errOut bytes.Buffer
		code := runCLI([]string{"refresh", "dev-1", "--plan"}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit when running")
		}
		if !strings.Contains(errOut.String(), "stop it first, or run without --plan") {
			t.Fatalf("stderr = %q, want stop-it-first hint", errOut.String())
		}
	})
}

func TestRefreshAlreadyCurrentDoesNotStop(t *testing.T) {
	oats, logPath := scriptedOats(t, `
echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev0","modules":[],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}}}}'
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "already current") {
		t.Fatalf("stdout = %q, want already current", out.String())
	}
	calls := readCalls(t, logPath)
	if len(calls) != 1 || calls[0] != "instance upgrade dev-1 --members --plan --json" {
		t.Fatalf("expected only plan call (no stop/start), got %q", calls)
	}
}

// An agent whose rule stays old is not "already current": neither the plan nor
// the refresh says it, in the text or in the JSON, and nothing is stopped. The
// refresh ends with 1; a plan was only asked for, and given.
func TestRefreshNamesARuleThatStaysOld(t *testing.T) {
	oats, logPath := scriptedOats(t, `
echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev0","modules":[],"added":[],"removed":[],"soul":null,"kept":[{"capability":"x.rules","reason":"its package soul is not offered"}],"memberDrift":[{"module":"x.rules","status":"moved"},{"module":"y.rules","status":"moved"}]}}'
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")
	const old = "x.rules, y.rules stayed old: its package soul is not offered"
	for _, tc := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"refresh", "dev-1", "--plan"}, "dev-1: behind (" + old + ")\n", 0},
		{[]string{"refresh", "dev-1"}, "keep dev-1: behind (" + old + ")\nplan dev-1: nothing to move\n", 1},
		{[]string{"refresh", "dev-1", "--plan", "--json"}, `"already_current":false`, 0},
		{[]string{"refresh", "dev-1", "--json"}, `"status":"behind"`, 1},
	} {
		var out, errOut bytes.Buffer
		if code := runCLI(tc.args, &out, &errOut); code != tc.code {
			t.Fatalf("%q: exit=%d stderr=%q", tc.args, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "already current") {
			t.Fatalf("%q: stdout = %q, want %q", tc.args, out.String(), tc.want)
		}
	}
	for _, call := range readCalls(t, logPath) {
		if call != "instance upgrade dev-1 --members --plan --json" {
			t.Fatalf("expected only plan calls (no stop/start), got %q", call)
		}
	}
}

// What moves is applied, and the agent starts again; the rule that stays old
// still ends the command with 1.
func TestRefreshThatLeavesARuleOldEndsWithOne(t *testing.T) {
	oats, logPath := scriptedOats(t, `
case "$*" in
  *"instance upgrade dev-1 --members --plan "*) echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev1","modules":[{"capability":"a.pkg","from":{"version":"1.0.0","commit":"111111111111"},"to":{"version":"1.1.0","commit":"222222222222"}}],"added":[],"removed":[],"soul":null,"kept":[{"capability":"x.rules","reason":"its package soul is not offered"}],"memberDrift":[{"module":"x.rules","status":"moved"}]}}' ;;
  status*) echo '{"instances":[{"instance":"dev-1","running":true}]}' ;;
  *) echo '{"ok":true,"result":{}}' ;;
esac
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")
	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "dev-1", "--json"}, &out, &errOut)
	var doc refreshApplyOutput
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v: %q", err, out.String())
	}
	if code != 1 || doc.Status != "behind" || !doc.Upgraded || !doc.Stopped || !doc.Started {
		t.Fatalf("exit=%d %+v stderr=%q calls=%q", code, doc, errOut.String(), readCalls(t, logPath))
	}
}

func TestRefreshRunningAgentFullCycle(t *testing.T) {
	prevSettle := refreshPostStartSettle
	refreshPostStartSettle = 0
	t.Cleanup(func() { refreshPostStartSettle = prevSettle })

	stateFile := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateFile, []byte("running"), 0o600); err != nil {
		t.Fatal(err)
	}
	oats, logPath := scriptedOats(t, `
STATE="`+stateFile+`"
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      if [ "$(cat "$STATE")" = "running" ]; then
        echo '{"ok":false,"error":{"code":"E_SESSION_RUNNING","message":"dev-1 is running"}}'
        exit 1
      fi
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-next","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":true,"from":{"commit":"111111111111"},"to":{"commit":"222222222222"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true,"modules":[{"capability":"local.rules"}]}}'
    exit 0
    ;;
  "status --json")
    if [ "$(cat "$STATE")" = "running" ]; then
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    else
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false}]}]}'
    fi
    exit 0
    ;;
  "stop dev-1")
    printf 'stopped' > "$STATE"
    echo '{"ok":true,"result":{"ok":true}}'
    exit 0
    ;;
  "start dev-1")
    printf 'running' > "$STATE"
    echo '{"ok":true,"result":{"instance":"dev-1"}}'
    exit 0
    ;;
esac
echo '{"ok":false,"error":{"code":"E_UNEXPECTED","message":"unexpected call"}}'
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 step lines, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "stop dev-1: stopped") ||
		!strings.Contains(lines[1], "upgrade dev-1: applied") ||
		!strings.Contains(lines[2], "start dev-1: started (continued conversation; keeps name, identity, home and threads)") {
		t.Fatalf("unexpected step lines: %q", lines)
	}
	calls := readCalls(t, logPath)
	if len(calls) != 6 {
		t.Fatalf("expected 6 framework calls (pre-plan, stop, plan, apply, start, post-start status), got %d: %q", len(calls), calls)
	}
	if calls[1] != "stop dev-1 --no-recursive --json" {
		t.Fatalf("call[1] = %q, want stop --no-recursive", calls[1])
	}
	if !strings.HasPrefix(calls[3], "instance upgrade dev-1 --members --plan-revision rev-next --idempotency-key refresh-") {
		t.Fatalf("call[3] = %q, want apply with --members and rev-next", calls[3])
	}
	if calls[4] != "start dev-1 --continue --json" {
		t.Fatalf("call[4] = %q, want start --continue", calls[4])
	}
	if calls[5] != "status --json" {
		t.Fatalf("call[5] = %q, want post-start liveness status check", calls[5])
	}
}

func TestRefreshRunningAgentWhenPlanSucceedsBeforeStop(t *testing.T) {
	prevSettle := refreshPostStartSettle
	refreshPostStartSettle = 0
	t.Cleanup(func() { refreshPostStartSettle = prevSettle })

	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-live","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":true,"from":{"commit":"111111111111"},"to":{"commit":"222222222222"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true,"modules":[{"capability":"local.rules"}]}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    exit 0
    ;;
  "stop dev-1")
    echo '{"ok":true,"result":{"ok":true}}'
    exit 0
    ;;
  "start dev-1")
    echo '{"ok":true,"result":{"instance":"dev-1"}}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	calls := readCalls(t, logPath)
	if len(calls) != 6 {
		t.Fatalf("expected 6 calls (plan, status, stop, apply, start, post-start status), got %d: %q", len(calls), calls)
	}
	if calls[0] != "instance upgrade dev-1 --members --plan --json" ||
		calls[1] != "status --json" ||
		calls[2] != "stop dev-1 --no-recursive --json" ||
		!strings.HasPrefix(calls[3], "instance upgrade dev-1 --members --plan-revision rev-live --idempotency-key refresh-") ||
		calls[4] != "start dev-1 --continue --json" ||
		calls[5] != "status --json" {
		t.Fatalf("unexpected call sequence: %q", calls)
	}
}

func TestRefreshFreshFlagAndContinueFallbackAndNullRunning(t *testing.T) {
	prevSettle := refreshPostStartSettle
	refreshPostStartSettle = 0
	t.Cleanup(func() { refreshPostStartSettle = prevSettle })

	t.Run("--fresh uses ordinary start without --continue", func(t *testing.T) {
		oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-f","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete"}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    exit 0
    ;;
  "stop dev-1") echo '{"ok":true,"result":{"ok":true}}'; exit 0 ;;
  "start dev-1") echo '{"ok":true,"result":{"instance":"dev-1"}}'; exit 0 ;;
esac
exit 1
`)
		useFramework(t, frameworktest.Write(t, oats))
		t.Setenv("OATS_INSTANCE", "")

		var out, errOut bytes.Buffer
		code := runCLI([]string{"--json", "refresh", "dev-1", "--fresh"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, errOut.String())
		}
		var got refreshApplyOutput
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("parse json: %v", err)
		}
		if got.Conversation != "empty" {
			t.Fatalf("conversation = %q, want empty", got.Conversation)
		}
		calls := readCalls(t, logPath)
		if len(calls) != 6 || calls[4] != "start dev-1 --json" || calls[5] != "status --json" {
			t.Fatalf("calls = %q, want ordinary start + liveness status", calls)
		}
	})

	t.Run("continue refusal falls back to ordinary start and running:null stops agent", func(t *testing.T) {
		startedFile := filepath.Join(t.TempDir(), "started")
		oats, logPath := scriptedOats(t, `
STARTED="`+startedFile+`"
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-fb","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete"}}'
    exit 0
    ;;
  "status --json")
    if [ -f "$STARTED" ]; then
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    else
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":null}]}]}'
    fi
    exit 0
    ;;
  "stop dev-1") echo '{"ok":true,"result":{"ok":true}}'; exit 0 ;;
  "start dev-1")
    if echo "$*" | grep -q -- "--continue"; then
      echo '{"ok":false,"error":{"code":"E_CONTINUE_UNAVAILABLE","message":"dev-1 cannot continue its last conversation (no-conversation); nothing was started"}}'
      exit 1
    fi
    touch "$STARTED"
    echo '{"ok":true,"result":{"instance":"dev-1"}}'
    exit 0
    ;;
esac
exit 1
`)
		useFramework(t, frameworktest.Write(t, oats))
		t.Setenv("OATS_INSTANCE", "")

		var out, errOut bytes.Buffer
		code := runCLI([]string{"--json", "refresh", "dev-1"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, errOut.String())
		}
		var got refreshApplyOutput
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("parse json: %v", err)
		}
		if !got.Stopped || !got.Upgraded || !got.Started || got.Conversation != "empty" {
			t.Fatalf("got = %+v, want stopped/upgraded/started and fallback conversation=empty", got)
		}
		calls := readCalls(t, logPath)
		if len(calls) != 7 || calls[2] != "stop dev-1 --no-recursive --json" || calls[4] != "start dev-1 --continue --json" || calls[5] != "start dev-1 --json" || calls[6] != "status --json" {
			t.Fatalf("calls = %q", calls)
		}
	})

	t.Run("reports failed when harness is not running after start", func(t *testing.T) {
		stoppedFile := filepath.Join(t.TempDir(), "stopped")
		oats, _ := scriptedOats(t, `
STOPPED="`+stoppedFile+`"
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-die","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete"}}'
    exit 0
    ;;
  "status --json")
    if [ -f "$STOPPED" ]; then
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false}]}]}'
    else
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    fi
    exit 0
    ;;
  "stop dev-1") touch "$STOPPED"; echo '{"ok":true,"result":{"ok":true}}'; exit 0 ;;
  "start dev-1") echo '{"ok":true,"result":{"instance":"dev-1"}}'; exit 0 ;;
esac
exit 1
`)
		useFramework(t, frameworktest.Write(t, oats))
		t.Setenv("OATS_INSTANCE", "")

		var out, errOut bytes.Buffer
		code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit when harness dies after start; stdout=%q", out.String())
		}
		if !strings.Contains(out.String(), "start dev-1: failed (harness is not running after start)") ||
			!strings.Contains(errOut.String(), "failed to stay running after start") {
			t.Fatalf("stdout=%q stderr=%q, want failed liveness report", out.String(), errOut.String())
		}
	})
}

func TestRefreshRestartsAgentWhenUpgradeFails(t *testing.T) {
	prevSettle := refreshPostStartSettle
	refreshPostStartSettle = 0
	t.Cleanup(func() { refreshPostStartSettle = prevSettle })

	stateFile := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateFile, []byte("running"), 0o600); err != nil {
		t.Fatal(err)
	}
	oats, logPath := scriptedOats(t, `
STATE="`+stateFile+`"
case "$1 $2" in
  "instance upgrade")
    if [ "$(cat "$STATE")" = "running" ]; then
      echo '{"ok":false,"error":{"code":"E_SESSION_RUNNING","message":"dev-1 is running"}}'
      exit 1
    fi
    echo '{"ok":false,"error":{"code":"E_UPGRADE_REFUSED","message":"local.hooked: cannot be added by upgrade; a new spawn is required"}}'
    exit 1
    ;;
  "status --json")
    if [ "$(cat "$STATE")" = "running" ]; then
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    else
      echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false}]}]}'
    fi
    exit 0
    ;;
  "stop dev-1")
    printf 'stopped' > "$STATE"
    echo '{"ok":true,"result":{"ok":true}}'
    exit 0
    ;;
  "start dev-1")
    printf 'running' > "$STATE"
    echo '{"ok":true,"result":{"instance":"dev-1"}}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"--json", "refresh", "dev-1"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when upgrade is refused")
	}
	var env cliErrorEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("parse json error %q: %v", out.String(), err)
	}
	if env.Error.Code != "E_UPGRADE_REFUSED" || !strings.Contains(env.Error.Message, "local.hooked") {
		t.Fatalf("error = %+v, want E_UPGRADE_REFUSED naming local.hooked", env.Error)
	}
	calls := readCalls(t, logPath)
	if len(calls) != 5 || calls[3] != "start dev-1 --continue --json" || calls[4] != "status --json" {
		t.Fatalf("expected agent to be restarted and checked after failed upgrade; calls = %q", calls)
	}
	state, _ := os.ReadFile(stateFile)
	if string(state) != "running" {
		t.Fatalf("agent state = %q, want running", string(state))
	}
}

func TestRefreshJSONOutput(t *testing.T) {
	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-json","modules":[],"added":[{"capability":"local.new","to":{"repoKey":"org/repo","commit":"222222222222"}}],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true,"added":[{"capability":"local.new"}]}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false}]}]}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"--json", "refresh", "dev-1"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	var got refreshApplyOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("parse json output %q: %v", out.String(), err)
	}
	if got.Agent != "dev-1" || got.Status != "refreshed" || got.Stopped || !got.Upgraded || got.Started {
		t.Fatalf("got = %+v, want stopped=false upgraded=true started=false", got)
	}
	calls := readCalls(t, logPath)
	if len(calls) != 3 {
		t.Fatalf("expected plan, status, apply (no stop/start for stopped agent), got %q", calls)
	}
}

// A home whose records of top-level threads and of a thread that stays are not
// what its soul says is not current, also when nothing else moved: the refresh writes the record.
func TestRefreshWritesTheRecordOfTopLevelThreads(t *testing.T) {
	plan := `{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-threads","modules":[],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}},"topLevelThreads":{"from":null,"to":true},"threadStays":{"from":true,"to":null}}}`
	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '`+plan+`'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false}]}]}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	if code := runCLI([]string{"refresh", "dev-1", "--plan"}, &out, &errOut); code != 0 {
		t.Fatalf("plan: exit=%d stderr=%q", code, errOut.String())
	}
	if want := "refresh plan dev-1 (rev-threads):\n  top-level threads: not recorded → true\n  thread stays: true → not recorded\n"; out.String() != want {
		t.Fatalf("plan stdout = %q, want %q", out.String(), want)
	}

	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "upgrade dev-1: applied (top-level threads recorded, thread stays recorded)") {
		t.Fatalf("stdout = %q, want the record applied", out.String())
	}
	calls := readCalls(t, logPath)
	if len(calls) != 4 || !strings.Contains(calls[3], "--plan-revision rev-threads") {
		t.Fatalf("expected plan, plan, status, apply, got %q", calls)
	}
}

// A home whose record of its team's souls that hold top-level threads is not
// what the organisation's file says is not current, also when nothing else
// moved: the refresh writes the record.
func TestRefreshWritesTheRecordOfTheTeamsTopLevelThreads(t *testing.T) {
	plan := `{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-team","modules":[],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}},"teamTopLevelThreads":{"from":[],"to":["aweb-agent","coordinator"]}}}`
	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '`+plan+`'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false}]}]}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	if code := runCLI([]string{"refresh", "dev-1", "--plan"}, &out, &errOut); code != 0 {
		t.Fatalf("plan: exit=%d stderr=%q", code, errOut.String())
	}
	if want := "refresh plan dev-1 (rev-team):\n  team's top-level threads: none → aweb-agent, coordinator\n"; out.String() != want {
		t.Fatalf("plan stdout = %q, want %q", out.String(), want)
	}

	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "upgrade dev-1: applied (team's top-level threads recorded)") {
		t.Fatalf("stdout = %q, want the record applied", out.String())
	}
	calls := readCalls(t, logPath)
	if len(calls) != 4 || !strings.Contains(calls[3], "--plan-revision rev-team") {
		t.Fatalf("expected plan, plan, status, apply, got %q", calls)
	}
}

func TestRefreshRefusesBeforeApplyWhenStatusFails(t *testing.T) {
	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-st","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}],"added":[],"removed":[],"soul":{"name":"dev","repoKey":"org/repo","moved":false,"from":{"commit":"111111111111"},"to":{"commit":"111111111111"}}}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete"}}'
    exit 0
    ;;
  "status --json")
    echo '{"ok":false,"error":{"code":"E_STATUS_FAILED","message":"cannot inspect status"}}'
    exit 1
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when status fails")
	}
	if !strings.Contains(errOut.String(), "cannot inspect status") {
		t.Fatalf("stderr = %q, want status failure message", errOut.String())
	}
	calls := readCalls(t, logPath)
	if len(calls) != 2 {
		t.Fatalf("expected only plan and status (must not apply), got %q", calls)
	}
}

// A plan that the apply would refuse is refused by the refresh itself, before any stop:
// the agent keeps running, and its turn is not cut.
func TestRefreshRefusedPlanNeverStopsTheAgent(t *testing.T) {
	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-refuse","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"},"provider":{"decision":"adopt","reason":null}},{"capability":"local.state","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"},"provider":{"decision":"refuse","reason":"local.state does not declare an upgrade hook; respawn the instance to change it"}}],"added":[],"removed":[],"kept":[],"soul":null}}'
      exit 0
    fi
    echo "apply must not run" >&2
    exit 1
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	for _, args := range [][]string{{"refresh", "dev-1"}, {"refresh", "dev-1", "--plan"}} {
		if err := os.Remove(logPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := runCLI(args, &out, &errOut)
		if code == 0 {
			t.Fatalf("%q: expected a refusal, got exit 0 stdout=%q", args, out.String())
		}
		if !strings.Contains(errOut.String()+out.String(), "local.state does not declare an upgrade hook") {
			t.Fatalf("%q: the refusal must name the module: stderr=%q stdout=%q", args, errOut.String(), out.String())
		}
		calls := readCalls(t, logPath)
		if len(calls) != 1 || calls[0] != "instance upgrade dev-1 --members --plan --json" {
			t.Fatalf("%q: expected the plan call only (no stop, no apply, no start), got %q", args, calls)
		}
	}
}

// A package module that cannot move in place is kept and named, and the rest is applied.
func TestRefreshNamesKeptModuleAndAppliesTheRest(t *testing.T) {
	prevSettle := refreshPostStartSettle
	refreshPostStartSettle = 0
	t.Cleanup(func() { refreshPostStartSettle = prevSettle })

	oats, logPath := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      echo '{"ok":true,"result":{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-keep","modules":[{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"},"provider":{"decision":"adopt","reason":null}}],"added":[],"removed":[],"kept":[{"capability":"oats.core","reason":"current"},{"capability":"aweb.messaging","reason":"kept at 1.32.0+971ae0bacad5 @ 971ae0bacad5: aweb.messaging does not declare an upgrade hook; respawn the instance to change it","needsRespawn":true}],"soul":null}}'
      exit 0
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true,"modules":[{"capability":"local.rules"}]}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    exit 0
    ;;
  "stop dev-1")
    echo '{"ok":true,"result":{"ok":true}}'
    exit 0
    ;;
  "start dev-1")
    echo '{"ok":true,"result":{"instance":"dev-1"}}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var planOut, planErr bytes.Buffer
	if code := runCLI([]string{"refresh", "dev-1", "--plan"}, &planOut, &planErr); code != 0 {
		t.Fatalf("plan exit=%d stderr=%q", code, planErr.String())
	}
	if !strings.Contains(planOut.String(), "= aweb.messaging: kept at 1.32.0+971ae0bacad5") {
		t.Fatalf("the plan must name the kept module: %q", planOut.String())
	}
	if strings.Contains(planOut.String(), "oats.core") {
		t.Fatalf("a module that is current is not named: %q", planOut.String())
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "aweb.messaging kept at 1.32.0+971ae0bacad5") {
		t.Fatalf("the result must name the kept module: %q", out.String())
	}
	calls := readCalls(t, logPath)
	if len(calls) != 6 || !strings.HasPrefix(calls[3], "instance upgrade dev-1 --members --plan-revision rev-keep") || calls[4] != "start dev-1 --continue --json" {
		t.Fatalf("expected plan, status, stop, apply, start, status; got %q", calls)
	}
}

// The plan a refresh reads when aweb.messaging moves: its settings name the old
// and the new client, and their digests.
const movingClientPlan = `{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-move","modules":[` +
	`{"capability":"aweb.messaging","from":{"kind":"package","version":"1.32.0+971ae0bacad5","commit":"971ae0bacad5"},"to":{"kind":"package","version":"1.33.0+1bc78a484666","commit":"1bc78a484666"},"provider":{"decision":"adopt","reason":null},` +
	`"settings":{"client_path":{"from":"/old/bin/aweb","to":"/new/bin/aweb"},"client_sha256":{"from":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","to":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}},` +
	`{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"},"provider":{"decision":"adopt","reason":null}}],` +
	`"added":[],"removed":[],"kept":[],"soul":null}`

// The plan after the apply's check failed: aweb.messaging is kept, with its reason.
const keptClientPlan = `{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev-rest","modules":[` +
	`{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"},"provider":{"decision":"adopt","reason":null}}],` +
	`"added":[],"removed":[],"kept":[{"capability":"aweb.messaging","reason":"kept at 1.32.0+971ae0bacad5 @ 971ae0bacad5: aweb.messaging: the client 1.33.0 cannot read the seat /h/.aweb-standing-seat: not a standing home","needsRespawn":true}],"soul":null}`

const checkFailedInApply = `{"ok":false,"error":{"code":"E_UPGRADE_REFUSED","message":"aweb.messaging upgrade hook reported failure in apply: aweb.messaging: the client 1.33.0 cannot read the seat /h/.aweb-standing-seat: not a standing home","details":{"capability":"aweb.messaging","phase":"apply","rolledBack":true}}}`

func TestRefreshPlanShowsTheClientMove(t *testing.T) {
	oats, _ := scriptedOats(t, `
case "$1 $2" in
  "instance upgrade")
    echo '{"ok":true,"result":`+movingClientPlan+`}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")

	var out, errOut bytes.Buffer
	if code := runCLI([]string{"refresh", "dev-1", "--plan"}, &out, &errOut); code != 0 {
		t.Fatalf("plan exit=%d stderr=%q", code, errOut.String())
	}
	for _, want := range []string{
		"  aweb.messaging: 1.32.0+971ae0bacad5 @ 971ae0bacad5 → 1.33.0+1bc78a484666 @ 1bc78a484666\n",
		"    client_path: /old/bin/aweb → /new/bin/aweb\n",
		"    client_sha256: aaaaaaaaaaaa → bbbbbbbbbbbb\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the plan must show %q: %q", want, out.String())
		}
	}
}

// refreshWithCheckFailingInApply runs a refresh of a running agent whose first
// apply is rolled back by aweb.messaging's check; replan is what the second plan
// answers. It returns the exit code, the output and the framework calls.
func refreshWithCheckFailingInApply(t *testing.T, replan string) (int, string, []string) {
	t.Helper()
	prevSettle := refreshPostStartSettle
	refreshPostStartSettle = 0
	t.Cleanup(func() { refreshPostStartSettle = prevSettle })
	plans := filepath.Join(t.TempDir(), "plans")
	oats, logPath := scriptedOats(t, `
PLANS="`+plans+`"
case "$1 $2" in
  "instance upgrade")
    if echo "$*" | grep -q -- "--plan "; then
      printf x >> "$PLANS"
      if [ "$(cat "$PLANS")" = "x" ]; then echo '{"ok":true,"result":`+movingClientPlan+`}'; else echo '{"ok":true,"result":`+replan+`}'; fi
      exit 0
    fi
    if echo "$*" | grep -q -- "--plan-revision rev-move"; then
      echo '`+checkFailedInApply+`'
      exit 1
    fi
    echo '{"ok":true,"result":{"action":"upgrade","status":"complete","instance":"dev-1","members":true,"modules":[{"capability":"local.rules"}]}}'
    exit 0
    ;;
  "status --json")
    echo '{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true}]}]}'
    exit 0
    ;;
  "stop dev-1")
    echo '{"ok":true,"result":{"ok":true}}'
    exit 0
    ;;
  "start dev-1")
    echo '{"ok":true,"result":{"instance":"dev-1"}}'
    exit 0
    ;;
esac
exit 1
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")
	var out, errOut bytes.Buffer
	code := runCLI([]string{"refresh", "dev-1"}, &out, &errOut)
	return code, out.String() + errOut.String(), readCalls(t, logPath)
}

func TestRefreshKeepsTheClientWhenItsCheckFailsInTheApply(t *testing.T) {
	code, out, calls := refreshWithCheckFailingInApply(t, keptClientPlan)
	if code != 0 {
		t.Fatalf("exit=%d output=%q", code, out)
	}
	for _, want := range []string{
		"upgrade dev-1: rolled back (aweb.messaging upgrade hook reported failure in apply",
		"keep dev-1: kept (aweb.messaging kept at 1.32.0+971ae0bacad5 @ 971ae0bacad5: aweb.messaging: the client 1.33.0 cannot read the seat",
		"upgrade dev-1: applied (1 module(s))",
		"start dev-1: started",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the result must say %q: %q", want, out)
		}
	}
	// plan, status, stop, apply (rolled back), plan again, apply the rest, start, status.
	if len(calls) != 8 ||
		!strings.Contains(calls[3], "--plan-revision rev-move") ||
		!strings.Contains(calls[4], "--plan ") ||
		!strings.Contains(calls[5], "--plan-revision rev-rest") ||
		calls[6] != "start dev-1 --continue --json" {
		t.Fatalf("calls = %q", calls)
	}
}

func TestRefreshTriesTheApplyOnceMoreOnlyWhenTheNewPlanKeepsTheModule(t *testing.T) {
	// The second plan still moves the client: the refresh does not apply again. The
	// home was rolled back whole, so the agent starts as it was, and the refusal is
	// the answer.
	code, out, calls := refreshWithCheckFailingInApply(t, movingClientPlan)
	if code == 0 {
		t.Fatalf("expected the refusal; output=%q", out)
	}
	if !strings.Contains(out, "cannot read the seat") {
		t.Fatalf("the refusal must say why: %q", out)
	}
	applies := 0
	for _, c := range calls {
		if strings.Contains(c, "--plan-revision") {
			applies++
		}
	}
	if applies != 1 || calls[len(calls)-2] != "start dev-1 --continue --json" {
		t.Fatalf("one apply, then the agent starts again; calls = %q", calls)
	}
}
