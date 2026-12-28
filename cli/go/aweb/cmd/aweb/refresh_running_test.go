//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// restingOats is a framework that answers each of the calls of the two commands
// with the result of answers[<its first words>], a whole `{"ok":...}` envelope.
// The longest key that a call begins with wins, and `n:` before a key is the
// answer of its nth call.
func restingOats(t *testing.T, answers map[string]string) (logPath string) {
	t.Helper()
	prevSettle, prevRetry := quietStartSettle, continueRetryWait
	quietStartSettle, continueRetryWait = 0, 0
	t.Cleanup(func() { quietStartSettle, continueRetryWait = prevSettle, prevRetry })
	dir := t.TempDir()
	all := map[string]string{
		"instance upgrade": `{"ok":true,"result":` + planOf("") + `}`,
		"instance renew":   `{"ok":true,"result":{"status":"nothing","agents":[]}}`,
		"status --json":    `{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":true},{"instance":"dev-2","running":true}]}]}`,
		"stop":             `{"ok":true,"result":{}}`,
		"start":            `{"ok":true,"result":{}}`,
	}
	for key, value := range answers {
		all[key] = value
	}
	for key, value := range all {
		if err := os.WriteFile(filepath.Join(dir, strings.ReplaceAll(key, " ", "_")), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oats, logPath := scriptedOats(t, `
dir='`+dir+`'
best= key=
for word in "$@"; do
  key="${key:+${key}_}$word"
  n=$(cat "$dir/n-$key" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$dir/n-$key"
  if [ -f "$dir/$n:$key" ]; then best="$dir/$n:$key"; elif [ -f "$dir/$key" ]; then best="$dir/$key"; fi
done
[ -n "$best" ] || { echo "unexpected call: $*" >&2; exit 1; }
cat "$best"
case "$(cat "$best")" in '{"ok":false'*) exit 1 ;; esac
`)
	useFramework(t, frameworktest.Write(t, oats))
	t.Setenv("OATS_INSTANCE", "")
	t.Setenv(liveRulesEnv, "")
	return logPath
}

func planOf(modules string) string {
	return `{"action":"upgrade","instance":"dev-1","members":true,"planRevision":"rev1","modules":[` + modules + `],"added":[],"removed":[],"kept":[]}`
}

const movedRules = `{"capability":"local.rules","from":{"kind":"member","commit":"111111111111"},"to":{"kind":"member","commit":"222222222222"}}`

func dueRow(agent, more string) string {
	return `{"agent":"` + agent + `","needs":true,"due":true,"why":"quiet","turn":false,"reasons":["old client"]` + more + `}`
}

func restRows(rows ...string) string {
	return `{"ok":true,"result":{"agents":[` + strings.Join(rows, ",") + `]}}`
}

func holdAnswer(row string) string { return `{"ok":true,"result":` + row + `}` }

func runJSON(t *testing.T, args ...string) (int, runningRefreshOutput) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runCLI(append([]string{"--json"}, args...), &out, &errOut)
	var doc runningRefreshOutput
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, stdout %q, stderr %q: %v", code, out.String(), errOut.String(), err)
	}
	return code, doc
}

// calls gives the framework's calls, with the key of an apply left out.
func calls(t *testing.T, logPath string) []string {
	t.Helper()
	var out []string
	for _, call := range readCalls(t, logPath) {
		if before, _, found := strings.Cut(call, " --idempotency-key "); found {
			call = before
		}
		out = append(out, strings.ReplaceAll(call, " --json", ""))
	}
	return out
}

func TestRefreshRunningRefusesAWrongUseAndRunsNothing(t *testing.T) {
	logPath := restingOats(t, nil)
	for _, args := range [][]string{
		{"--live"}, {"--when-quiet"}, {"--all"}, {"dev-1", "--all"}, {"--all", "--plan"},
		{"dev-1", "--live", "--when-quiet"}, {"dev-1", "--live", "--all"}, {"dev-1", "--live", "--fresh"},
		{"dev-1", "--when-quiet", "--plan"}, {"--all", "--live", "--home", "/x"}, {"dev-1", "dev-2", "--live"},
	} {
		var out, errOut bytes.Buffer
		if code := runCLI(append([]string{"refresh"}, args...), &out, &errOut); code != 2 {
			t.Errorf("refresh %q: exit %d, want 2 (stderr %q)", args, code, errOut.String())
		}
	}
	if got := calls(t, logPath); got != nil {
		t.Fatalf("the framework ran: %q", got)
	}
}

func TestRefreshRunningDoesNothingWhenSwitchedOff(t *testing.T) {
	logPath := restingOats(t, nil)
	t.Setenv(liveRulesEnv, "off")
	for _, mode := range []string{"--live", "--when-quiet"} {
		var out, errOut bytes.Buffer
		if code := runCLI([]string{"refresh", mode, "--all"}, &out, &errOut); code != 4 {
			t.Fatalf("%s: exit %d, want 4", mode, code)
		}
		if want := "live rules are switched off (AWEB_LIVE_RULES=off): nothing was done\n"; out.String() != want || errOut.String() != "" {
			t.Fatalf("%s: stdout %q, stderr %q", mode, out.String(), errOut.String())
		}
		if code, doc := runJSON(t, "refresh", mode, "dev-1"); code != 4 || doc.Status != "off" || doc.Agents == nil {
			t.Fatalf("%s --json: exit %d, %+v", mode, code, doc)
		}
	}
	if got := calls(t, logPath); got != nil {
		t.Fatalf("the framework ran: %q", got)
	}
}

func TestRefreshLiveTellsItsOutcomesApart(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		args         []string
		call, text   string
		code         int
	}{
		{"one agent renewed", `{"ok":true,"result":{"status":"done","agents":[{"agent":"dev-1","status":"renewed","told":{"rules":2,"skills":1},"restart":["old client"]}]}}`,
			[]string{"dev-1", "--dir", "/d"}, "instance renew dev-1 --dir /d",
			"dev-1: renewed; it is told at its next turn; needs a restart (old client)\n", 0},
		{"every agent current", `{"ok":true,"result":{"status":"nothing","agents":[{"agent":"dev-1","status":"current"}]}}`,
			[]string{"--all"}, "instance renew --running", "dev-1: current\n", 3},
		{"no agent runs", `{"ok":true,"result":{"status":"nothing","agents":[],"reason":"no agent runs"}}`,
			[]string{"--all"}, "instance renew --running", "nothing to do: no agent runs\n", 3},
		{"no deployment", `{"ok":false,"error":{"code":"E_NO_DEPLOYMENT","message":"no deployment found"}}`,
			[]string{"--all"}, "instance renew --running", "nothing to do: no deployment found\n", 3},
		{"one failed, one done", `{"ok":true,"result":{"status":"failed","agents":[{"agent":"dev-1","status":"failed","reason":"the disk is full"},{"agent":"dev-2","status":"renewed","told":{"rules":1},"restart":["old bridge"]}]}}`,
			[]string{"--all"}, "instance renew --running", "dev-1: failed (the disk is full)\ndev-2: renewed; it is told after its restart; needs a restart (old bridge)\n", 1},
		{"one behind, one done", `{"ok":true,"result":{"status":"done","behind":1,"agents":[{"agent":"dev-1","status":"behind","reason":"x.rules stayed old"},{"agent":"dev-2","status":"renewed","told":{"rules":1}}]}}`,
			[]string{"--all"}, "instance renew --running", "dev-1: behind (x.rules stayed old)\ndev-2: renewed; it is told at its next turn\nbehind: 1 of 2\n", 0},
		{"the one agent is behind", `{"ok":true,"result":{"status":"behind","behind":1,"agents":[{"agent":"dev-1","status":"behind","reason":"x.rules stayed old"}]}}`,
			[]string{"dev-1"}, "instance renew dev-1", "dev-1: behind (x.rules stayed old)\nbehind: 1 of 1\n", 1},
		{"the framework refuses", `{"ok":false,"error":{"code":"E_NO_INSTANCE","message":"no such agent"}}`,
			[]string{"dev-9"}, "instance renew dev-9", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := restingOats(t, map[string]string{"instance renew": tc.answer})
			var out, errOut bytes.Buffer
			if code := runCLI(append([]string{"refresh", "--live"}, tc.args...), &out, &errOut); code != tc.code || out.String() != tc.text {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
			}
			if got := calls(t, logPath); !reflect.DeepEqual(got, []string{tc.call}) {
				t.Fatalf("calls %q", got)
			}
		})
	}
}

func TestRefreshLiveJSONNamesAnUnreachableSource(t *testing.T) {
	restingOats(t, map[string]string{"instance renew": `{"ok":true,"result":{"status":"failed","code":"sources_unreachable","agents":[{"agent":"dev-1","status":"failed","code":"sources_unreachable","reason":"sources unreachable: github.com"}]}}`})
	code, doc := runJSON(t, "refresh", "--live", "--all")
	if code != 1 || doc.Status != "failed" || doc.Code != "sources_unreachable" || doc.Agents[0].Reason != "sources unreachable: github.com" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
}

func TestRefreshWhenQuietRestartsTheDueAgentsOneAfterTheOther(t *testing.T) {
	first, second := dueRow("dev-1", ""), dueRow("dev-2", `,"turn":true,"program":true`)
	logPath := restingOats(t, map[string]string{
		"instance rest --running":    restRows(first, `{"agent":"dev-3","needs":true,"due":false,"reason":"a turn of it runs","reasons":["old bridge"]}`, `{"agent":"dev-4","needs":false,"due":false,"reason":"needs no restart"}`, second),
		"instance rest dev-1 --hold": holdAnswer(first),
		"instance rest dev-2 --hold": holdAnswer(second),
		"instance renew dev-2":       `{"ok":true,"result":{"status":"nothing","agents":[{"agent":"dev-2","status":"current","restart":["old bridge"]}]}}`,
		"instance upgrade dev-1":     `{"ok":true,"result":` + planOf(movedRules) + `}`,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "--all")
	if code != 0 || doc.Status != "done" || len(doc.Agents) != 3 {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	var said []string
	for _, a := range doc.Agents {
		said = append(said, a.Agent+" "+a.Status+" "+a.Reason)
	}
	if want := []string{"dev-1 restarted quiet", "dev-3 waiting a turn of it runs", "dev-2 restarted quiet"}; !reflect.DeepEqual(said, want) {
		t.Fatalf("agents %q", said)
	}
	want := []string{
		"instance rest --running",
		"instance upgrade dev-1 --members --plan", "instance rest dev-1 --hold", "stop dev-1 --no-recursive",
		"instance upgrade dev-1 --members --plan-revision rev1", "start dev-1 --continue --no-turn", "status",
		// Its files are current, and its program is old: only the restart. It waits for something of its
		// own, so it gets a turn.
		"instance upgrade dev-2 --members --plan", "instance renew dev-2", "instance rest dev-2 --hold", "stop dev-2 --no-recursive", "start dev-2 --continue", "status",
	}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls\n%s", strings.Join(got, "\n"))
	}
}

func TestRefreshWhenQuietDoesNotRestartForAnOldRecord(t *testing.T) {
	logPath := restingOats(t, map[string]string{
		"instance rest dev-1":        restRows(dueRow("dev-1", "")),
		"instance renew dev-1":       `{"ok":true,"result":{"status":"nothing","agents":[{"agent":"dev-1","status":"current"}]}}`,
		"instance rest dev-1 --hold": holdAnswer(`{"agent":"dev-1","needs":false,"due":false,"reason":"needs no restart"}`),
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1")
	if code != 3 || doc.Agents[0].Status != "current" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	for _, call := range calls(t, logPath) {
		if strings.HasPrefix(call, "stop") {
			t.Fatalf("it was stopped: %q", call)
		}
	}
}

func TestRefreshWhenQuietDoesNotRestartWhenARestartBringsNothing(t *testing.T) {
	logPath := restingOats(t, map[string]string{
		"instance rest dev-1":           restRows(dueRow("dev-1", "")),
		"instance rest dev-1 --hold":    holdAnswer(dueRow("dev-1", "")),
		"instance rest dev-1 --release": `{"ok":true,"result":{}}`,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1")
	if code != 1 || doc.Agents[0].Status != "failed" || !strings.HasPrefix(doc.Agents[0].Reason, "a restart does not bring what is old of it (old client)") {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	want := []string{"instance rest dev-1", "instance upgrade dev-1 --members --plan", "instance renew dev-1", "instance rest dev-1 --hold", "instance rest dev-1 --release"}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %q", got)
	}
}

func TestRefreshWhenQuietLeavesTheAgentWhoseMomentPassed(t *testing.T) {
	logPath := restingOats(t, map[string]string{
		"instance rest dev-1":        restRows(dueRow("dev-1", "")),
		"instance rest dev-1 --hold": holdAnswer(`{"agent":"dev-1","needs":true,"due":false,"reason":"a turn of it runs"}`),
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1")
	if code != 3 || doc.Status != "nothing" || doc.Agents[0].Status != "waiting" || doc.Agents[0].Reason != "a turn of it runs" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	for _, call := range calls(t, logPath) {
		if strings.HasPrefix(call, "stop") {
			t.Fatalf("it was stopped: %q", call)
		}
	}
}

func TestRefreshWhenQuietLeavesTheAgentThatAnotherCommandHas(t *testing.T) {
	logPath := restingOats(t, map[string]string{
		"instance upgrade":              `{"ok":true,"result":` + planOf(movedRules) + `}`,
		"instance rest dev-1":           restRows(dueRow("dev-1", "")),
		"instance rest dev-1 --hold":    holdAnswer(dueRow("dev-1", "")),
		"instance rest dev-1 --release": `{"ok":true,"result":{}}`,
		"stop":                          `{"ok":false,"error":{"code":"E_LIFECYCLE_BUSY","message":"a upgrade of dev-1 is already running"}}`,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1")
	if code != 3 || doc.Agents[0].Status != "waiting" || doc.Agents[0].Reason != "another command works on it now" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	got := calls(t, logPath)
	if last := got[len(got)-1]; last != "instance rest dev-1 --release" {
		t.Fatalf("calls %q", got)
	}
}

func TestRefreshWhenQuietPlansAgainWhenAPlanMovedBeforeTheStop(t *testing.T) {
	logPath := restingOats(t, map[string]string{
		"instance rest dev-1":                                restRows(dueRow("dev-1", "")),
		"instance rest dev-1 --hold":                         holdAnswer(dueRow("dev-1", "")),
		"1:instance upgrade dev-1 --members --plan-revision": `{"ok":false,"error":{"code":"E_PLAN_STALE","message":"the upgrade plan changed"}}`,
		"instance upgrade dev-1":                             `{"ok":true,"result":` + planOf(movedRules) + `}`,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1")
	if code != 0 || doc.Agents[0].Status != "restarted" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	want := []string{
		"instance rest dev-1", "instance upgrade dev-1 --members --plan", "instance rest dev-1 --hold", "stop dev-1 --no-recursive",
		"instance upgrade dev-1 --members --plan-revision rev1", "instance upgrade dev-1 --members --plan", "instance upgrade dev-1 --members --plan-revision rev1",
		"start dev-1 --continue --no-turn", "status",
	}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls\n%s", strings.Join(got, "\n"))
	}
}

func TestRefreshWhenQuietNeverStartsAnEmptyConversation(t *testing.T) {
	row := dueRow("dev-1", `,"program":true`)
	for _, tc := range []struct {
		name, second, status string
		code                 int
	}{
		{"the second try starts it", `{"ok":true,"result":{}}`, "restarted", 0},
		{"neither try starts it", `{"ok":false,"error":{"code":"E_CONTINUE_UNAVAILABLE","message":"no conversation"}}`, "failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := restingOats(t, map[string]string{
				"instance rest dev-1": restRows(row), "instance rest dev-1 --hold": holdAnswer(row),
				"1:start dev-1 --continue --no-turn": `{"ok":false,"error":{"code":"E_LIFECYCLE_BUSY","message":"busy"}}`,
				"2:start dev-1 --continue --no-turn": tc.second,
			})
			code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1")
			if code != tc.code || doc.Agents[0].Status != tc.status {
				t.Fatalf("exit %d, %+v", code, doc)
			}
			starts := 0
			for _, call := range calls(t, logPath) {
				if strings.HasPrefix(call, "start") {
					starts++
					if !strings.Contains(call, "--continue") {
						t.Fatalf("started with an empty conversation: %q", call)
					}
				}
			}
			if starts != 2 {
				t.Fatalf("%d starts, want 2", starts)
			}
		})
	}
	restingOats(t, map[string]string{"instance rest dev-1": restRows(`{"agent":"dev-1","needs":true,"due":false,"failed":true,"reason":"its conversation cannot be loaded: it is left as it is"}`)})
	if code, doc := runJSON(t, "refresh", "--when-quiet", "dev-1"); code != 1 || doc.Agents[0].Status != "failed" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
}

func TestRefreshWhenQuietEndsARestartThatWasKilled(t *testing.T) {
	logPath := restingOats(t, map[string]string{"instance rest --running": restRows(dueRow("dev-1", `,"why":"unfinished","stopped":true`))})
	if code, doc := runJSON(t, "refresh", "--when-quiet", "--all"); code != 0 || doc.Agents[0].Reason != "unfinished" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	want := []string{"instance rest --running", "instance upgrade dev-1 --members --plan", "start dev-1 --continue --no-turn", "status"}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %q", got)
	}
}

func TestRefreshWhenQuietStopsNoFurtherAgentWhenOneDoesNotStart(t *testing.T) {
	first, second := dueRow("dev-1", `,"program":true`), dueRow("dev-2", `,"program":true`)
	dead := `{"agents":[{"name":"dev","instances":[{"instance":"dev-1","running":false},{"instance":"dev-2","running":true}]}]}`
	logPath := restingOats(t, map[string]string{
		"instance rest --running": restRows(first, second), "instance rest dev-1 --hold": holdAnswer(first), "instance rest dev-2 --hold": holdAnswer(second),
		"status --json": dead,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "--all")
	if code != 1 || doc.Code != "" || doc.Agents[0].Status != "failed" || !strings.Contains(doc.Agents[0].Reason, "it is stopped: the next run starts it") {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	if doc.Agents[1].Status != "waiting" || !strings.Contains(doc.Agents[1].Reason, "dev-1 did not start again") {
		t.Fatalf("%+v", doc.Agents[1])
	}
	for _, call := range calls(t, logPath) {
		if strings.HasPrefix(call, "stop dev-2") || strings.HasPrefix(call, "instance rest dev-1 --release") {
			t.Fatalf("calls %q", call)
		}
	}

	// The next run starts the one that is down, and stops nobody, whether or not it lives.
	logPath = restingOats(t, map[string]string{
		"instance rest --running": restRows(second, dueRow("dev-1", `,"why":"unfinished","stopped":true`)), "instance rest dev-2 --hold": holdAnswer(second),
	})
	code, doc = runJSON(t, "refresh", "--when-quiet", "--all")
	if code != 0 || doc.Agents[0].Agent != "dev-1" || doc.Agents[0].Status != "restarted" || doc.Agents[1].Status != "waiting" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	// The row says who holds it up, and the way out.
	if reason := doc.Agents[1].Reason; !strings.Contains(reason, "dev-1 comes first") || !strings.Contains(reason, "`aweb stop dev-1`") {
		t.Fatalf("reason %q", reason)
	}
	for _, call := range calls(t, logPath) {
		if strings.HasPrefix(call, "stop") {
			t.Fatalf("calls %q", call)
		}
	}
}

func TestRefreshWhenQuietStopsNoAgentWhenItsRulesCannotBeRead(t *testing.T) {
	logPath := restingOats(t, map[string]string{
		"instance rest --running": restRows(dueRow("dev-1", "")),
		"instance upgrade dev-1":  `{"ok":false,"error":{"code":"E_REMOTE_UNREADABLE","message":"github.com does not answer","details":{"sourcesUnreachable":true}}}`,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "--all")
	if code != 1 || doc.Code != "sources_unreachable" || doc.Agents[0].Reason != "sources unreachable: github.com does not answer" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	if got := calls(t, logPath); len(got) != 2 {
		t.Fatalf("calls %q", got)
	}
}

func TestRefreshWhenQuietHidesNoFaultBehindAnUnreachableSource(t *testing.T) {
	restingOats(t, map[string]string{
		"instance rest --running": restRows(dueRow("dev-1", ""), `{"agent":"dev-2","needs":true,"due":false,"failed":true,"reason":"its conversation cannot be loaded"}`),
		"instance upgrade dev-1":  `{"ok":false,"error":{"code":"E_REMOTE_UNREADABLE","message":"github.com does not answer","details":{"sourcesUnreachable":true}}}`,
	})
	code, doc := runJSON(t, "refresh", "--when-quiet", "--all")
	if code != 1 || doc.Code != "" || doc.Agents[0].Code != "sources_unreachable" || doc.Agents[1].Code != "" {
		t.Fatalf("exit %d, %+v", code, doc)
	}
}

func TestRefreshWhenQuietBeginsNoRestartAfterItsTime(t *testing.T) {
	logPath := restingOats(t, map[string]string{"instance rest --running": restRows(dueRow("dev-1", ""))})
	prev := quietRestartBudget
	quietRestartBudget = 0
	t.Cleanup(func() { quietRestartBudget = prev })
	if code, doc := runJSON(t, "refresh", "--when-quiet", "--all"); code != 3 || !strings.Contains(doc.Agents[0].Reason, "the next run restarts it") {
		t.Fatalf("exit %d, %+v", code, doc)
	}
	if got := calls(t, logPath); len(got) != 1 {
		t.Fatalf("calls %q", got)
	}
}
