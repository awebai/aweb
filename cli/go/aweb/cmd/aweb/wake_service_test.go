package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// The two managers' stand-ins start and stop the real program a unit names,
// and log each call. They keep their state in $HOME/.manager.
const managerPrelude = `#!/bin/sh
d=$HOME/.manager
mkdir -p "$d"
echo "${0##*/} $*" >> "$d/calls"
alive() { [ -f "$d/pid" ] && kill -0 "$(cat "$d/pid")" 2>/dev/null; }
halt() { if alive; then kill "$(cat "$d/pid")"; while alive; do sleep 0.05; done; fi; rm -f "$d/pid"; }
begin() { nohup "$@" >> "$d/log" 2>&1 < /dev/null & echo $! > "$d/pid"; }
`

const fakeLaunchctl = managerPrelude + `
case $1 in
print)
  [ -f "$d/print-fails" ] && { echo "Could not query the domain" >&2; exit 5; }
  [ -f "$d/loaded" ] || exit 113
  if alive; then printf 'job = {\n\tstate = running\n\tpid = %s\n}\n' "$(cat "$d/pid")"
  else printf 'job = {\n\tstate = not running\n}\n'; fi ;;
bootstrap)
  if [ -f "$d/loaded" ]; then echo "Bootstrap failed: 5: Input/output error" >&2; exit 5; fi
  touch "$d/loaded"
  begin $(sed -n '/<array>/,/<\/array>/s|.*<string>\(.*\)</string>.*|\1|p' "$3") ;;
bootout) halt; rm -f "$d/loaded" ;;
*) exit 97 ;;
esac
`

const fakeSystemctl = managerPrelude + `
[ "$1" = --user ] || exit 97
case $2 in
daemon-reload) ;;
enable) ln -sf "$3" "$d/unit" ;;
restart) halt; begin $(sed -n 's/^ExecStart=//p' "$d/unit" | xargs) ;;
disable) halt ;;
show)
  if alive; then printf 'ActiveState=active\nSubState=running\nMainPID=%s\n' "$(cat "$d/pid")"
  else printf 'ActiveState=inactive\nSubState=dead\nMainPID=0\n'; fi ;;
*) exit 97 ;;
esac
`

const fakeLoginctl = "#!/bin/sh\necho Linger=no\n"

// wakeServiceWorld is a bound release, the stand-in managers and harnesses,
// and a way to take the service of the HOME the test then sets.
func wakeServiceWorld(t *testing.T, ctx context.Context) func(goos string) wakeservice.Service {
	t.Helper()
	bin, framework := releaseLayout(t, ctx, "/usr/bin/false")
	tools := canonicalDir(t)
	for name, script := range map[string]string{"launchctl": fakeLaunchctl, "systemctl": fakeSystemctl, "loginctl": fakeLoginctl} {
		writeFileMode(t, filepath.Join(tools, name), script, 0o755)
	}
	// The machine has each harness it signs in, whatever this host has.
	harness, err := filepath.Abs(filepath.Join("testdata", "harness-standin", "standin.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for name := range harnessSignIns {
		if err := os.Symlink(harness, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", tools+string(filepath.ListSeparator)+os.Getenv("PATH"))
	for _, name := range []string{"OATS_INSTANCE_HOME", "OATS_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(name, "")
	}
	return func(goos string) wakeservice.Service {
		t.Helper()
		service, err := wakeServiceOf(bin, framework)
		if err != nil {
			t.Fatal(err)
		}
		service.GOOS, service.Version, service.Commit = goos, "0.1.0", "abc1234"
		service.Systemd = tools
		// Remove reads the default wake store for a recorded custody drain,
		// so it runs under the HOME the service was taken in.
		home := os.Getenv("HOME")
		t.Cleanup(func() {
			restore := os.Getenv("HOME")
			_ = os.Setenv("HOME", home)
			defer func() { _ = os.Setenv("HOME", restore) }()
			if _, err := service.Remove(context.Background()); err != nil {
				t.Errorf("stop the test's service: %v", err)
			}
		})
		return service
	}
}

// managerCalls are the manager's calls since the last time, reads left out.
func managerCalls(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(os.Getenv("HOME"), ".manager", "calls")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !strings.HasPrefix(line, "launchctl print") && !strings.HasPrefix(line, "systemctl --user show") {
			calls = append(calls, line)
		}
	}
	return calls
}

// The service is installed and runs the broker, is left alone the second
// time, is started again for another release, and is removed.
func TestTheWakeServiceRunsTheBroker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	take := wakeServiceWorld(t, ctx)
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			t.Setenv("HOME", canonicalDir(t))
			service := take(goos)
			started, warnings, err := service.Install(ctx)
			if err != nil || !started {
				log, _ := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".manager", "log"))
				t.Fatalf("install: %t, %v\n%s", started, err, log)
			}
			if lingers := strings.Contains(strings.Join(warnings, "\n"), "enable-linger"); lingers != (goos == "linux") {
				t.Fatalf("warnings: %q", warnings)
			}
			status, err := service.Status(ctx)
			if err != nil || !status.Installed || !status.Broker.Running || status.PID != status.Broker.PID {
				t.Fatalf("status: %+v, %v", status, err)
			}
			managerCalls(t)

			started, _, err = service.Install(ctx)
			if calls := managerCalls(t); err != nil || started || len(calls) != 0 {
				t.Fatalf("install again: %t, %v, calls %q", started, err, calls)
			}

			newer := service
			newer.Commit = "def5678"
			if installed, _, err := newer.Install(deadlined(t, ctx, 2*time.Second)); err == nil || installed {
				t.Fatalf("a release that never answers: %t, %v", installed, err)
			}
			if calls := managerCalls(t); len(calls) == 0 {
				t.Fatal("another release did not start the service again")
			}

			removed, err := service.Remove(ctx)
			if err != nil || !removed {
				t.Fatalf("remove: %t, %v", removed, err)
			}
			if status, err := service.Status(ctx); err != nil || status.Installed || status.Broker.Running {
				t.Fatalf("after remove: %+v, %v", status, err)
			}
			if removed, err := service.Remove(ctx); err != nil || removed {
				t.Fatalf("remove again: %t, %v", removed, err)
			}
		})
	}
}

func deadlined(t *testing.T, ctx context.Context, limit time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, limit)
	t.Cleanup(cancel)
	return ctx
}

// What the service must not touch, it refuses: a unit somebody else wrote,
// a broker started by hand, an agent's own shell and another store.
func TestTheWakeServiceRefuses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	take := wakeServiceWorld(t, ctx)
	t.Setenv("HOME", canonicalDir(t))
	service := take("linux")

	if err := os.MkdirAll(filepath.Dir(service.UnitPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	theirs := []byte("[Service]\nExecStart=/opt/theirs\n")
	if err := os.WriteFile(service.UnitPath(), theirs, 0o644); err != nil {
		t.Fatal(err)
	}
	var refused *wakeservice.Error
	if _, _, err := service.Install(ctx); !errors.As(err, &refused) || refused.Code != wakeservice.CodeConflict {
		t.Fatalf("a unit aweb did not write: %v", err)
	}
	if kept, err := os.ReadFile(service.UnitPath()); err != nil || !bytes.Equal(kept, theirs) {
		t.Fatalf("their unit is now %q, %v", kept, err)
	}
	if err := os.Remove(service.UnitPath()); err != nil {
		t.Fatal(err)
	}

	if _, _, err := service.Install(ctx); err != nil {
		t.Fatal(err)
	}
	mac := service
	mac.GOOS = "darwin"
	if _, _, err := mac.Install(ctx); !errors.As(err, &refused) || refused.Code != wakeservice.CodeUnsupervised ||
		!regexp.MustCompile(`^aweb is already running in a terminal on this machine \(process (\d+)\)\. Stop it \(press Ctrl-C in that terminal, or run kill \d+\), then run:\n\n  aweb wake service install$`).MatchString(refused.Message) {
		t.Fatalf("a broker the manager does not run (the first-run analysis, J22): %v", err)
	} else {
		keepsTheStandard(t, refused.Message)
	}

	// launchd and systemd know the service by the person, whatever HOME is.
	var not *refusal
	if _, err := hostWakeService(); !errors.As(err, &not) || not.code != codeWakeServiceHome {
		t.Fatalf("under another HOME: %v", err)
	}
	remove := newWakeServiceCommand()
	remove.SetArgs([]string{"remove"})
	if err := remove.ExecuteContext(ctx); !errors.As(err, &not) || not.code != codeWakeServiceHome {
		t.Fatalf("remove under another HOME: %v", err)
	}

	for name, code := range map[string]string{"OATS_INSTANCE_HOME": "wake_service_inside_instance", "OATS_HOME": "wake_service_inside_instance", "AWEB_STANDING_WAKE_STATE_DIR": "wake_service_state_dir"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, canonicalDir(t))
			if _, err := hostWakeService(); !errors.As(err, &not) || not.code != code {
				t.Fatalf("with %s: %v", name, err)
			}
			// The first-run analysis, J24.
			if want := "This must be run in a terminal of your own, not inside an agent session (" + name + " is set). Open a terminal and run the same command there."; code == "wake_service_inside_instance" && not.message != want {
				t.Fatalf("with %s: %q, want %q", name, not.message, want)
			}
		})
	}
}

// saysMachineID is the last line of each answer of an add that added the
// machine: its ID, which ends the machine when it is lost.
var saysMachineID = regexp.MustCompile(`\n\nDetail: this machine's ID is did:aw:[1-9A-HJ-NP-Za-km-z]+$`)

// Adding the machine starts its wake service, and says the machine is added
// only then, with what to type next; adding it again starts nothing and says
// the same. A service that cannot run or start leaves the machine added, and
// the command says "added, but", why and what to run, and exits 1 (the
// first-run analysis, T4a, J19, J20, J21).
func TestAddingTheMachineStartsItsWakeService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	take := wakeServiceWorld(t, ctx)
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	ticks := 0
	tick := func(context.Context) (machineTickOutput, error) {
		ticks++
		return machineTickOutput{Reason: "run aweb machine add in your organization's directory to run its automations here"}, nil
	}
	add := func(service func() (wakeservice.Service, error)) (string, error) {
		var out bytes.Buffer
		cmd := newMachineCommand()
		cmd.SetContext(ctx)
		cmd.SetOut(&out)
		err := runMachineAdd(cmd, person, selection.Registry, w.stack.TXTResolver(), service, tick)
		return out.String(), err
	}

	notDone := func(t *testing.T, err error, code, want string) {
		t.Helper()
		var not *refusal
		if !errors.As(err, &not) || not.exit != 1 || not.code != code || !saysMachineID.MatchString(not.message) || saysMachineID.ReplaceAllString(not.message, "") != want {
			t.Fatalf("said %v, want exit 1, %s, the machine's ID last:\n%s", err, code, want)
		}
		keepsTheStandard(t, not.message)
	}
	cannot := errors.New("the service cannot start here")
	out, err := add(func() (wakeservice.Service, error) { return wakeservice.Service{}, cannot })
	notDone(t, err, "wake_service_failed", "This machine is added, but aweb could not set up its background service on it.\n"+
		"the service cannot start here\nWhen that is fixed, run this in your organization's directory to finish adding the machine:\n\n  aweb machine add")
	if out != "" || ticks != 0 {
		t.Fatalf("a service that cannot start printed %q, %d timers", out, ticks)
	}
	out, err = add(func() (wakeservice.Service, error) {
		return wakeservice.Service{}, refuse("wake_service_proof", "the proof failed")
	})
	// A refused service keeps its code (aweb-adyx.11.19, item 2); the step
	// ran and failed, so the exit is 1.
	notDone(t, err, "wake_service_proof", "This machine is already added, but aweb could not set up its background service on it.\n"+
		"the proof failed\nWhen that is fixed, run this in your organization's directory to finish adding the machine:\n\n  aweb machine add")
	if out != "" {
		t.Fatalf("a refused service printed %q", out)
	}

	// A machine that cannot have the service is added all the same, and is
	// told how to run aweb by hand.
	nowhere := func() (wakeservice.Service, error) {
		service, err := bareWakeService()
		service.GOOS = "plan9"
		return service, err
	}
	noSystemd := take("linux")
	noSystemd.Systemd = filepath.Join(t.TempDir(), "none")
	notRunning := func() (wakeservice.Service, error) { return noSystemd, nil }
	const unsupported = "This machine is already added, but aweb could not set up its background service on it.\n" +
		"This machine has neither launchd nor systemd, so aweb cannot keep itself running in the background. Run this in a terminal of your own and leave it open, with the full path of your Node.js in place of NODE:\n\n  aweb wake run --framework-node NODE"
	for _, service := range []func() (wakeservice.Service, error){nowhere, notRunning} {
		out, err := add(service)
		notDone(t, err, wakeservice.CodeUnsupported, unsupported)
		if out != "" || ticks != 0 {
			t.Fatalf("a machine without the service printed %q, %d timers", out, ticks)
		}
	}
	var not *refusal
	if _, err := add(hostWakeService); !errors.As(err, &not) || not.exit != 1 || not.code != codeWakeServiceHome ||
		!strings.HasPrefix(not.message, "This machine is already added, but aweb could not set up its background service on it") || !strings.HasSuffix(saysMachineID.ReplaceAllString(not.message, ""), "\n  aweb machine add") {
		t.Fatalf("under another HOME: %v", err)
	}

	// A service that is installed and does not start says why, and its own
	// step, aweb wake service install, would start it without the timer:
	// the step machine add prints is machine add again, which the next add
	// below follows, and that add installs the timer (aweb-expert-reviewer's
	// return of PR 562, round 3).
	_, err = add(func() (wakeservice.Service, error) {
		return wakeservice.Service{}, refuse(wakeservice.CodeNotRunning, "aweb's background service is installed but did not start. To see why, read its log. When that is fixed, run:\n\n  aweb wake service install")
	})
	notDone(t, err, wakeservice.CodeNotRunning, "This machine is already added, but aweb could not set up its background service on it.\n"+
		"aweb's background service is installed but did not start. To see why, read its log. When that is fixed, run this in your organization's directory to finish adding the machine:\n\n  aweb machine add")
	if ticks != 0 {
		t.Fatalf("a service that did not start installed %d timers", ticks)
	}

	machine, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver())
	if err != nil || !strings.HasPrefix(machine.ID, "did:aw:") {
		t.Fatalf("the machine added: %+v, %v", machine, err)
	}
	added := "This machine is already added: the agents it runs answer to you. aweb runs in the background on it, so mail reaches your agents.\n" + reportAgentsText(false) +
		"Run aweb machine add in your organization's directory to run its automations here.\n" +
		"Next, in your organization's directory, start an agent:\n\n" + foundercli.FirstAgent() + "\nDetail: this machine's ID is " + machine.ID + "\n"
	service := take("darwin")
	selected := func() (wakeservice.Service, error) { return service, nil }
	out, err = add(selected)
	if err != nil || out != added || ticks != 1 {
		t.Fatalf("add: %q, %v, %d timers", out, err, ticks)
	}
	keepsTheStandard(t, out)
	managerCalls(t)
	out, err = add(selected)
	if calls := managerCalls(t); err != nil || out != added || len(calls) != 0 || ticks != 2 {
		t.Fatalf("add again: %q, %v, calls %q", out, err, calls)
	}

	// A machine whose framework cannot run, with no node on PATH, is added and
	// its service runs: the timer is a warning, as the service is where it
	// cannot run.
	fullPath := os.Getenv("PATH")
	t.Setenv("PATH", pathWithoutNode(t, filepath.SplitList(fullPath)[0]))
	tick = hostMachineTick
	out, err = add(selected)
	if err != nil || !strings.Contains(out, "already added") ||
		!strings.HasSuffix(out, "\nWarning: no agent and no automation of the organization can start here yet: they need "+frameworkbundle.SupportedNodeWords+", and the terminal this ran in finds none that it can use.\nWhen that is fixed, "+finishAdd+machineIDDetail(machine.ID)+"\n") ||
		strings.Contains(out, "aweb spawn") {
		t.Fatalf("a machine with no node: %q, %v", out, err)
	}

	// A timer that the framework fails to install leaves the machine added and
	// its service running, and the add fails in one refusal that says so, with
	// the cause's code. (The PATH restored, the service is installed again
	// with it.)
	t.Setenv("PATH", fullPath)
	failed := &refusal{code: "machine_tick", message: "launchctl bootstrap failed", exit: 1}
	tick = func(context.Context) (machineTickOutput, error) { return machineTickOutput{}, failed }
	out, err = add(selected)
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "machine_tick" || refused.exit != 1 || out != "" ||
		refused.message != "This machine is already added and aweb runs in the background on it, but the timer that runs the organization's automations was not installed: launchctl bootstrap failed. Once that is fixed, run aweb machine add again to install it.\n\nDetail: this machine's ID is "+machine.ID {
		t.Fatalf("a timer that cannot be installed: %q, %v", out, err)
	}
}

// A service the manager starts but whose broker never runs says so, where
// its log is and what to run once fixed (the first-run analysis, J23).
func TestAWakeServiceThatDoesNotStartSaysWhereToLook(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	take := wakeServiceWorld(t, ctx)
	t.Setenv("HOME", canonicalDir(t))
	service := take("darwin")
	service.Broker = func() (wakeservice.Daemon, error) { return wakeservice.Daemon{}, nil }
	var refused *wakeservice.Error
	var err error
	// The client waits its real time for the start, on the bubble's clock:
	// that clock moves only while nothing runs.
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		_, _, err = service.Install(t.Context())
		if waited := time.Since(began); waited < 30*time.Second || waited > 35*time.Second {
			t.Errorf("gave up after %s, want 30 seconds", waited)
		}
	})
	want := "aweb's background service is installed but did not start. To see why, read its log in "
	if !errors.As(err, &refused) || refused.Code != wakeservice.CodeNotRunning || !strings.HasPrefix(refused.Message, want) ||
		!strings.HasSuffix(refused.Message, ". When that is fixed, run:\n\n  aweb wake service install") {
		t.Fatalf("said %v, want it to start %q", err, want)
	}
	keepsTheStandard(t, refused.Message)
}

// A launchd query that fails, other than launchd's "no such job", leaves the
// plist and the job in place: removing the plist of a job still loaded would
// leave a running service no command can see.
func TestRemovingTheWakeServiceNeedsLaunchdsAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	take := wakeServiceWorld(t, ctx)
	t.Setenv("HOME", canonicalDir(t))
	service := take("darwin")
	if started, _, err := service.Install(ctx); err != nil || !started {
		t.Fatalf("install: %t, %v", started, err)
	}
	fails := filepath.Join(os.Getenv("HOME"), ".manager", "print-fails")
	writeFileMode(t, fails, "", 0o600)
	removed, err := service.Remove(ctx)
	var refused *wakeservice.Error
	if !errors.As(err, &refused) || refused.Code != wakeservice.CodeManager || removed {
		t.Fatalf("a failed launchd query still removed the service: %t, %v", removed, err)
	}
	if _, err := os.Stat(service.UnitPath()); err != nil {
		t.Fatalf("the plist of a job launchd may still hold was removed: %v", err)
	}
	if err := os.Remove(fails); err != nil {
		t.Fatal(err)
	}
	if removed, err := service.Remove(ctx); err != nil || !removed {
		t.Fatalf("remove once launchd answers: %t, %v", removed, err)
	}
}

// pathWithoutNode is a PATH of first, then the shell tools the stand-in
// managers use, and no node.
func pathWithoutNode(t *testing.T, first string) string {
	t.Helper()
	tools := canonicalDir(t)
	for _, name := range []string{"sh", "sed", "mkdir", "cat", "kill", "sleep", "nohup", "rm", "xargs", "ln", "printf", "echo", "touch"} {
		found, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := os.Symlink(found, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	path := first + string(filepath.ListSeparator) + tools
	if found, err := lookPathIn("node", path); err == nil {
		t.Fatalf("node is still on the PATH, at %s", found)
	}
	return path
}

func lookPathIn(name, path string) (string, error) {
	for _, dir := range filepath.SplitList(path) {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", exec.ErrNotFound
}

// Removing the wake service on a host whose framework cannot run, with no
// node on PATH, removes the service and warns that the timer of the
// organisation's automations was not checked. A timer the framework fails to
// remove fails the command after the service is gone.
func TestRemovingTheWakeServiceWhereTheFrameworkCannotRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	take := wakeServiceWorld(t, ctx)
	t.Setenv("HOME", canonicalDir(t))
	remove := func(service wakeservice.Service, tick func(context.Context) (bool, error), args ...string) (string, error) {
		var out bytes.Buffer
		cmd := newWakeServiceCommand()
		cmd.Flags().Bool("json", false, "")
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		cmd.SetContext(ctx)
		cmd.SetOut(&out)
		err := runWakeServiceRemove(cmd, service, tick)
		return out.String(), err
	}

	service := take("darwin")
	if started, _, err := service.Install(ctx); err != nil || !started {
		t.Fatalf("install: %t, %v", started, err)
	}
	t.Setenv("PATH", pathWithoutNode(t, filepath.SplitList(os.Getenv("PATH"))[0]))
	out, err := remove(service, removeHostMachineTick)
	if err != nil || !strings.HasPrefix(out, "The wake service is removed.\nWarning: the timer of the organization's automations was not checked: ") {
		t.Fatalf("no node: %q, %v", out, err)
	}
	if _, err := os.Stat(service.UnitPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the service's unit is still there: %v", err)
	}
	out, err = remove(service, removeHostMachineTick, "--json")
	var answer wakeServiceRemoveOutput
	if err != nil || json.Unmarshal([]byte(out), &answer) != nil || answer.Removed || answer.TickRemoved || len(answer.Warnings) != 1 {
		t.Fatalf("no node, --json: %q, %v", out, err)
	}

	failed := &refusal{code: "machine_tick", message: "the timer that runs the organization's automations: launchctl bootout failed", exit: 1}
	out, err = remove(service, func(context.Context) (bool, error) { return false, failed })
	if !errors.Is(err, failed) || out != "There is no wake service to remove.\n" {
		t.Fatalf("a timer that cannot be removed: %q, %v", out, err)
	}
}

// A Node.js the proof refuses is not aweb's: reinstalling aweb cannot fix
// it, so the refusal does not say to (aweb-adyx.11.19, item 1, from the
// customer walk). A refused bundle still says it.
func TestARefusedNodeIsNotFixedByInstallingAwebAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bin, framework := releaseLayout(t, ctx, "/usr/bin/false")
	node := framework
	node.Node = "node"
	_, err := wakeServiceOf(bin, node)
	if err == nil || !strings.Contains(err.Error(), "the interpreter") || strings.Contains(err.Error(), "install aweb again") {
		t.Fatalf("a refused Node.js: %v", err)
	}
	bundle := framework
	bundle.Launcher = filepath.Join(t.TempDir(), "aweb-framework")
	if _, err := wakeServiceOf(bin, bundle); err == nil || !strings.HasPrefix(err.Error(), "aweb's installed files did not pass their check (") ||
		!strings.HasSuffix(err.Error(), "Install aweb again, the way you installed it first.") || strings.Contains(err.Error(), "bundle") {
		t.Fatalf("a refused bundle: %v", err)
	}
}
