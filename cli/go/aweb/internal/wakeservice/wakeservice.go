// Package wakeservice keeps `aweb wake run` running as the person's own
// service: a launchd agent on macOS, a systemd --user unit on Linux
// (docs/design/aweb-cli.md section 2.8). It is oats-aweb's
// lib/wake-service.mjs and lib/custody-unit.mjs (v1.49.2) for the standing
// broker.
package wakeservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/wake"
)

const (
	// Label is the service's name, beside the released aw's ai.aweb.wake.
	Label = "ai.aweb.standing-wake"

	CodeUnsupported  = "wake_service_unsupported"
	CodeConflict     = "wake_service_conflict"
	CodeUnsupervised = "wake_service_unsupervised"
	CodeManager      = "wake_service_manager"
	CodeNotRunning   = "wake_service_not_running"

	// marker is in every unit this package writes, and only those are
	// changed or removed.
	marker        = "Written by aweb wake service install"
	markerLine    = marker + "; rerun it to update this unit, and aweb wake service remove to remove it."
	custodyMarker = "Owns paired resident custody."

	commandLimit = 30 * time.Second
	// unloadLimit is past launchd's default ExitTimeOut (20 s), after which
	// launchd kills a job that has not exited on SIGTERM.
	unloadLimit = 30 * time.Second
	verifyLimit = 30 * time.Second
	pollEvery   = 250 * time.Millisecond

	// launchdNotFound is launchctl print's exit status for a job its domain
	// does not have: the only answer that confirms a job is gone.
	launchdNotFound = 113
)

// fallbackPath ends the unit's PATH. Homebrew's prefix comes first, so an
// Apple Silicon Mac's tmux is found.
var fallbackPath = []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// Error is a refusal or failure with its code.
type Error struct{ Code, Message string }

func (e *Error) Error() string { return e.Message }

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Host is the machine and the user the service runs as.
type Host struct {
	GOOS string
	UID  int
	User string
	Home string
	// Systemd is the directory that is there while systemd runs the machine.
	Systemd string
}

// SystemdRuns is Host.Systemd on every machine (sd_booted(3)).
const SystemdRuns = "/run/systemd/system"

// RerunInstall ends a refusal whose way on is to install the service again:
// the step for `aweb wake service install`, which a command that installs
// it as one of its steps replaces with its own (aweb machine add).
const RerunInstall = "run:\n\n  aweb wake service install"

// Daemon is the broker that answers now.
type Daemon struct {
	Running bool   `json:"running"`
	PID     int    `json:"pid,omitempty"`
	Version string `json:"version,omitempty"`
	Commit  string `json:"commit,omitempty"`
	// KeyHolder is what the broker's team key holder reports: the teams it
	// holds, or why it holds none, and its last error.
	KeyHolder *wake.KeyHolderStatus `json:"key_holder,omitempty"`
	// MachineActs is which service the broker asks for the acts of this
	// machine's owner, or why it asks none.
	MachineActs *wake.MachineActsStatus `json:"machine_acts,omitempty"`
	// AgentStates is each service that the broker tells what this computer's
	// agents do.
	AgentStates []wake.AgentStatesStatus `json:"agent_states,omitempty"`
}

// Service is the wake service of one user of this machine. Program, Version
// and Commit are the broker it runs, and Broker asks the one that answers.
type Service struct {
	Host
	Program []string
	Version string
	Commit  string
	Broker  func() (Daemon, error)
	Custody bool
	// Harnesses are the commands the service runs for the machine's owner,
	// by name: the unit's PATH has the directory of each one found when it
	// is installed.
	Harnesses []string
	// CustodyDrain begins a drain. A non-nil confirm runs under the drain's
	// lease, after the index is read and before anything is written, told
	// whether an earlier drain is recorded; its error ends the attempt with
	// the index untouched.
	CustodyDrain func(ctx context.Context, initialize, keepRuns bool, confirm func(retained bool) error) (finish func(completed bool) error, err error)
	// CustodyDrainRecorded reports a drain that an interrupted install or
	// remove left recorded, which the ordinary command then takes over.
	CustodyDrainRecorded func(context.Context) (bool, error)

	// managerJobAbsent replaces the manager query in this package's tests.
	managerJobAbsent func(context.Context) (bool, error)
	trustedManager   bool
}

// Status is what the manager and the broker say of the service.
type Status struct {
	Path      string `json:"path"`
	Installed bool   `json:"installed"`
	PID       int    `json:"pid,omitempty"`
	Broker    Daemon `json:"broker"`
}

// UnitPath is where the manager finds the unit.
func (h Host) UnitPath() string {
	if h.GOOS == "darwin" {
		return filepath.Join(h.Home, "Library", "LaunchAgents", Label+".plist")
	}
	config := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(config) {
		config = filepath.Join(h.Home, ".config")
	}
	return filepath.Join(config, "systemd", "user", Label+".service")
}

func (h Host) logPath() string {
	return filepath.Join(h.Home, "Library", "Logs", Label+".log")
}

func (h Host) logStep() string {
	if h.GOOS == "darwin" {
		return "read its log in " + h.logPath()
	}
	return "read its log with `journalctl --user -u " + Label + ".service -n 50`"
}

func (h Host) launchdTarget() string { return fmt.Sprintf("gui/%d/%s", h.UID, Label) }

func (h Host) supported() error {
	command := map[string]string{"darwin": "launchctl", "linux": "systemctl"}[h.GOOS]
	if command != "" {
		_, err := exec.LookPath(command)
		if err == nil && h.GOOS == "linux" {
			_, err = os.Stat(h.Systemd)
		}
		if err == nil {
			return nil
		}
	}
	return fail(CodeUnsupported, "This machine has neither launchd nor systemd, so aweb cannot keep itself running in the background. Run this in a terminal of your own and leave it open, with the full path of your Node.js in place of NODE:\n\n  aweb wake run --framework-node NODE")
}

// Install writes the unit and starts it, and reports whether it did: a
// service already running this release is left alone. The warnings are for
// the person.
func (s Service) Install(ctx context.Context) (started bool, warnings []string, err error) {
	if err := s.supported(); err != nil {
		return false, nil, err
	}
	text, err := s.unit()
	if err != nil {
		return false, nil, err
	}
	installed, err := s.installed()
	if err != nil {
		return false, nil, err
	}
	s.trustedManager = s.Custody || strings.Contains(installed, custodyMarker)
	pid := s.pid(ctx)
	broker, err := s.Broker()
	if err != nil {
		return false, nil, err
	}
	if broker.Running && broker.PID != pid {
		return false, nil, fail(CodeUnsupervised, "aweb is already running in a terminal on this machine (process %d). Stop it (press Ctrl-C in that terminal, or run kill %d), then %s", broker.PID, broker.PID, RerunInstall)
	}
	warnings = s.warnings(ctx)
	if installed == text && s.runs(broker, pid) {
		return false, warnings, s.endRetainedDrain(ctx, installed, pid, func() int { return s.pid(ctx) })
	}
	finish, err := s.beforeCustodyChange(ctx, installed, true)
	if err != nil {
		return false, warnings, err
	}
	defer func() { err = errors.Join(err, finish(started && err == nil)) }()
	if (s.Custody || strings.Contains(installed, custodyMarker)) && s.pid(ctx) != pid {
		return false, warnings, fail(CodeManager, "the custody unit process changed during drain")
	}
	if installed != text {
		if err := s.write(text); err != nil {
			return false, nil, err
		}
	}
	if err := s.start(ctx); err != nil {
		return false, nil, err
	}
	for until := time.Now().Add(verifyLimit); ; {
		if broker, err = s.Broker(); err == nil && s.runs(broker, s.pid(ctx)) {
			return true, warnings, nil
		}
		if time.Now().After(until) {
			return false, nil, fail(CodeNotRunning, "aweb's background service is installed but did not start. To see why, %s. When that is fixed, %s", s.logStep(), RerunInstall)
		}
		if err := pause(ctx); err != nil {
			return false, nil, err
		}
	}
}

// runs reports whether broker is this release's, and is the unit's process.
func (s Service) runs(broker Daemon, pid int) bool {
	return broker.Running && pid != 0 && broker.PID == pid && broker.Version == s.Version && broker.Commit == s.Commit
}

// endRetainedDrain settles an install that has nothing left to change: the
// unit is already this release and runs as pid. An install interrupted after
// the manager started it completed its change but left its drain recorded;
// the owner's rerun takes that drain over and ends it, keeping the recorded
// runs. With no drain recorded it changes nothing.
func (s Service) endRetainedDrain(ctx context.Context, installed string, pid int, current func() int) error {
	if !strings.Contains(installed, custodyMarker) {
		return nil
	}
	retained, err := s.custodyDrainRecorded(ctx)
	if err != nil || !retained {
		return err
	}
	finish, err := s.beforeCustodyChange(ctx, installed, true)
	if err != nil {
		return err
	}
	if current() != pid {
		return errors.Join(fail(CodeManager, "the custody unit process changed during drain"), finish(false))
	}
	return finish(true)
}

// jobAbsent is the manager's definitive answer that it has no job for the
// unit: launchd's "no such job" status, or systemd's not-found load state.
// Any other failure is an error, never absence.
func (s Service) jobAbsent(ctx context.Context) (bool, error) {
	if s.managerJobAbsent != nil {
		return s.managerJobAbsent(ctx)
	}
	if s.GOOS == "darwin" {
		r := s.run(ctx, "launchctl", "print", s.launchdTarget())
		var exit *exec.ExitError
		switch {
		case r.err == nil:
			return false, nil
		case errors.As(r.err, &exit) && exit.ExitCode() == launchdNotFound:
			return true, nil
		default:
			return false, fmt.Errorf("launchctl print %s: %v %s", s.launchdTarget(), r.err, strings.TrimSpace(r.errOut))
		}
	}
	r := s.run(ctx, "systemctl", "--user", "show", Label+".service", "--property", "LoadState,ActiveState")
	if r.err != nil {
		return false, fmt.Errorf("systemctl --user show %s.service: %v %s", Label, r.err, strings.TrimSpace(r.errOut))
	}
	return systemdJobAbsent(r.out)
}

// systemdJobAbsent reads `systemctl show --property LoadState,ActiveState`.
// A unit whose file was deleted and reloaded while it ran is not-found yet
// still active, so absence needs both not-found and inactive. Failed, or a
// unit still starting or stopping, is not absence; an answer missing either
// property is an error.
func systemdJobAbsent(out string) (bool, error) {
	states := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if _, seen := states[key]; seen {
			return false, fmt.Errorf("systemd repeated %s in its answer", key)
		}
		states[key] = value
	}
	load, hasLoad := states["LoadState"]
	active, hasActive := states["ActiveState"]
	if !hasLoad || !hasActive {
		return false, fmt.Errorf("systemd did not report the unit's load and active states: %q", strings.TrimSpace(out))
	}
	return load == "not-found" && active == "inactive", nil
}

// errNoRetainedDrain ends a no-unit remove that finds, under the lease, that
// the drain it came to settle is no longer recorded.
var errNoRetainedDrain = errors.New("no retained custody drain")

func (s Service) custodyDrainRecorded(ctx context.Context) (bool, error) {
	if s.CustodyDrainRecorded == nil {
		return false, nil
	}
	return s.CustodyDrainRecorded(ctx)
}

func (s Service) beforeCustodyChange(ctx context.Context, installed string, keepRuns bool) (func(bool) error, error) {
	protected := strings.Contains(installed, custodyMarker)
	if !protected && !s.Custody {
		return func(bool) error { return nil }, nil
	}
	if s.CustodyDrain == nil {
		return nil, fail(CodeManager, "the machine custody drain is unavailable")
	}
	return s.CustodyDrain(ctx, !protected, keepRuns, nil)
}

// Remove stops the service and removes its unit, and reports whether there
// was one.
func (s Service) Remove(ctx context.Context) (removed bool, err error) {
	if err := s.supported(); err != nil {
		return false, err
	}
	installed, err := s.installed()
	if err != nil {
		return false, err
	}
	if installed == "" {
		// A remove interrupted after the unit file was gone left its drain
		// recorded. The removal completed only if the manager no longer has
		// the job: a launchd job stays loaded without its plist. Only the
		// manager's definitive answer ends the drain; anything else keeps it.
		retained, err := s.custodyDrainRecorded(ctx)
		if err != nil || !retained {
			return false, err
		}
		s.trustedManager = true
		if s.CustodyDrain == nil {
			return false, fail(CodeManager, "the machine custody drain is unavailable")
		}
		// The decisive check runs under the drain's lease, which every
		// install and remove takes before changing the unit: nothing can
		// create the unit or start its job between the answer and the
		// takeover. It settles only the drain still recorded there.
		finish, err := s.CustodyDrain(ctx, false, false, func(retained bool) error {
			if !retained {
				return errNoRetainedDrain
			}
			if again, err := s.installed(); err != nil || again != "" {
				return errors.Join(fail(CodeManager, "a wake service unit appeared while its recorded drain was being settled, so the drain stays: rerun `aweb wake service remove`"), err)
			}
			absent, err := s.jobAbsent(ctx)
			if err != nil {
				return fail(CodeManager, "the service manager could not confirm the custody unit is gone, so its recorded drain stays and resident custody stays unavailable: %v", err)
			}
			if !absent {
				return fail(CodeManager, "the service manager still has the custody unit's job although its unit file is gone, so its recorded drain stays and resident custody stays unavailable: stop that job, then rerun `aweb wake service remove`")
			}
			return nil
		})
		if errors.Is(err, errNoRetainedDrain) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return false, finish(true)
	}
	if strings.Contains(installed, custodyMarker) {
		s.trustedManager = true
		pid := s.pid(ctx)
		finish, err := s.beforeCustodyChange(ctx, installed, false)
		if err != nil {
			return false, err
		}
		defer func() { err = errors.Join(err, finish(removed && err == nil)) }()
		if s.pid(ctx) != pid {
			return false, fail(CodeManager, "the custody unit process changed during drain")
		}
	}
	if s.GOOS == "darwin" {
		// Only launchd's own "no such job" skips the unload: a failed query
		// must not leave a loaded job behind a removed plist.
		absent, err := s.jobAbsent(ctx)
		if err != nil {
			return false, fail(CodeManager, "launchd could not say whether the wake service job is loaded, so its plist stays: %v", err)
		}
		if !absent {
			if err := s.unload(ctx); err != nil {
				return false, err
			}
		}
		return true, os.Remove(s.UnitPath())
	}
	if err := s.must(ctx, "systemctl", "--user", "disable", "--now", Label+".service"); err != nil {
		return false, err
	}
	if err := os.Remove(s.UnitPath()); err != nil {
		return false, err
	}
	return true, s.must(ctx, "systemctl", "--user", "daemon-reload")
}

// Status reads the service and changes nothing.
func (s Service) Status(ctx context.Context) (Status, error) {
	status := Status{Path: s.UnitPath()}
	installed, err := s.installed()
	if err != nil {
		return Status{}, err
	}
	status.Installed = installed != ""
	if s.supported() == nil {
		status.PID = s.pid(ctx)
	}
	status.Broker, err = s.Broker()
	return status, err
}

// installed is the text of the unit this package wrote, empty when there is
// none. A file there that it did not write is refused.
func (s Service) installed() (string, error) {
	data, err := os.ReadFile(s.UnitPath())
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !strings.Contains(string(data), marker) {
		return "", fail(CodeConflict, "%s was not written by aweb: stop that service and remove the file, then rerun", s.UnitPath())
	}
	return string(data), nil
}

func (s Service) write(text string) error {
	path := s.UnitPath()
	dirs := []string{filepath.Dir(path)}
	if s.GOOS == "darwin" {
		dirs = append(dirs, filepath.Dir(s.logPath()))
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return atomicfile.Write(path, []byte(text), 0o644)
}

// start loads the unit on disk and starts it, or starts it again. Every
// step is run each time, so a rerun completes one that stopped part way.
func (s Service) start(ctx context.Context) error {
	if s.GOOS == "darwin" {
		// A bootstrap starts the job (RunAtLoad) and reads the program's code
		// requirement again. A kickstart does not, so the job of a replaced
		// program exits 78 ("needs LWCR update").
		if s.run(ctx, "launchctl", "print", s.launchdTarget()).err == nil {
			if err := s.unload(ctx); err != nil {
				return err
			}
		}
		return s.must(ctx, "launchctl", "bootstrap", fmt.Sprintf("gui/%d", s.UID), s.UnitPath())
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", s.UnitPath()}, {"restart", Label + ".service"}} {
		if err := s.must(ctx, "systemctl", append([]string{"--user"}, args...)...); err != nil {
			return err
		}
	}
	return nil
}

// unload boots the launchd job out and waits until launchd says it is gone:
// bootout returns before the job has exited, and a bootstrap until then
// fails and leaves it unloaded. The wait decides, whatever bootout exits.
func (s Service) unload(ctx context.Context) error {
	s.run(ctx, "launchctl", "bootout", s.launchdTarget())
	for until := time.Now().Add(unloadLimit); ; {
		r := s.run(ctx, "launchctl", "print", s.launchdTarget())
		var exit *exec.ExitError
		if errors.As(r.err, &exit) && exit.ExitCode() == launchdNotFound {
			return nil
		}
		if time.Now().After(until) {
			return fail(CodeManager, "launchd has not unloaded the wake service %s after launchctl bootout %s; rerun once `launchctl print %s` no longer finds it", unloadLimit, s.launchdTarget(), s.launchdTarget())
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
}

var (
	launchdRunning = regexp.MustCompile(`(?m)^\tstate = running$`)
	launchdPID     = regexp.MustCompile(`(?m)^\tpid = (\d+)$`)
)

// pid is the unit's running process, 0 when it has none. Loaded is not
// running: a unit that keeps exiting is loaded.
func (s Service) pid(ctx context.Context) int {
	if s.GOOS == "darwin" {
		query := s.run(ctx, "launchctl", "print", s.launchdTarget())
		if query.err != nil {
			return 0
		}
		out := query.out
		if match := launchdPID.FindStringSubmatch(out); match != nil && launchdRunning.MatchString(out) {
			pid, _ := strconv.Atoi(match[1])
			return pid
		}
		return 0
	}
	query := s.run(ctx, "systemctl", "--user", "show", "-p", "ActiveState,SubState,MainPID", Label+".service")
	if query.err != nil {
		return 0
	}
	values := map[string]string{}
	for _, line := range strings.Split(query.out, "\n") {
		key, value, _ := strings.Cut(line, "=")
		values[key] = value
	}
	if values["ActiveState"] != "active" || values["SubState"] != "running" {
		return 0
	}
	pid, _ := strconv.Atoi(values["MainPID"])
	return pid
}

// warnings are what the person should know of a service that still runs.
func (s Service) warnings(ctx context.Context) []string {
	var warnings []string
	if _, err := exec.LookPath("tmux"); err != nil {
		warnings = append(warnings, "tmux is not on PATH, so mail cannot wake the agents that run in it: install tmux, then rerun.")
	}
	var missing []string
	for _, harness := range s.Harnesses {
		if harnessDir(harness) == "" {
			missing = append(missing, harness)
		}
	}
	switch len(missing) {
	case 0:
	case 1:
		warnings = append(warnings, missing[0]+" is not on PATH, so the wake service will not find it, and it cannot be signed in from your page on this machine: install it, then rerun.")
	default:
		names := strings.Join(missing[:len(missing)-1], ", ") + " and " + missing[len(missing)-1]
		none := "none of them"
		if len(missing) == 2 {
			none = "neither"
		}
		warnings = append(warnings, names+" are not on PATH, so the wake service will not find them, and "+none+" can be signed in from your page on this machine: install them, then rerun.")
	}
	if s.GOOS == "linux" {
		if _, err := exec.LookPath("loginctl"); err == nil {
			r := s.run(ctx, "loginctl", "show-user", s.User, "--property=Linger")
			if r.err != nil || strings.TrimSpace(r.out) != "Linger=yes" {
				warnings = append(warnings, fmt.Sprintf("the wake service stops when you log out of this machine: run `loginctl enable-linger %s` to keep it running.", s.User))
			}
		}
	}
	return warnings
}

// unit is the unit's text: Program, with PATH its only environment.
func (s Service) unit() (string, error) {
	description := markerLine
	if s.Custody {
		description += " " + custodyMarker
	}
	path := s.searchPath()
	for _, value := range append([]string{path, s.Home}, s.Program...) {
		if value == "" || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", fail(CodeManager, "the wake service cannot name %q", value)
		}
	}
	if s.GOOS == "darwin" {
		var program strings.Builder
		for _, arg := range s.Program {
			fmt.Fprintf(&program, "    <string>%s</string>\n", xmlText(arg))
		}
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- ` + description + ` -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + Label + `</string>
  <key>ProgramArguments</key>
  <array>
` + program.String() + `  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>` + xmlText(path) + `</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>` + xmlText(s.logPath()) + `</string>
  <key>StandardErrorPath</key>
  <string>` + xmlText(s.logPath()) + `</string>
</dict>
</plist>
`, nil
	}
	program := make([]string, len(s.Program))
	for i, arg := range s.Program {
		// systemd expands $ in ExecStart= and not in Environment=.
		program[i] = strings.ReplaceAll(systemdQuoted(arg), "$", "$$")
	}
	return `# ` + description + `
[Unit]
Description=aweb wake broker

[Service]
Type=simple
Environment=` + systemdQuoted("PATH="+path) + `
ExecStart=` + strings.Join(program, " ") + `
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
`, nil
}

// HarnessFound is whether this computer has the command name, where the
// unit or a person's own terminal finds it.
func HarnessFound(name string) bool { return harnessDir(name) != "" }

// harnessDir is the directory the unit will find the command name in: where
// the install finds it on its own PATH, or a directory every unit's PATH
// ends with. It is empty when the unit will not find it.
func harnessDir(name string) string {
	if found, err := exec.LookPath(name); err == nil && filepath.IsAbs(found) {
		return filepath.Dir(found)
	}
	for _, dir := range fallbackPath {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return dir
		}
	}
	return ""
}

// searchPath is the unit's PATH: the directories of the program's own
// executables, of tmux and of each harness found, then the system's. The
// broker's session commands find tmux and ps on it, and a sign-in finds the
// harness's own command.
func (s Service) searchPath() string {
	var dirs []string
	for _, arg := range s.Program {
		if filepath.IsAbs(arg) {
			dirs = append(dirs, filepath.Dir(arg))
		}
	}
	if tmux, err := exec.LookPath("tmux"); err == nil && filepath.IsAbs(tmux) {
		dirs = append(dirs, filepath.Dir(tmux))
	}
	for _, harness := range s.Harnesses {
		if dir := harnessDir(harness); dir != "" {
			dirs = append(dirs, dir)
		}
	}
	var unique []string
	for _, dir := range append(dirs, fallbackPath...) {
		if !slices.Contains(unique, dir) {
			unique = append(unique, dir)
		}
	}
	return strings.Join(unique, ":")
}

var xmlEscapes = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

func xmlText(value string) string { return xmlEscapes.Replace(value) }

var systemdEscapes = strings.NewReplacer("%", "%%", `\`, `\\`, `"`, `\"`)

func systemdQuoted(value string) string { return `"` + systemdEscapes.Replace(value) + `"` }

type result struct {
	out, errOut string
	err         error
}

// run runs a manager's command with PATH, HOME and what systemctl --user
// and loginctl find the user's manager by.
func (s Service) run(ctx context.Context, command string, args ...string) result {
	if s.trustedManager {
		return s.runCustodyManager(ctx, command, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, commandLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = []string{"HOME=" + s.Home}
	for _, name := range []string{"PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return result{out: out.String(), errOut: strings.TrimSpace(errOut.String()), err: err}
}

func (s Service) must(ctx context.Context, command string, args ...string) error {
	r := s.run(ctx, command, args...)
	if r.err == nil {
		return nil
	}
	message := fmt.Sprintf("%s %s failed: %v", command, strings.Join(args, " "), r.err)
	if r.errOut != "" {
		message += ": " + r.errOut
	}
	if command == "launchctl" {
		message += " (rerun from this Mac's own desktop, not over ssh)"
	}
	return fail(CodeManager, "%s", message)
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(pollEvery):
		return nil
	}
}
