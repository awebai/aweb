//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The host's two managers, as the framework's timer asks them: each logs its
// call and keeps whether the timer is loaded in $HOME/.ticker. Nothing here
// reaches this user's own launchd or systemd.
const (
	tickerLaunchctl = `#!/bin/sh
d=$HOME/.ticker; mkdir -p "$d"; echo "launchctl $*" >> "$d/calls"
case $1 in
print) [ -f "$d/loaded" ] || exit 113 ;;
bootstrap) touch "$d/loaded" ;;
bootout) rm -f "$d/loaded" ;;
*) exit 97 ;;
esac
`
	tickerSystemctl = `#!/bin/sh
d=$HOME/.ticker; mkdir -p "$d"; echo "systemctl $*" >> "$d/calls"
[ "$1" = --user ] || exit 97
case $2 in
is-active) [ -f "$d/loaded" ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
daemon-reload) ;;
enable) touch "$d/loaded" ;;
disable) rm -f "$d/loaded" ;;
*) exit 97 ;;
esac
`
)

// tickerWorld is the repository's framework, installed beside a bound aweb,
// with the stand-in managers on PATH and a fresh HOME. It returns the
// framework's client, the timer's unit file under that HOME, and the file
// that names the command the timer runs: on macOS the one launchd plist; on
// Linux the systemd service the timer starts, whose ExecStart is the command
// (framework/lib/schedule-host.mjs renderSystemdUnits).
func tickerWorld(t *testing.T) (orgClient, string, string) {
	t.Helper()
	c := newOrgClient(t)
	tools := canonicalDir(t)
	writeFileMode(t, filepath.Join(tools, "launchctl"), tickerLaunchctl, 0o755)
	writeFileMode(t, filepath.Join(tools, "systemctl"), tickerSystemctl, 0o755)
	t.Setenv("PATH", tools+string(filepath.ListSeparator)+c.path+string(filepath.ListSeparator)+os.Getenv("PATH"))
	home := canonicalDir(t)
	t.Setenv("HOME", home)
	for _, name := range []string{"OATS_INSTANCE_HOME", "OATS_HOME", "OATS_HOME_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(name, "")
	}
	units := filepath.Join(home, ".config", "systemd", "user")
	unit, command := filepath.Join(units, "oats-schedule-tick.timer"), filepath.Join(units, "oats-schedule-tick.service")
	if runtime.GOOS == "darwin" {
		unit = filepath.Join(home, "Library", "LaunchAgents", "ai.oats.schedule-tick.plist")
		command = unit
	}
	return c, unit, command
}

// organisationDirectory is an organisation's checkout: its origin, its
// aweb-org.yaml and, when local is not empty, its aweb-local.yaml.
func organisationDirectory(t *testing.T, local string) string {
	t.Helper()
	dir := canonicalDir(t)
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "https://github.com/acme/org.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	writeFileMode(t, filepath.Join(dir, "aweb-org.yaml"), "organization: acme.com\n", 0o644)
	if local != "" {
		writeFileMode(t, filepath.Join(dir, "aweb-local.yaml"), local, 0o644)
	}
	return dir
}

func registered(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".oats", "schedules", "registry.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var registry struct{ Workspaces []string }
	if err != nil || json.Unmarshal(raw, &registry) != nil {
		t.Fatalf("the registry: %v %s", err, raw)
	}
	return registry.Workspaces
}

// Adding the machine in an organisation's directory whose aweb-local.yaml
// names it registers that directory with the timer and installs the timer,
// which runs the pair's own launcher. Anywhere else it installs nothing. The
// timer stays while a directory is registered; once the directory says it is
// no machine, the tick drops it, and removing the wake service removes the
// timer.
func TestAddingTheMachineInItsOrganisationRunsTheOrganisationsAutomations(t *testing.T) {
	c, unit, command := tickerWorld(t)
	ctx := t.Context()

	elsewhere, err := installMachineTick(ctx, c.framework, canonicalDir(t))
	if err != nil || elsewhere.Installed || elsewhere.lines() != "Run aweb machine add in your organization's directory to run its automations here.\n" {
		t.Fatalf("outside an organisation: %+v, %v", elsewhere, err)
	}
	personal := organisationDirectory(t, "organization: github.com/acme/org\n")
	unnamed, err := installMachineTick(ctx, c.framework, personal)
	if err != nil || unnamed.Installed || !strings.HasSuffix(unnamed.Reason, "; run aweb machine add in your organization's directory to run its automations here") {
		t.Fatalf("a directory that names no machine: %+v, %v", unnamed, err)
	}
	if _, err := os.Stat(unit); !errors.Is(err, os.ErrNotExist) || len(registered(t)) != 0 {
		t.Fatalf("installed outside a declared machine: %v, %v", err, registered(t))
	}

	org := organisationDirectory(t, "organization: github.com/acme/org\nmachine: product/build-1\n")
	inside := filepath.Join(org, "agents")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	ticked, err := installMachineTick(ctx, c.framework, inside)
	if err != nil || !ticked.Installed || ticked.Directory != org || ticked.Machine != "product/build-1" || len(ticked.Warnings) != 0 {
		t.Fatalf("in the organisation's directory: %+v, %v", ticked, err)
	}
	if ticked.lines() != "The automations of the organization in "+org+" now run here, as product/build-1.\n" {
		t.Fatalf("what the add says: %q", ticked.lines())
	}
	content, err := os.ReadFile(command)
	if err != nil || !strings.Contains(string(content), c.framework.Launcher) || strings.Contains(string(content), "bin/oats.mjs") {
		t.Fatalf("the unit does not run the pair's launcher %s: %v\n%s", c.framework.Launcher, err, content)
	}
	if got := registered(t); !slices.Equal(got, []string{org}) {
		t.Fatalf("registered: %v", got)
	}
	if removed, err := removeIdleMachineTick(ctx, c.framework); err != nil || removed {
		t.Fatalf("removed while %s is registered: %t, %v", org, removed, err)
	}
	if _, err := os.Stat(unit); err != nil {
		t.Fatalf("the unit went with a directory registered: %v", err)
	}

	// The directory loses its machine: the next tick drops it.
	writeFileMode(t, filepath.Join(org, "aweb-local.yaml"), "organization: github.com/acme/org\n", 0o644)
	tick := exec.CommandContext(ctx, c.framework.Node, c.framework.Launcher, "schedule", "tick", "--host", "--json")
	var out, errOut bytes.Buffer
	tick.Dir, tick.Stdout, tick.Stderr = canonicalDir(t), &out, &errOut
	if err := tick.Run(); err != nil || !strings.Contains(out.String(), `"action":"deregistered"`) {
		t.Fatalf("the tick: %v\n%s\n%s", err, out.String(), errOut.String())
	}
	if got := registered(t); len(got) != 0 {
		t.Fatalf("still registered: %v", got)
	}
	if removed, err := removeIdleMachineTick(ctx, c.framework); err != nil || !removed {
		t.Fatalf("remove with no directory registered: %t, %v", removed, err)
	}
	if _, err := os.Stat(unit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the unit is still there: %v", err)
	}
	if removed, err := removeIdleMachineTick(ctx, c.framework); err != nil || removed {
		t.Fatalf("remove again: %t, %v", removed, err)
	}
}
