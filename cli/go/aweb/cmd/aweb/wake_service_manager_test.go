//go:build unix

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/testhome"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// The wake service under this machine's own launchd or systemd, beside the
// released aw's wake daemon: installed, left alone, back after its process
// is killed and after a reboot's equivalent, and removed. It changes the
// user's services, so it runs only on GitHub's runners
// (.github/workflows/wake-service.yml).
func TestTheWakeServiceUnderTheRealManager(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("AWEB_TEST_SERVICE_MANAGER") != "1" {
		t.Skip("it installs a service for this user: it runs only in wake-service.yml")
	}
	// The manager's services are this user's own.
	t.Setenv("HOME", testhome.Real)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	// The stand-in framework answers only install's and remove's questions for
	// the timer of organisation automations, which this user has none of.
	standIn := filepath.Join(t.TempDir(), "framework")
	writeFileMode(t, standIn, "#!/bin/sh\n[ \"$1\" = tick-renew ] && { echo '{\"renewed\":false,\"warnings\":[]}'; exit 0; }\n[ \"$1\" = tick-remove ] && { echo '{\"removed\":false,\"directories\":[]}'; exit 0; }\nexit 1\n", 0o755)
	bin, framework := releaseLayout(t, ctx, standIn)
	// The release's own pinned node: a runner's is in a directory any user
	// can write to, which the proof refuses.
	t.Setenv("PATH", filepath.Dir(framework.Node)+string(filepath.ListSeparator)+os.Getenv("PATH"))

	released := filepath.Join(t.TempDir(), "aw")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", released, "github.com/awebai/aw/cmd/aw").CombinedOutput(); err != nil {
		t.Fatalf("build the released aw: %v\n%s", err, out)
	}
	daemon := exec.CommandContext(ctx, released, "wake", "run")
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
	beside := func() error {
		var status struct {
			Running bool `json:"daemon_running"`
			PID     int  `json:"daemon_pid"`
		}
		if out, err := exec.CommandContext(ctx, released, "wake", "status", "--json").Output(); err != nil {
			return err
		} else if err := json.Unmarshal(out, &status); err != nil {
			return err
		}
		if !status.Running || status.PID != daemon.Process.Pid {
			return fmt.Errorf("the released daemon, pid %d, answers %+v", daemon.Process.Pid, status)
		}
		return nil
	}

	// within fails the test unless check passes in time.
	within := func(what string, check func() error) {
		t.Helper()
		for until := time.Now().Add(90 * time.Second); ; time.Sleep(250 * time.Millisecond) {
			err := check()
			if err == nil {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("%s: %v", what, err)
			}
		}
	}
	run := func(verb string, answer any) {
		t.Helper()
		out, err := exec.CommandContext(ctx, bin, "wake", "service", verb, "--json").CombinedOutput()
		t.Logf("%s: %s", verb, out)
		if err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		if err := json.Unmarshal(out, answer); err != nil {
			t.Fatalf("%s answers %s: %v", verb, out, err)
		}
	}
	status := func() wakeservice.Status {
		t.Helper()
		var status wakeservice.Status
		run("status", &status)
		return status
	}
	// another waits for the service's new process, after pid.
	another := func(what string, pid int) int {
		t.Helper()
		var now wakeservice.Status
		within(what, func() error {
			now = status()
			if now.PID == 0 || now.PID == pid || now.Broker.PID != now.PID {
				return fmt.Errorf("it was pid %d and is %+v", pid, now)
			}
			return nil
		})
		return now.PID
	}
	manager := func(must bool, name string, args ...string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		t.Logf("%s %v: %v %s", name, args, err, out)
		if must && err != nil {
			t.Fatal(err)
		}
	}

	within("the released daemon starts", beside)
	t.Cleanup(func() { _ = exec.Command(bin, "wake", "service", "remove").Run() })

	var installed wakeServiceOutput
	if run("install", &installed); !installed.Started {
		t.Fatalf("install: %+v", installed)
	}
	first := status()
	if !first.Installed || first.PID == 0 || first.Broker.PID != first.PID {
		t.Fatalf("installed: %+v", first)
	}
	if run("install", &installed); installed.Started || status().PID != first.PID {
		t.Fatal("a second install started it again")
	}

	if err := syscall.Kill(first.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	second := another("the manager starts a killed service again", first.PID)

	// What a reboot does to this user's services: systemd's user manager
	// ends and starts again; launchd loses the job and, at login, loads what
	// is in LaunchAgents. The runner's own agents are still loaded, so that
	// load may answer an error for them.
	if runtime.GOOS == "darwin" {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		manager(true, "launchctl", "bootout", domain+"/"+wakeservice.Label)
		within("launchd unloads it", func() error {
			if exec.CommandContext(ctx, "launchctl", "print", domain+"/"+wakeservice.Label).Run() == nil {
				return fmt.Errorf("still loaded")
			}
			return nil
		})
		manager(false, "launchctl", "bootstrap", domain, filepath.Dir(first.Path))
	} else {
		manager(true, "sudo", "systemctl", "restart", fmt.Sprintf("user@%d.service", os.Getuid()))
	}
	another("it is back after a reboot", second)

	var removed struct{ Removed bool }
	if run("remove", &removed); !removed.Removed {
		t.Fatal("remove removed nothing")
	}
	if gone := status(); gone.Installed || gone.PID != 0 || gone.Broker.Running {
		t.Fatalf("removed: %+v", gone)
	}
	if err := beside(); err != nil {
		t.Fatal(err)
	}
}

// A release is built without cgo, so on Linux a user with no passwd entry,
// as in a container run with --user, has no home of its own to compare HOME
// with: the service is refused, which a machine add answers with a warning.
func TestAUserWithNoEntryHasNoWakeService(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || runtime.GOOS != "linux" {
		t.Skip("it runs the release as another user, with sudo: only on GitHub's Linux runners")
	}
	dir, err := os.MkdirTemp("/tmp", "aweb-no-user-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "aweb")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := exec.Command("sudo", "setpriv", "--reuid=54321", "--regid=54321", "--clear-groups",
		"env", "-i", "HOME="+dir, bin, "wake", "service", "remove", "--json").CombinedOutput()
	if err == nil || !strings.Contains(string(out), codeWakeServiceHome) {
		t.Fatalf("%v: %s", err, out)
	}
}
