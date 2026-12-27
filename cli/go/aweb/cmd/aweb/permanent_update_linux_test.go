//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/personlocal"
)

// The computer's background service is changed while permanent agents are
// there, and nobody stops anything: one agent that runs goes on under the same
// grant, in the same program, and hears and writes; one that was stopped
// starts, and hears. The change is an update to another version, one after the
// service was killed hard with its custody, as in a crash, so that its sockets
// are left; one of Node; and one that was itself killed in the middle.
//
// It runs where TestInstalledPairMakesAPermanentAgentByOneYes does, in a run of
// its own, with one input more: AWEB_PERMANENT_JOURNEY_NEXT, the pair of the
// same commit built as another version, as the next release is to this one.
func TestInstalledPairChangesItsServiceUnderPermanentAgents(t *testing.T) {
	next := os.Getenv("AWEB_PERMANENT_JOURNEY_NEXT")
	if next == "" {
		t.Skip("runs on a disposable systemd machine with the installed pair, and another version of it")
	}
	p := newInstalledPerson(t, 25*time.Minute)
	writeFileMode(t, filepath.Join(p.markers, "stays"), "", 0o600)
	h := newHearing(t, p)
	run := func(bin, dir string, args ...string) awebRun {
		t.Helper()
		cmd := exec.CommandContext(p.ctx, bin, args...)
		cmd.Env, cmd.Dir = p.env, dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
			t.Fatalf("%s %v: %v", bin, args, err)
		}
		return awebRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: cmd.ProcessState.ExitCode()}
	}
	must := func(what string, ran awebRun) {
		t.Helper()
		if ran.exit != 0 {
			t.Fatalf("%s: exit %d\n%s%s", what, ran.exit, ran.stdout, ran.stderr)
		}
	}
	later := filepath.Join(next, "aweb")
	p.receipt["next"] = map[string]string{"aweb": later, "aweb_sha256": fileSHA(t, later)}
	if first, second := run(p.bin, p.home, "version"), run(later, p.home, "version"); bytes.Equal(first.stdout, second.stdout) {
		t.Fatalf("the two pairs are one version: %s", first.stdout)
	}

	h.made("runner")
	h.made("sleeper")
	h.hears("runner", "claude", "before any change")
	must("stop the sleeper", run(p.bin, p.w.directory, "stop", "sleeper", "--json"))
	running := h.grant("runner")
	programs := func() []string {
		marks, err := filepath.Glob(filepath.Join(p.markers, "started-*"))
		if err != nil {
			t.Fatal(err)
		}
		return marks
	}

	// written is a mail from one agent to another by its own run. A service
	// that has just begun has the custody of its runs back within seconds, so
	// a refusal is asked again; the receipt has how long that took.
	waits := map[string]string{}
	p.receipt["custody_back_after"] = waits
	written := func(when, from, to string) {
		t.Helper()
		began := time.Now()
		for {
			ran := run(p.bin, h.place(from), "--identity-home", h.grant(from).GrantHome, "--team", h.team, "mail", "send", "--plaintext", "--to", to, "--subject", "Oats", "--body", when, "--json")
			if ran.exit == 0 {
				waits[from+", "+when] = time.Since(began).Round(time.Second).String()
				return
			}
			if time.Since(began) > time.Minute {
				t.Fatalf("%s: %s can't write a minute after the change: exit %d\n%s%s", when, from, ran.exit, ran.stdout, ran.stderr)
			}
			time.Sleep(time.Second)
		}
	}
	// whole is what has to be true after a change to the service of bin.
	whole := func(when, bin string) {
		t.Helper()
		written(when, "scribe", "runner")
		written(when, "runner", "scribe")
		if now := h.grant("runner"); now != running {
			t.Fatalf("%s: the runner's run is %+v, and was %+v", when, now, running)
		}
		before := programs()
		h.hears("runner", "claude", when)
		must(when+": start the sleeper", run(bin, p.w.directory, "start", "sleeper", "--json"))
		if after := programs(); len(after) != len(before)+1 {
			t.Fatalf("%s: programs started: %v, then %v", when, before, after)
		}
		h.hears("sleeper", "claude", when+", started after it")
		must(when+": stop the sleeper", run(bin, p.w.directory, "stop", "sleeper", "--json"))
	}
	install := func(bin string) awebRun { return run(bin, p.home, "wake", "service", "install", "--json") }
	// Another person saved on this computer is selected, and they did not add
	// it: the service is changed for the person who did, and starts for them.
	owner, err := personlocal.Selected()
	if err != nil {
		t.Fatal(err)
	}
	another := func(change func()) {
		t.Helper()
		guest := personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:guest", Domain: "guest.example", Home: filepath.Join(p.home, "guest"), Registry: owner.Registry}
		if err := personlocal.Choose(guest); err != nil {
			t.Fatal(err)
		}
		change()
		if now, err := personlocal.Selected(); err != nil || now != guest {
			t.Fatalf("the change selected %+v, %v", now, err)
		}
		if err := personlocal.Choose(owner); err != nil {
			t.Fatal(err)
		}
	}

	another(func() {
		must("the update, with another person selected", install(later))
		if removed := run(later, p.home, "wake", "service", "remove", "--json"); removed.exit == 0 || !strings.Contains(string(removed.stdout)+string(removed.stderr), "This machine was added by") {
			t.Fatalf("another person's removal: exit %d\n%s%s", removed.exit, removed.stdout, removed.stderr)
		}
	})
	whole("after an update", later)

	// The service and its custody die at once; systemd would start it again
	// after ten seconds, and the change comes first.
	shown := exec.CommandContext(p.ctx, "systemctl", "--user", "show", "--property", "ControlGroup", "--value", "ai.aweb.standing-wake.service")
	shown.Env = p.env
	group, err := shown.Output()
	if err != nil {
		t.Fatalf("the service's processes: %v", err)
	}
	listed, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", strings.TrimSpace(string(group)), "cgroup.procs"))
	died := strings.Fields(string(listed))
	if err != nil || len(died) < 2 {
		t.Fatalf("the service in %s has processes %v, want itself and its custody: %v", group, died, err)
	}
	// All at once, its custody first: whoever sees another die would put its
	// things in order, and a crash leaves them.
	pids := make([]int, len(died))
	for k, process := range died {
		if pids[k], err = strconv.Atoi(process); err != nil {
			t.Fatal(err)
		}
	}
	for _, pid := range slices.Backward(pids) {
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			t.Fatalf("kill %d: %v", pid, err)
		}
	}
	for _, pid := range pids {
		for syscall.Kill(pid, 0) == nil {
			if p.ctx.Err() != nil {
				t.Fatalf("%d of the service still lives", pid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	store, err := wakeStore("", false)
	if err != nil || store == nil {
		t.Fatalf("the machine's wake store: %v", err)
	}
	index, err := readMachineCustodyIndex(store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	left := 0
	for _, dep := range index.Runs {
		if info, err := os.Lstat(dep.Endpoint.Socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			left++
		}
	}
	p.receipt["sockets_left"] = left
	if left == 0 {
		t.Fatalf("the killed service left no socket, so this shows nothing: %+v", index.Runs)
	}
	must("the change after a crash", install(p.bin))
	whole("after a crash and a change", p.bin)

	// Another Node, as nvm gives one: a copy in a directory of its own, which
	// is no temporary one, since the service refuses that.
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(canonicalOrSame(node))
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(p.home, ".another-node", "bin")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(other)) })
	writeFileMode(t, filepath.Join(other, "node"), string(program), 0o755)
	at := slices.IndexFunc(p.env, func(entry string) bool { return strings.HasPrefix(entry, "PATH=") })
	usual := p.env[at]
	p.env[at] = "PATH=" + other + ":" + strings.TrimPrefix(p.env[at], "PATH=")
	must("the change of Node", install(p.bin))
	unit, err := os.ReadFile(filepath.Join(p.home, ".config", "systemd", "user", "ai.aweb.standing-wake.service"))
	if err != nil || !strings.Contains(string(unit), other) {
		t.Fatalf("the service doesn't run on the other Node: %v\n%s", err, unit)
	}
	whole("after a change of Node", p.bin)

	// An update killed while it changes the service, and run again.
	cut := exec.CommandContext(p.ctx, later, "wake", "service", "install", "--json")
	cut.Env, cut.Dir = p.env, p.home
	cut.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cut.Start(); err != nil {
		t.Fatal(err)
	}
	for {
		fenced, err := machineCustodyDrainRecorded(store.Dir())
		if err == nil && fenced {
			break
		}
		if p.ctx.Err() != nil {
			t.Fatalf("the update never fenced the service: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	_ = syscall.Kill(-cut.Process.Pid, syscall.SIGKILL)
	_ = cut.Wait()
	if fenced, err := machineCustodyDrainRecorded(store.Dir()); err != nil || !fenced {
		t.Fatalf("the update was over before it was killed, so this shows nothing: %v, %v", fenced, err)
	}
	another(func() { must("the update again, with another person selected", install(later)) })
	whole("after an update that was killed, and run again", later)

	// The clean-up is this version's, on the usual Node: the other one goes.
	p.env[at] = usual
	must("back to this version", install(p.bin))
}
