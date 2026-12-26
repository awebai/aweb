package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const drainOwnerFixture = "did:aw:2UV1Cx4vMLmUvxDX1bBjjv4kcAf1"

func authorizedDrain(effect func() error) error { return effect() }

func drainDir(t *testing.T) string {
	t.Helper()
	dir := canonicalDir(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A unit change that fails after its drain began ends that drain: the
// machine owner admits resident custody again and a later change can drain.
// Only a completed change discharges the recorded runs.
func TestMachineCustodyFailedChangeEndsItsDrain(t *testing.T) {
	dir := drainDir(t)
	finish, err := beginMachineCustodyDrain(dir, true, drainOwnerFixture, authorizedDrain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readMachineCustodyAdmission(dir); err == nil {
		t.Fatal("admission crossed a drain in progress")
	}
	if err := finish(false); err != nil {
		t.Fatal(err)
	}
	if _, err := readMachineCustodyAdmission(dir); err != nil {
		t.Fatalf("a failed change left custody admission closed: %v", err)
	}
	finish, err = beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
	if err != nil {
		t.Fatalf("a failed change blocked every later drain: %v", err)
	}
	if err := finish(true); err != nil {
		t.Fatal(err)
	}
	if _, err := readMachineCustodyAdmission(dir); err != nil {
		t.Fatal(err)
	}
}

// drainChild is a process that begins a drain and stops in the middle of
// its change, as an install or remove killed there would. With spawn it first
// starts a long-lived child that outlives it, as a unit change starts the
// broker, companion and service manager.
type drainChild struct {
	cmd     *exec.Cmd
	orphan  int
	cloexec bool
}

func startDrainChild(t *testing.T, dir string, spawn bool) *drainChild {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMachineCustodyDrainChild$")
	cmd.Env = append(os.Environ(), "AWEB_TEST_DRAIN_CHILD="+dir, "AWEB_TEST_DRAIN_SPAWN="+strconv.FormatBool(spawn))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child := &drainChild{cmd: cmd}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if child.orphan > 0 {
			_ = syscall.Kill(child.orphan, syscall.SIGKILL)
		}
	})
	lines := make(chan string)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("the drain child exited before its change")
			}
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] != "drain" {
				continue
			}
			for _, field := range fields[1:] {
				key, value, _ := strings.Cut(field, "=")
				switch key {
				case "orphan":
					child.orphan, _ = strconv.Atoi(value)
				case "cloexec":
					child.cloexec = value == "true"
				}
			}
			return child
		case <-time.After(30 * time.Second):
			t.Fatal("the drain child did not begin its drain")
		}
	}
}

func (c *drainChild) kill(t *testing.T) {
	t.Helper()
	if err := c.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = c.cmd.Wait()
}

func TestMachineCustodyDrainChild(t *testing.T) {
	dir := os.Getenv("AWEB_TEST_DRAIN_CHILD")
	if dir == "" {
		t.Skip("subprocess for the machine custody drain crash tests")
	}
	if _, err := beginMachineCustodyDrain(dir, true, drainOwnerFixture, authorizedDrain); err != nil {
		t.Fatal(err)
	}
	flags, err := unix.FcntlInt(uintptr(leaseDescriptor(t, dir)), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	line := "drain cloexec=" + strconv.FormatBool(flags&unix.FD_CLOEXEC != 0)
	if os.Getenv("AWEB_TEST_DRAIN_SPAWN") == "true" {
		orphan := exec.Command("sleep", "300")
		if err := orphan.Start(); err != nil {
			t.Fatal(err)
		}
		line += " orphan=" + strconv.Itoa(orphan.Process.Pid)
	}
	_, _ = os.Stdout.WriteString(line + "\n")
	select {}
}

// leaseDescriptor finds this process's descriptor for the drain lease.
func leaseDescriptor(t *testing.T, dir string) int {
	t.Helper()
	var want unix.Stat_t
	if err := unix.Stat(filepath.Join(dir, machineCustodyDrainLeaseFile), &want); err != nil {
		t.Fatal(err)
	}
	for fd := 3; fd < 1024; fd++ {
		var got unix.Stat_t
		if unix.Fstat(fd, &got) == nil && got.Dev == want.Dev && got.Ino == want.Ino {
			return fd
		}
	}
	t.Fatal("the drain child holds no lease descriptor")
	return -1
}

// A drain whose process was killed in the middle of its change is taken over
// by the same owner once the kernel has dropped the dead process's lease; a
// live holder, another owner and an unrecorded owner are refused.
func TestMachineCustodyDrainLeftByAKilledChange(t *testing.T) {
	t.Run("same owner takes over once the process is gone", func(t *testing.T) {
		dir := drainDir(t)
		child := startDrainChild(t, dir, false)
		if !child.cloexec {
			t.Fatal("the drain lease descriptor is inherited across exec")
		}
		_, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
		if !errors.Is(err, errMachineCustodyDrainHeld) {
			t.Fatalf("a live drain was taken over: %v", err)
		}
		held, err := readMachineCustodyIndex(dir)
		if err != nil || held.Drain == "" || held.DrainOwner != drainOwnerFixture {
			t.Fatalf("the drain is not recorded with its owner: %+v %v", held, err)
		}
		child.kill(t)
		if _, err := readMachineCustodyAdmission(dir); err == nil {
			t.Fatal("admission crossed the drain of a killed change")
		}
		finish, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
		if err != nil {
			t.Fatalf("the owner could not take over a drain whose process is gone: %v", err)
		}
		taken, err := readMachineCustodyIndex(dir)
		if err != nil || taken.Drain == held.Drain || taken.DrainOwner != drainOwnerFixture {
			t.Fatalf("the takeover did not record its own drain: %+v %v", taken, err)
		}
		if err := finish(true); err != nil {
			t.Fatal(err)
		}
		if _, err := readMachineCustodyAdmission(dir); err != nil {
			t.Fatalf("a completed change after the takeover left admission closed: %v", err)
		}
	})

	t.Run("a child the change started does not hold the lease", func(t *testing.T) {
		dir := drainDir(t)
		child := startDrainChild(t, dir, true)
		if child.orphan <= 0 {
			t.Fatal("the drain child started no long-lived child")
		}
		child.kill(t)
		if err := syscall.Kill(child.orphan, 0); err != nil {
			t.Fatalf("the change's child did not outlive it: %v", err)
		}
		finish, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
		if err != nil {
			t.Fatalf("a surviving child of the change kept its drain: %v", err)
		}
		if err := finish(true); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("another owner is refused", func(t *testing.T) {
		dir := drainDir(t)
		startDrainChild(t, dir, false).kill(t)
		before, err := readMachineCustodyIndex(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = beginMachineCustodyDrain(dir, false, "did:aw:3ZzOtherOwnerOfThisMachine", authorizedDrain)
		if err == nil || !strings.Contains(err.Error(), "another machine owner") {
			t.Fatalf("another owner took over the drain: %v", err)
		}
		if after, err := readMachineCustodyIndex(dir); err != nil || after.Drain != before.Drain || after.DrainOwner != before.DrainOwner {
			t.Fatalf("a refused takeover changed the drain: %+v %v", after, err)
		}
		finish, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
		if err != nil {
			t.Fatalf("the refused owner's attempt kept the lease: %v", err)
		}
		if err := finish(true); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("an unrecorded owner is refused and named", func(t *testing.T) {
		dir := drainDir(t)
		startDrainChild(t, dir, false).kill(t)
		index, err := readMachineCustodyIndex(dir)
		if err != nil {
			t.Fatal(err)
		}
		index.DrainOwner = ""
		if err := writeMachineCustodyIndex(dir, index); err != nil {
			t.Fatal(err)
		}
		_, err = beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
		if err == nil || !strings.Contains(err.Error(), "no recorded owner") ||
			!strings.Contains(err.Error(), filepath.Join(dir, "machine-custody.json")) || strings.Contains(err.Error(), "by hand") {
			t.Fatalf("a drain without an owner was not refused by name: %v", err)
		}
	})

	t.Run("an unsafe lease file is refused", func(t *testing.T) {
		for name, plant := range map[string]func(string) error{
			"others can read it": func(path string) error { return os.WriteFile(path, nil, 0o644) },
			"a symlink": func(path string) error {
				return os.Symlink(filepath.Join(filepath.Dir(path), "elsewhere"), path)
			},
			"a directory": func(path string) error { return os.Mkdir(path, 0o700) },
			"a second link": func(path string) error {
				other := filepath.Join(filepath.Dir(path), "other")
				if err := os.WriteFile(other, nil, 0o600); err != nil {
					return err
				}
				return os.Link(other, path)
			},
		} {
			t.Run(name, func(t *testing.T) {
				dir := drainDir(t)
				if err := plant(filepath.Join(dir, machineCustodyDrainLeaseFile)); err != nil {
					t.Fatal(err)
				}
				_, err := beginMachineCustodyDrain(dir, true, drainOwnerFixture, authorizedDrain)
				if err == nil {
					t.Fatal("an unsafe drain lease was used")
				}
				if _, statErr := os.Lstat(filepath.Join(dir, "machine-custody.json")); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("a refused lease still recorded a drain: %v (%v)", statErr, err)
				}
			})
		}
	})
}

// A free lock proves the recording process gone only on the lease file it
// locked: a lease removed or replaced while its drain is recorded refuses
// the takeover and keeps admission fenced. The old lease stays open here, as
// it would in a recording process that is still alive: only then is its
// inode number certain not to be reused by the new file. Once nothing holds
// the old file, a new one may get its number, and a takeover then is safe:
// nothing holds the recorded lock.
func TestMachineCustodyDrainNeedsTheSameLease(t *testing.T) {
	for name, replace := range map[string]func(string) error{
		"removed": os.Remove,
		"replaced": func(path string) error {
			if err := os.Remove(path); err != nil {
				return err
			}
			return os.WriteFile(path, nil, 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := drainDir(t)
			startDrainChild(t, dir, false).kill(t)
			before, err := readMachineCustodyIndex(dir)
			if err != nil || before.DrainLease == "" {
				t.Fatalf("the drain does not record its lease: %+v %v", before, err)
			}
			held, err := os.Open(filepath.Join(dir, machineCustodyDrainLeaseFile))
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			if err := replace(filepath.Join(dir, machineCustodyDrainLeaseFile)); err != nil {
				t.Fatal(err)
			}
			_, err = beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
			if err == nil || !strings.Contains(err.Error(), "was replaced") ||
				!strings.Contains(err.Error(), filepath.Join(dir, "machine-custody.json")) || strings.Contains(err.Error(), "by hand") {
				t.Fatalf("a takeover crossed a lost lease: %v", err)
			}
			after, err := readMachineCustodyIndex(dir)
			if err != nil || after.Drain != before.Drain || after.DrainOwner != before.DrainOwner || after.DrainLease != before.DrainLease {
				t.Fatalf("a refused takeover changed the drain: %+v %v", after, err)
			}
			if _, err := readMachineCustodyAdmission(dir); err == nil {
				t.Fatal("admission crossed a drain whose lease was lost")
			}
		})
	}
}

// A lease this process creates is 0600 whatever the umask. The index and
// its lock exist already; only the lease is new.
func TestMachineCustodyDrainLeaseUnderAStrictUmask(t *testing.T) {
	dir := drainDir(t)
	finish, err := beginMachineCustodyDrain(dir, true, drainOwnerFixture, authorizedDrain)
	if err != nil {
		t.Fatal(err)
	}
	if err := finish(true); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, machineCustodyDrainLeaseFile)); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o277)
	finish, err = beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
	syscall.Umask(old)
	if err != nil {
		t.Fatalf("a strict umask refused the lease this process created: %v", err)
	}
	if err := finish(true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, machineCustodyDrainLeaseFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the created lease is not 0600: %v %v", info.Mode(), err)
	}
}

// The command's own hooks (wake_service.go) see a drain left by a killed
// change and end it once its process is gone. The service manager's part of
// the ordinary command is tested in internal/wakeservice, never against this
// machine's manager.
func TestTheCommandsHooksEndADrainLeftByAKilledChange(t *testing.T) {
	dir := drainDir(t)
	if recorded, err := machineCustodyDrainRecorded(dir); err != nil || recorded {
		t.Fatalf("a store with no index has a drain: %v %v", recorded, err)
	}
	startDrainChild(t, dir, false).kill(t)
	if recorded, err := machineCustodyDrainRecorded(dir); err != nil || !recorded {
		t.Fatalf("the killed change's drain is not seen: %v %v", recorded, err)
	}
	finish, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
	if err != nil {
		t.Fatal(err)
	}
	if err := finish(true); err != nil {
		t.Fatal(err)
	}
	if recorded, err := machineCustodyDrainRecorded(dir); err != nil || recorded {
		t.Fatalf("the drain is still recorded after its takeover completed: %v %v", recorded, err)
	}
	if _, err := readMachineCustodyAdmission(dir); err != nil {
		t.Fatalf("admission stayed fenced: %v", err)
	}
}

// The confirm step of a drain runs under its lease, before anything is
// written: it is told whether an earlier drain is recorded, and its refusal
// leaves the index exactly as it was and the lease free.
func TestMachineCustodyDrainConfirmsUnderItsLease(t *testing.T) {
	dir := drainDir(t)
	startDrainChild(t, dir, false).kill(t)
	before, err := os.ReadFile(filepath.Join(dir, "machine-custody.json"))
	if err != nil {
		t.Fatal(err)
	}
	refusal := errors.New("the job is still loaded")
	var told []bool
	_, err = beginConfirmedMachineCustodyDrain(dir, false, false, drainOwnerFixture, authorizedDrain, func(retained bool) error {
		told = append(told, retained)
		if _, err := takeMachineCustodyLease(dir); !errors.Is(err, errMachineCustodyDrainHeld) {
			t.Errorf("confirm ran without the drain's lease held: %v", err)
		}
		return refusal
	})
	if !errors.Is(err, refusal) || len(told) != 1 || !told[0] {
		t.Fatalf("confirm on a retained drain: told=%v err=%v", told, err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "machine-custody.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("a refused confirm changed the index:\n%s\n%s", before, after)
	}

	finish, err := beginConfirmedMachineCustodyDrain(dir, false, false, drainOwnerFixture, authorizedDrain, func(retained bool) error {
		told = append(told, retained)
		return nil
	})
	if err != nil {
		t.Fatalf("the lease was not released after the refused confirm: %v", err)
	}
	if err := finish(true); err != nil {
		t.Fatal(err)
	}
	if _, err := beginConfirmedMachineCustodyDrain(dir, false, false, drainOwnerFixture, authorizedDrain, func(retained bool) error {
		told = append(told, retained)
		return refusal
	}); !errors.Is(err, refusal) || len(told) != 3 || told[1] != true || told[2] != false {
		t.Fatalf("confirm was not told what is recorded: %v %v", told, err)
	}
	if recorded, err := machineCustodyDrainRecorded(dir); err != nil || recorded {
		t.Fatalf("a refused confirm with no drain recorded left one: %v %v", recorded, err)
	}
}
