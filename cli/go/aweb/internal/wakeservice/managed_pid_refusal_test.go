//go:build darwin || linux

package wakeservice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The manager proof refuses, before the companion touches its inherited
// descriptor, whenever it cannot establish that the process is the loaded
// custody unit of this user's installed service.
func TestManagedCustodyRefusesWithoutManagerProof(t *testing.T) {
	ctx := context.Background()
	const executable = "/approved package/aweb"
	newService := func(t *testing.T) Service {
		t.Helper()
		t.Setenv("XDG_CONFIG_HOME", "")
		home := t.TempDir()
		return Service{Host: Host{GOOS: runtime.GOOS, UID: os.Getuid(), User: "tester", Home: home}}
	}
	writeUnit := func(t *testing.T, s Service, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(s.UnitPath()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.UnitPath(), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(s.UnitPath(), mode); err != nil {
			t.Fatal(err)
		}
	}
	code := func(err error) string {
		var e *Error
		if errors.As(err, &e) {
			return e.Code
		}
		return ""
	}

	t.Run("no process or a relative program", func(t *testing.T) {
		s := newService(t)
		for _, c := range []struct {
			pid  int
			exec string
		}{{0, executable}, {912, "aweb"}, {912, "/approved package/../aweb"}} {
			if err := s.VerifyManagedPID(ctx, c.pid, c.exec); code(err) != CodeUnsupervised {
				t.Fatalf("pid %d program %q: got %v", c.pid, c.exec, err)
			}
		}
	})
	t.Run("no installed unit", func(t *testing.T) {
		s := newService(t)
		if err := s.VerifyManagedPID(ctx, 912, executable); err == nil {
			t.Fatal("a missing unit was accepted")
		}
	})
	t.Run("a unit others can write", func(t *testing.T) {
		s := newService(t)
		writeUnit(t, s, markerLine+" "+custodyMarker+"\n", 0o666)
		if err := s.VerifyManagedPID(ctx, 912, executable); err == nil {
			t.Fatal("a group or world writable unit was accepted")
		}
	})
	t.Run("a unit aweb did not write", func(t *testing.T) {
		s := newService(t)
		writeUnit(t, s, custodyMarker+"\n", 0o644)
		if err := s.VerifyManagedPID(ctx, 912, executable); code(err) != CodeConflict {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("an installed unit without custody", func(t *testing.T) {
		s := newService(t)
		writeUnit(t, s, markerLine+"\n", 0o644)
		// Refused on the unit itself, before the manager is asked.
		err := s.VerifyManagedPID(ctx, 912, executable)
		if code(err) != CodeUnsupervised || !strings.Contains(err.Error(), "custody-enabled") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the manager does not hold this unit", func(t *testing.T) {
		// The real manager is asked, read only. It either fails the query
		// (no such job, no user bus) or answers for another unit path than
		// this temporary home's: both refuse.
		s := newService(t)
		writeUnit(t, s, markerLine+" "+custodyMarker+"\n", 0o644)
		err := s.VerifyManagedPID(ctx, os.Getpid(), executable)
		if c := code(err); c != CodeManager && c != CodeUnsupervised {
			t.Fatalf("got %v", err)
		}
	})
}

func TestManagedCustodyManagerPathOwnership(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "tool")
	if err := os.WriteFile(file, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkManagerPath(file, os.Getuid(), 0); err != nil {
		t.Fatalf("own safe file refused: %v", err)
	}
	if os.Getuid() != 0 {
		if err := checkManagerPath(file, 0, 0); err == nil {
			t.Fatal("a tool not owned by root was accepted as the manager")
		}
	}
	if err := os.Chmod(file, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := checkManagerPath(file, os.Getuid(), 0); err == nil {
		t.Fatal("a group writable tool was accepted")
	}
	if err := checkManagerPath(dir, os.Getuid(), 0); err == nil {
		t.Fatal("a directory was accepted where a file is required")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := checkManagerPath(link, os.Getuid(), 0); err == nil {
		t.Fatal("a symlink was accepted as the manager")
	}
}
