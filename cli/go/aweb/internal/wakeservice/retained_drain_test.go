//go:build darwin || linux

package wakeservice

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
)

// drainCalls stands in for the machine custody drain. underLease runs where
// the real drain holds its lease, before confirm: it is how a test changes the
// world between Remove's first look and the takeover.
type drainCalls struct {
	recorded   bool
	underLease func(d *drainCalls)
	began      []bool
	kept       []bool
	completed  []bool
}

func (d *drainCalls) service() Service {
	return Service{
		CustodyDrainRecorded: func(context.Context) (bool, error) { return d.recorded, nil },
		CustodyDrain: func(_ context.Context, initialize, keepRuns bool, confirm func(bool) error) (func(bool) error, error) {
			if d.underLease != nil {
				d.underLease(d)
			}
			if confirm != nil {
				if err := confirm(d.recorded); err != nil {
					return nil, err
				}
			}
			d.began = append(d.began, initialize)
			d.kept = append(d.kept, keepRuns)
			return func(completed bool) error {
				d.completed = append(d.completed, completed)
				return nil
			}, nil
		},
	}
}

// An install with nothing left to change still ends a drain that an
// interrupted install left recorded, through the ordinary command.
func TestInstallWithNothingToChangeEndsARetainedDrain(t *testing.T) {
	ctx := context.Background()
	unit := "unit text\n" + custodyMarker + "\n"
	same := func() int { return 41 }

	retained := &drainCalls{recorded: true}
	if err := retained.service().endRetainedDrain(ctx, unit, 41, same); err != nil {
		t.Fatal(err)
	}
	if len(retained.began) != 1 || retained.began[0] || !retained.kept[0] || len(retained.completed) != 1 || !retained.completed[0] {
		t.Fatalf("a retained drain under a healthy custody unit was not taken over and completed: %+v", retained)
	}

	none := &drainCalls{}
	if err := none.service().endRetainedDrain(ctx, unit, 41, same); err != nil || len(none.began) != 0 {
		t.Fatalf("a healthy unit with no drain recorded was changed: %+v %v", none, err)
	}

	plain := &drainCalls{recorded: true}
	if err := plain.service().endRetainedDrain(ctx, "unit text\n", 41, same); err != nil || len(plain.began) != 0 {
		t.Fatalf("a unit without custody took over a drain: %+v %v", plain, err)
	}

	moved := &drainCalls{recorded: true}
	err := moved.service().endRetainedDrain(ctx, unit, 41, func() int { return 42 })
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != CodeManager || len(moved.completed) != 1 || moved.completed[0] {
		t.Fatalf("a unit process that changed during the takeover completed the drain: %+v %v", moved, err)
	}
}

// A remove with no unit file ends a recorded drain only on the manager's
// definitive answer that it has no job; a job still loaded, or no answer,
// keeps the drain and takes no lease.
func TestRemoveWithNoUnitEndsARetainedDrainOnlyWhenTheJobIsGone(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	take := func(d *drainCalls, absent func(context.Context) (bool, error)) Service {
		service := d.service()
		service.Host = Host{GOOS: runtime.GOOS, UID: os.Getuid(), Home: t.TempDir()}
		service.managerJobAbsent = absent
		if err := service.supported(); err != nil {
			t.Skipf("no service manager command here: %v", err)
		}
		return service
	}
	gone := func(context.Context) (bool, error) { return true, nil }

	retained := &drainCalls{recorded: true}
	if removed, err := take(retained, gone).Remove(context.Background()); err != nil || removed {
		t.Fatalf("remove with no unit: removed=%v err=%v", removed, err)
	}
	if len(retained.began) != 1 || retained.began[0] || len(retained.completed) != 1 || !retained.completed[0] {
		t.Fatalf("a retained drain with the job gone was not taken over and completed: %+v", retained)
	}

	for name, absent := range map[string]func(context.Context) (bool, error){
		"the job is still loaded": func(context.Context) (bool, error) { return false, nil },
		"the manager does not answer": func(context.Context) (bool, error) {
			return false, errors.New("launchctl print: exit status 5")
		},
	} {
		kept := &drainCalls{recorded: true}
		_, err := take(kept, absent).Remove(context.Background())
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != CodeManager || len(kept.began) != 0 {
			t.Fatalf("%s: the drain was settled without the manager's answer: %+v %v", name, kept, err)
		}
	}

	// The answer is the one under the lease. An install that creates the
	// unit and starts its job after Remove's first look must not be settled
	// as gone; nor may a drain that ended meanwhile be settled again.
	loaded := false
	raced := &drainCalls{recorded: true, underLease: func(*drainCalls) { loaded = true }}
	_, err := take(raced, func(context.Context) (bool, error) { return !loaded, nil }).Remove(context.Background())
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != CodeManager || len(raced.began) != 0 || len(raced.completed) != 0 {
		t.Fatalf("a job started before the takeover was settled as gone: %+v %v", raced, err)
	}
	ended := &drainCalls{recorded: true, underLease: func(d *drainCalls) { d.recorded = false }}
	if removed, err := take(ended, gone).Remove(context.Background()); err != nil || removed || len(ended.began) != 0 {
		t.Fatalf("a drain no longer recorded under the lease was settled: %v %v %+v", removed, err, ended)
	}

	none := &drainCalls{}
	asked := false
	service := take(none, func(context.Context) (bool, error) { asked = true; return true, nil })
	if removed, err := service.Remove(context.Background()); err != nil || removed || len(none.began) != 0 || asked {
		t.Fatalf("remove with no unit and no drain changed or asked something: %v %v %+v %v", removed, err, none, asked)
	}
}

// systemd's not-found alone is not absence: a unit deleted and reloaded while
// it runs is not-found and still active.
func TestSystemdJobAbsentNeedsNotFoundAndInactive(t *testing.T) {
	for out, want := range map[string]bool{
		"LoadState=not-found\nActiveState=inactive\n":     true,
		"ActiveState=inactive\nLoadState=not-found\n":     true,
		"LoadState=not-found\nActiveState=active\n":       false,
		"LoadState=not-found\nActiveState=failed\n":       false,
		"LoadState=not-found\nActiveState=deactivating\n": false,
		"LoadState=not-found\nActiveState=activating\n":   false,
		"LoadState=loaded\nActiveState=inactive\n":        false,
		"LoadState=loaded\nActiveState=active\n":          false,
	} {
		got, err := systemdJobAbsent(out)
		if err != nil || got != want {
			t.Errorf("%q: absent=%v err=%v, want %v", out, got, err, want)
		}
	}
	for _, out := range []string{"", "LoadState=not-found\n", "ActiveState=inactive\n", "not-found\ninactive\n",
		"LoadState=not-found\nActiveState=inactive\nActiveState=active\n"} {
		if got, err := systemdJobAbsent(out); err == nil || got {
			t.Errorf("%q: an incomplete or ambiguous answer was read as absence: %v %v", out, got, err)
		}
	}
}
