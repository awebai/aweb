//go:build darwin || linux

package wakeservice

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
)

type drainCalls struct {
	recorded  bool
	began     []bool
	completed []bool
}

func (d *drainCalls) service() Service {
	return Service{
		CustodyDrainRecorded: func(context.Context) (bool, error) { return d.recorded, nil },
		CustodyDrain: func(_ context.Context, initialize bool) (func(bool) error, error) {
			d.began = append(d.began, initialize)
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
	if len(retained.began) != 1 || retained.began[0] || len(retained.completed) != 1 || !retained.completed[0] {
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

// A remove with no unit left still ends a drain that an interrupted remove
// left recorded.
func TestRemoveWithNoUnitEndsARetainedDrain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	retained := &drainCalls{recorded: true}
	service := retained.service()
	service.Host = Host{GOOS: runtime.GOOS, UID: os.Getuid(), Home: home}
	if err := service.supported(); err != nil {
		t.Skipf("no service manager command here: %v", err)
	}
	removed, err := service.Remove(context.Background())
	if err != nil || removed {
		t.Fatalf("remove with no unit: removed=%v err=%v", removed, err)
	}
	if len(retained.began) != 1 || retained.began[0] || len(retained.completed) != 1 || !retained.completed[0] {
		t.Fatalf("a retained drain with no unit left was not taken over and completed: %+v", retained)
	}
	none := &drainCalls{}
	service = none.service()
	service.Host = Host{GOOS: runtime.GOOS, UID: os.Getuid(), Home: home}
	if removed, err := service.Remove(context.Background()); err != nil || removed || len(none.began) != 0 {
		t.Fatalf("remove with no unit and no drain changed something: %v %v %+v", removed, err, none)
	}
}
