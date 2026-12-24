package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The wake service keeps its machine's statement at once, reads it again when
// the kept one has less than machineStatementRefresh left on the wall clock,
// as after a computer slept past its refresh, and retries a failed read at the
// next tick, not after a refresh period (aweb-adyx.43.3.1).
func TestTheKeeperRenewsTheMachineStatementOnTheWallClock(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, standinghome.InstalledChainFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	previousHome, previousKeep := machineStatementHome, keepMachineStatementNow
	refresh, tick, idle := machineStatementRefresh, machineStatementTick, machineStatementIdle
	t.Cleanup(func() {
		machineStatementHome, keepMachineStatementNow = previousHome, previousKeep
		machineStatementRefresh, machineStatementTick, machineStatementIdle = refresh, tick, idle
	})
	machineStatementHome = func() (string, error) { return root, nil }
	machineStatementRefresh, machineStatementTick, machineStatementIdle = time.Hour, 20*time.Millisecond, time.Hour

	var mu sync.Mutex
	var calls []time.Time
	keepMachineStatementNow = func(context.Context, string, awid.TXTResolver) (time.Time, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, time.Now())
		switch len(calls) {
		case 1:
			// Kept, with the refresh due 200ms from now.
			return time.Now().Add(machineStatementRefresh + 200*time.Millisecond), nil
		case 2:
			return time.Time{}, errors.New("the registry did not answer")
		default:
			// Kept, with the refresh an hour away.
			return time.Now().Add(2 * machineStatementRefresh), nil
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		runMachineStatementKeeper(ctx, nil, func(string, ...any) {})
	}()
	time.Sleep(2 * time.Second)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 3 {
		t.Fatalf("the keeper read the statement %d times in two seconds, want 3: kept, renewed when due, retried at the next tick", len(calls))
	}
	if first := calls[0].Sub(start); first > 500*time.Millisecond {
		t.Fatalf("the first read came after %s, want at once", first)
	}
	if due := calls[1].Sub(calls[0]); due < 150*time.Millisecond || due > time.Second {
		t.Fatalf("the renewal came %s after the keep, want when the refresh was due (200ms)", due)
	}
	if retry := calls[2].Sub(calls[1]); retry > 500*time.Millisecond {
		t.Fatalf("the failed read was retried after %s, want at the next tick", retry)
	}
}
