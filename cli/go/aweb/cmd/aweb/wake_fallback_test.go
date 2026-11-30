package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/wake"
)

func TestWakeMutationFallbackRequiresAndHoldsDaemonLock(t *testing.T) {
	for _, state := range []string{"absent", "held", "unreadable-lock"} {
		t.Run(state, func(t *testing.T) {
			store, err := wake.NewStore(filepath.Join(t.TempDir(), "wake"))
			if err != nil {
				t.Fatal(err)
			}
			switch state {
			case "held":
				lock, err := wake.AcquireLock(store.LockPath())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := lock.Release(); err != nil {
						t.Error(err)
					}
				})
			case "unreadable-lock":
				if err := os.Mkdir(store.LockPath(), 0700); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			_, err = wakeCallOrFallback(store, wake.ControlRequest{Op: wake.OpPause, Home: "/instance"}, func() error {
				calls++
				lock, err := wake.AcquireLock(store.LockPath())
				if err == nil {
					if err := lock.Release(); err != nil {
						return err
					}
					t.Error("daemon can start during fallback write")
					return nil
				}
				var running *wake.ErrDaemonAlreadyRunning
				if !errors.As(err, &running) {
					return err
				}
				return nil
			})
			if state == "absent" {
				if err != nil || calls != 1 {
					t.Fatalf("absent daemon fallback: calls=%d err=%v", calls, err)
				}
			} else if err == nil || calls != 0 {
				t.Fatalf("%s daemon: fallback calls=%d err=%v", state, calls, err)
			}
		})
	}
}

// The fence checks the socket before the store opens, so its path must be the
// one the broker's store uses, nominal and shortened.
func TestWakeSocketPathIsTheBrokers(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{
		filepath.Join(root, "wake"),
		filepath.Join(root, strings.Repeat("s", 60), strings.Repeat("t", 60), "wake"),
	} {
		store, err := wake.NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := wakeSocketPath(dir), store.SocketPath(); got != want {
			t.Fatalf("socket for %s: %s, broker uses %s", dir, got, want)
		}
	}
}
