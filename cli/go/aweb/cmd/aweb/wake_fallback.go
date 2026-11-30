package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/internal/custodypath"
	"github.com/awebai/aw/aweb/internal/wake"
)

// wakeRestartWait outlasts a broker restart: the daemon holds its lock with
// the socket closed while its channel-core children stop (up to their 5 s
// grace plus 2 s of output), and from taking the lock until it listens.
const (
	wakeRestartWait = 15 * time.Second
	wakeRestartPoll = 50 * time.Millisecond
	// wakeMaxSocketPath is the broker's unix socket path limit, beyond which
	// it shortens the control socket's path.
	wakeMaxSocketPath = 100
)

// wakeSocketPath is the control socket the broker uses for a store rooted at
// dir: under the store, or shortened into the user's runtime directory when
// that path is over the unix socket limit. It is computed before the store
// is opened, so the fence can check it before anything is written.
func wakeSocketPath(dir string) string {
	return custodypath.Shorten(filepath.Join(dir, "control.sock"), wakeMaxSocketPath)
}

// wakeCallOrFallback writes state files only while holding the daemon lock.
// A missing socket can mean startup or failure of a live daemon, so only the
// lock permits mutation fallback. A restart is waited out: while the lock is
// held and nothing answers, the request is retried until the daemon answers
// or the lock frees. Every request sent here is idempotent, so retrying an
// exchange that broke is safe.
func wakeCallOrFallback(store *wake.Store, req wake.ControlRequest, fallback func() error) (wake.ControlResponse, error) {
	deadline := time.Now().Add(wakeRestartWait)
	for {
		resp, err := wake.Call(store.SocketPath(), req)
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, wake.ErrDaemonDown) {
			err = wake.WithDaemonStopped(store, fallback)
			if err == nil {
				return wake.ControlResponse{OK: true}, nil
			}
			if !errors.Is(err, wake.ErrDaemonOwnsState) {
				return wake.ControlResponse{}, err
			}
		} else if !errors.Is(err, wake.ErrControlTransport) {
			return resp, err
		}
		if !time.Now().Before(deadline) {
			return wake.ControlResponse{}, wakeDaemonUnresponsive(store, err)
		}
		time.Sleep(wakeRestartPoll)
	}
}

// wakeDaemonUnresponsive names the daemon that held its lock through the
// whole restart wait without answering: it is wedged, not restarting.
func wakeDaemonUnresponsive(store *wake.Store, last error) error {
	var owner string
	switch pid, alive, err := wake.LockOwner(store.LockPath()); {
	case err != nil:
		owner = fmt.Sprintf("a wake broker (pid unreadable: %v)", err)
	case alive && pid > 0:
		owner = fmt.Sprintf("the wake broker (pid %d)", pid)
	default:
		owner = "a wake broker (pid not recorded)"
	}
	return fmt.Errorf("wake: %s holds its state but has not answered for %s; stop it and restart the broker with %s, then retry: %w",
		owner, wakeRestartWait, wakeRestartCommand, last)
}
