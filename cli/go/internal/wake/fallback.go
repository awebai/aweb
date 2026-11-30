package wake

import (
	"errors"
	"fmt"
	"time"
)

// RestartWait outlasts a broker restart: the daemon holds its lock with the
// socket closed while its channel-core children stop (up to their 5 s grace
// plus 2 s of output), and from taking the lock until it listens.
const (
	RestartWait = 15 * time.Second
	restartPoll = 50 * time.Millisecond
)

// CallOrFallback writes state files only while holding the daemon lock.
// A missing socket can mean startup or failure of a live daemon, so only the
// lock permits mutation fallback (docs/terminal-wake-broker.md, Local state).
// A restart is waited out: while the lock is held and nothing answers, the
// request is retried until the daemon answers or the lock frees. Every request
// sent here is idempotent, so retrying an exchange that broke is safe.
// restartCommand is the caller's command that starts the broker, named in
// the error for a wedged daemon.
func CallOrFallback(store *Store, req ControlRequest, restartCommand string, fallback func() error) (ControlResponse, error) {
	deadline := time.Now().Add(RestartWait)
	for {
		resp, err := Call(store.SocketPath(), req)
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, ErrDaemonDown) {
			err = WithDaemonStopped(store, fallback)
			if err == nil {
				return ControlResponse{OK: true}, nil
			}
			if !errors.Is(err, ErrDaemonOwnsState) {
				return ControlResponse{}, err
			}
		} else if !errors.Is(err, ErrControlTransport) {
			return resp, err
		}
		if !time.Now().Before(deadline) {
			return ControlResponse{}, daemonUnresponsive(store, restartCommand, err)
		}
		time.Sleep(restartPoll)
	}
}

// daemonUnresponsive names the daemon that held its lock through the whole
// restart wait without answering: it is wedged, not restarting.
func daemonUnresponsive(store *Store, restartCommand string, last error) error {
	var owner string
	switch pid, alive, err := LockOwner(store.LockPath()); {
	case err != nil:
		owner = fmt.Sprintf("a wake broker (pid unreadable: %v)", err)
	case alive && pid > 0:
		owner = fmt.Sprintf("the wake broker (pid %d)", pid)
	default:
		owner = "a wake broker (pid not recorded)"
	}
	return fmt.Errorf("wake: %s holds its state but has not answered for %s; stop it and restart the broker with %s, then retry: %w",
		owner, RestartWait, restartCommand, last)
}
