//go:build darwin || linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// Each state of the background service has its own sentence and next act, and
// none shows a path or a system call.
func TestAPermanentAgentsServiceIsSaidInAPersonsWords(t *testing.T) {
	raw := errors.New("lstat /home/ana/.config/systemd/user/ai.aweb.standing-wake.service: no such file or directory")
	for _, c := range []struct {
		name   string
		status wakeservice.Status
		unread error
		verify error
		says   string
	}{
		{"it can't be told", wakeservice.Status{}, raw, nil, "can't tell whether"},
		{"not installed", wakeservice.Status{}, nil, raw, "Run aweb machine add"},
		{"installed and stopped", wakeservice.Status{Installed: true}, nil, raw, "isn't running, and a permanent agent needs it. Run aweb wake service install"},
		{"another aweb's", wakeservice.Status{Installed: true, PID: 7}, nil, raw, "isn't the one of this aweb"},
	} {
		err := serviceForPermanentAgents(c.status, c.unread, func(int) error { return c.verify })
		if refusalCode(err) != "background_service_unavailable" || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "lstat") || strings.Contains(err.Error(), "standing-wake") {
			t.Errorf("%s: %v", c.name, err)
		}
		if strings.Contains(err.Error(), "set up") {
			t.Errorf("%s says that the computer isn't set up: %v", c.name, err)
		}
	}
	runs := func(pid int) error {
		if pid != 7 {
			return raw
		}
		return nil
	}
	for name, status := range map[string]wakeservice.Status{
		"a service that runs": {Installed: true, PID: 7},
		// As after su or sudo on Linux: systemd isn't found from that shell.
		"one whose manager gives this shell no PID": {Installed: true, Broker: wakeservice.Daemon{Running: true, PID: 7}},
	} {
		if err := serviceForPermanentAgents(status, nil, runs); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
