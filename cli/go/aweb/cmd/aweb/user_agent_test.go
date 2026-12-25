//go:build unix

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Every request says which client and version sent it, so a service can tell
// which versions are in use: a command as aweb, and the wake service as
// itself. (The channel: TestChannelStdioRequestsCarryTheirMemberStanding. The
// wake service's worker: TestBundledHoldsInvalidSenderUntilVerified.)
func TestRequestsNameTheClientAndItsVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newWakeWorld(t)
	service := newRecordingService(t)
	seat := w.boundSeat("seat", service.URL, service.URL)
	w.run("", "mail", "inbox", "--identity-home", seat)
	service.wantSentAs(t, userAgent("aweb"))

	// The broker opens the seat's stream as itself, with its stamped version.
	service = newRecordingService(t)
	seat = w.boundSeat("woken", service.URL, service.URL)
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, w.instance, filepath.Join(w.instance, "typed")))
	if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	broker := startWakeRun(t, ctx, bin, w.instance, []string{"HOME=" + w.home, "PATH=" + os.Getenv("PATH")}, "--framework-node", framework.Node)
	until(t, "the broker asks the seat's service", func() bool { return len(service.seen()) > 0 })
	broker.stop(t)
	stamped := version
	version = "0.1.0"
	t.Cleanup(func() { version = stamped })
	service.wantSentAs(t, userAgent("aweb-wake"))
}
