//go:build !windows

package wake

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/wake/session"
)

// DeregisterManaged asks for a child deadline only after it removes the
// receiver and deletes the registration. Cancel at that boundary.
type cancelAtJoin struct {
	context.Context
	cancel context.CancelFunc
}

func (c cancelAtJoin) Deadline() (time.Time, bool) {
	c.cancel()
	return c.Context.Deadline()
}

func TestManagedStopMissingRowAfterUnconfirmedJoin(t *testing.T) {
	store := standingTempStore(t)
	home := tempHome(t, "managed")
	identity := standingIdentityHome(t, home)
	worker := writeFakeNode(t, "#!/bin/sh\nprintf '{\"type\":\"status\",\"ready\":true}\\n'\nwhile IFS= read -r line; do :; done\n")
	config := Config{Store: store, Framework: worker, Session: session.NewFake(session.Inspection{}),
		ChannelCore: NewChannelCoreRunner(store), PinStorePath: testPinStore(t)}
	first, stopFirst := liveBroker(t, config)
	reg := Registration{Home: home, IdentityHome: identity, Delivery: DeliverySession}
	if err := first.Register(reg); err != nil {
		t.Fatal(err)
	}
	var old ManagedReceiver
	waitForInstance(t, first, home, func(s InstanceStatus) bool {
		if s.ManagedReceiver == nil || !s.ChannelCore.Running {
			return false
		}
		old = *s.ManagedReceiver
		return true
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	receipt, err := first.DeregisterManaged(cancelAtJoin{Context: ctx, cancel: cancel}, old)
	if receipt != nil || err == nil || !strings.Contains(err.Error(), "E_WAKE_STOP_INCOMPLETE") {
		t.Fatalf("join cancellation yielded receipt=%v, error=%v", receipt, err)
	}
	if _, found, err := store.LoadRegistration(home); err != nil || found {
		t.Fatalf("expected the row to be gone after the unconfirmed join: found=%t err=%v", found, err)
	}
	if _, found := first.instanceRunner(home); found {
		t.Fatal("first receiver survived the deletion boundary")
	}
	stopFirst()
	reopenedStore, err := NewStore(filepath.Clean(store.Dir()))
	if err != nil {
		t.Fatal(err)
	}
	config.Store = reopenedStore
	next, _ := liveBroker(t, config)
	next.Reconcile()
	if _, found := next.instanceRunner(home); found {
		t.Fatal("a restart recovered a runner from the absent row")
	}
	if receipt, err := next.DeregisterManaged(context.Background(), old); receipt != nil ||
		err == nil || !strings.Contains(err.Error(), "E_WAKE_NO_MANAGED_WORKER") {
		t.Fatalf("restart manufactured a stop receipt: receipt=%v error=%v", receipt, err)
	}
	if err := next.Register(reg); err != nil {
		t.Fatal(err)
	}
	var current ManagedReceiver
	waitForInstance(t, next, home, func(s InstanceStatus) bool {
		if s.ManagedReceiver == nil || !s.ChannelCore.Running {
			return false
		}
		current = *s.ManagedReceiver
		return true
	})
	if current.Registration.Home != old.Registration.Home || current.OwnerID == old.OwnerID {
		t.Fatal("the next receiver did not own the exact reused home under a new owner")
	}
	if receipt, err := next.DeregisterManaged(context.Background(), old); receipt != nil ||
		err == nil || !strings.Contains(err.Error(), "E_WAKE_RECEIVER_MISMATCH") {
		t.Fatalf("old receiver stopped the reused home: receipt=%v error=%v", receipt, err)
	}
	if receipt, err := next.DeregisterManaged(context.Background(), current); err != nil ||
		receipt == nil || !receipt.ManagedJoined {
		t.Fatalf("current receiver's exact join failed: receipt=%v error=%v", receipt, err)
	}
}
