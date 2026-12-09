package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A command's check that its person is current uses the status its selected
// custody read when it opened, and no other reader: it needs no further read
// while that answer is fresh, and refuses when it is not and that reader
// cannot read again.
func TestPersonCheckSharesTheSelectedCustodysStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection := signInHostedFounder(t, ctx, w)
	custody, err := openPersonCustody(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), resolver)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.close()
	selected, err := loadHumanParent(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	status := custody.selected.Status
	status.Authority = func(context.Context, string) (awid.DomainAuthority, error) {
		return awid.DomainAuthority{}, errors.New("this reader cannot read again")
	}
	check := func() error {
		return custody.checkCurrent(ctx, resolver, selection.Domain, selection.Registry, selected)
	}
	if err := check(); err != nil {
		t.Fatalf("the custody's fresh answer was read again: %v", err)
	}
	status.Now = func() int64 { return time.Now().Unix() + 62 }
	if err := check(); err == nil {
		t.Fatal("the check passed on another reader's answer, or on one past 60 seconds")
	}
}
