package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A set-aside key is restored only as the key the registry was read with:
// when another command replaces the set-aside file during that read, the
// create refuses, restores nothing, and leaves the replacement set aside.
func TestIDTeamCreateRestoresOnlyTheKeyItConfirmed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	home := resolvedHome(t, world.home)
	confirmed := newKey(t)
	world.teamAtRegistry(t, ctx, "crew", confirmed)
	if err := standinghome.CreateTeamKey(world.home, world.domain, "crew", confirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := standinghome.SetAsideUnconfirmedTeamKey(world.home, world.domain, "crew", confirmed.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	replacement := newKey(t)
	afterUnconfirmedTeamKeyRead = func() error {
		return withHomeLock(home, func() error {
			_, aside, err := standinghome.LoadUnconfirmedTeamKey(world.home, world.domain, "crew")
			if err != nil {
				return err
			}
			if err := os.Remove(aside); err != nil {
				return err
			}
			if err := standinghome.CreateTeamKey(world.home, world.domain, "crew", replacement); err != nil {
				return err
			}
			_, err = standinghome.SetAsideUnconfirmedTeamKey(world.home, world.domain, "crew", replacement.Public().(ed25519.PublicKey))
			return err
		})
	}
	defer func() { afterUnconfirmedTeamKeyRead = nil }()

	if _, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver()); err == nil {
		t.Fatal("the create restored a key it did not confirm")
	}
	if exists, err := standinghome.TeamKeyExists(world.home, world.domain, "crew"); !errors.Is(err, standinghome.ErrTeamKeyUnconfirmed) || exists {
		t.Fatalf("team key state %v, %v; want the replacement still set aside", exists, err)
	}
	if got, _, err := standinghome.LoadUnconfirmedTeamKey(world.home, world.domain, "crew"); err != nil || !got.Equal(replacement) {
		t.Fatalf("the replacement is no longer set aside: %v", err)
	}
}
