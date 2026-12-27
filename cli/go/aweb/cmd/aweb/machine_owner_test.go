package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The background service is changed for the person who added the computer,
// whoever is selected on it (aweb-aeld.158): the first computer that had two
// people kept its old service at an update. Only that person, selected, ends
// what the service holds. No answer of the registry decides nothing; a
// computer whose ID has ended lets the service change, for nobody's runs.
func TestTheServiceIsChangedForWhoAddedTheComputer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	founder, _ := selectedFounder(t, w)
	if _, err := installedMachineOwner(ctx, resolver); refusalCode(err) != "machine_not_added" {
		t.Fatalf("the owner of a computer that nobody added: %v", err)
	}
	p := noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{})
	p.Terminal = func() error { return nil }
	p.Confirm = func(string) (bool, error) { return true, nil }
	if added, err := executeMachineAdd(ctx, p, founder.Registry, resolver); err != nil || added.Status != "added" {
		t.Fatalf("add: %+v, %v", added, err)
	}

	other := signInHostedAs(t, ctx, w, "alice@example.test")
	owner, err := installedMachineOwner(ctx, resolver)
	if err != nil || owner.ID != founder.ID || !awid.SameRegistryOrigin(owner.Registry, founder.Registry) || owner.ended {
		t.Fatalf("the owner with %s selected: %+v, %v", other.ID, owner, err)
	}
	// Who is not selected is read as the owner of permanent agents too.
	if _, err := openOwnerStanding(ctx, owner.Selection, resolver); err != nil {
		t.Fatalf("the owner's standing with another person selected: %v", err)
	}
	ran := false
	if err := owner.whileStanding(func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("an effect for the owner: %v, %v", ran, err)
	}
	// Nobody replaces or clears the computer while an effect for its owner runs.
	if err := owner.whileStanding(func() error {
		root, err := machineHomePath()
		if err != nil {
			return err
		}
		if err := clearMachineHome(root, func() error { return nil }); !errors.Is(err, awconfig.ErrLockUnavailable) {
			t.Errorf("cleared under an effect: %v", err)
		}
		return owner.standing()
	}); err != nil {
		t.Fatalf("an effect while another clears the computer: %v", err)
	}
	if now, err := personlocal.Selected(); err != nil || now != other {
		t.Fatalf("the selection was changed to %+v, %v", now, err)
	}

	late, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	if _, err := installedMachineOwner(late, resolver); err == nil || !strings.HasPrefix(err.Error(), ownerUnread) {
		t.Fatalf("the owner with no answer of the registry: %v", err)
	}

	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(resolver, identity.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	head, err := checked.Leaf().CertificateID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, identity.RegistryURL, checked.Leaf().Domain(), checked.Leaf().ID(), awid.KeySigner(key), &head, nil); err != nil {
		t.Fatal(err)
	}
	if owner, err := installedMachineOwner(ctx, resolver); err != nil || owner.ID != founder.ID || !owner.ended {
		t.Fatalf("the owner of a computer whose ID has ended: %+v, %v", owner, err)
	}

	// Added again, it has another certificate: what was begun for the last
	// one goes no further.
	if err := clearMachineHome(root, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := personlocal.Choose(founder); err != nil {
		t.Fatal(err)
	}
	if added, err := executeMachineAdd(ctx, p, founder.Registry, resolver); err != nil || added.Status != "added" {
		t.Fatalf("add again: %+v, %v", added, err)
	}
	if err := clearMachineHome(root, owner.standing); !errors.Is(err, errAddedMeanwhile) {
		t.Fatalf("a yes to the last computer cleared the new one: %v", err)
	}
	if now, err := readMachineOwner(root); err != nil || now.computer == owner.computer {
		t.Fatalf("the new computer after it: %+v, %v", now, err)
	}
	if err := owner.whileStanding(func() error { t.Error("an effect for the last add"); return nil }); err == nil {
		t.Fatal("the last add still stands")
	}
}
