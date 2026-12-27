package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The way out of the stop Juan hit (aweb-adyx.11.20, Fable 657ab676): the
// person at this machine removes it, though another sign-in added it. The
// remove says first what stops, the other person's agents included, and asks
// at the terminal; nobody at the terminal, or a no, changes nothing. A yes
// revokes the machine's ID with the machine's own key and clears its home,
// and the machine is then added afresh for the person in use.
func TestAMachineAnotherSignInAddedIsRemovedAndAddedAfresh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	aliceAdds := noKeychain(t, alice.ID, alice.Domain, &bytes.Buffer{})
	aliceAdds.Address, aliceAdds.Terminal = alice.Address, func() error { return nil }
	aliceAdds.Confirm = func(string) (bool, error) { return true, nil }
	added, err := executeMachineAdd(ctx, aliceAdds, alice.Registry, resolver)
	if err != nil || added.Status != "added" {
		t.Fatalf("alice adds the machine: %+v, %v", added, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	// A copy of the old machine, to ask the registry about it afterwards.
	old := filepath.Join(canonicalDir(t), "old-machine")
	if err := os.CopyFS(old, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	bob := signInHostedAs(t, ctx, w, "bob@example.test")

	var asked []string
	remover := func(terminal error, answer bool) machineRemover {
		return machineRemover{
			Terminal: func() error { return terminal },
			Confirm: func(question string) (bool, error) {
				asked = append(asked, question)
				return answer, nil
			},
		}
	}
	if _, err := executeMachineRemove(ctx, remover(errors.New("no terminal here"), true), resolver); err == nil {
		t.Fatal("removed with nobody at the terminal")
	}
	if len(asked) != 0 {
		t.Fatalf("asked with nobody at the terminal: %q", asked)
	}
	if out, err := executeMachineRemove(ctx, remover(nil, false), resolver); err == nil || out.Status == "removed" {
		t.Fatalf("removed after a no: %+v, %v", out, err)
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err != nil {
		t.Fatalf("a no changed the machine: %v", err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], "alice@example.test") || !strings.Contains(asked[0], "stay members of their teams") || strings.Contains(asked[0], "did:") {
		t.Fatalf("the question does not say whose agents it is about and what is left to do: %q", asked)
	}

	removed, err := executeMachineRemove(ctx, remover(nil, true), resolver)
	if err != nil || removed.Status != "removed" || removed.ID != added.ID || removed.HumanID != alice.ID {
		t.Fatalf("bob removes the machine: %+v, %v", removed, err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the machine's home is still there: %v", err)
	}
	if who, err := executeWho(ctx, resolvedHome(t, old), "", resolver); err == nil && who.Outcome == string(awid.IDChainOutcomeNearestHuman) {
		t.Fatalf("the removed machine still answers to alice: %+v", who)
	}

	bobAdds := noKeychain(t, bob.ID, bob.Domain, &bytes.Buffer{})
	bobAdds.Address, bobAdds.Terminal = bob.Address, func() error { return nil }
	bobAdds.Confirm = func(string) (bool, error) { return true, nil }
	again, err := executeMachineAdd(ctx, bobAdds, bob.Registry, resolver)
	if err != nil || again.Status != "added" || again.HumanID != bob.ID || again.ID == added.ID {
		t.Fatalf("bob adds the machine afresh: %+v, %v", again, err)
	}
	if out, err := executeMachineRemove(ctx, remover(nil, true), resolver); err != nil || out.Status != "removed" {
		t.Fatalf("bob removes his own machine: %+v, %v", out, err)
	}
	if out, err := executeMachineRemove(ctx, remover(nil, true), resolver); err != nil || out.Status != "not_added" {
		t.Fatalf("removing a machine that is not added: %+v, %v", out, err)
	}
}

// An add that stopped once the machine's certificate was registered, before
// its chain was installed, leaves a live machine in the person's tree. The
// remove revokes that certificate with the machine's key before the key goes,
// so nobody is left with an ID that only this computer could revoke
// (Protocol's RETURN 0f2e13c7 of e32fabad).
func TestARemoveRevokesAMachineWhoseAddStoppedOnceRegistered(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	requests := func() []*awconfig.IDOutgoingRequest {
		made, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(root)}.Requests()
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	registered := func() bool { made := requests(); return len(made) == 1 && made[0].Response != "" }
	_, err = executeMachineAdd(ctx, person, selection.Registry, &stoppingResolver{TXTResolver: w.stack.TXTResolver(), stop: registered})
	if err == nil || !registered() {
		t.Fatalf("the add stopped once registered: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stopped add installed its chain: %v", err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(w.stack.TXTResolver(), identity.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	revocation := func() any {
		status := &awid.IDStatusClient{Registry: registry, Route: func(context.Context, string) (string, error) { return identity.RegistryURL, nil }}
		answer, err := status.FetchIDCertificateStatus(ctx, selection.Domain, map[string]any{"v": 1, "domain": selection.Domain, "ids": []any{identity.StableID}})
		if err != nil {
			t.Fatal(err)
		}
		rows, _ := answer["identities"].([]any)
		for _, row := range rows {
			if row := row.(map[string]any); row["id"] == identity.StableID {
				return row["revocation"]
			}
		}
		t.Fatalf("the status names no machine: %v", answer)
		return nil
	}
	if revocation() != nil {
		t.Fatal("the machine was revoked before the remove")
	}

	var asked []string
	out, err := executeMachineRemove(ctx, machineRemover{Terminal: func() error { return nil }, Confirm: func(q string) (bool, error) {
		asked = append(asked, q)
		return true, nil
	}}, w.stack.TXTResolver())
	if err != nil || out.Status != "removed" || out.ID != identity.StableID {
		t.Fatalf("remove the stopped machine: %+v, %v", out, err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], "registered") || !strings.Contains(asked[0], "cannot be started again") {
		t.Fatalf("the question does not say the machine is registered and what it ends: %q", asked)
	}
	if revocation() == nil {
		t.Fatal("the stopped machine's certificate is still live after the remove")
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the machine's home is still there: %v", err)
	}
}
