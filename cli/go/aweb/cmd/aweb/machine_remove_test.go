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

	"github.com/awebai/aw/aweb/awid"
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
	if len(asked) != 1 || !strings.Contains(asked[0], "alice@example.test") || !strings.Contains(asked[0], "stop") || strings.Contains(asked[0], "did:") {
		t.Fatalf("the question does not say whose agents stop: %q", asked)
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
