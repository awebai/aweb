package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The founder adds their machine with one confirmation; a no signs nothing
// and the next add goes on with the same identity; an added machine is
// theirs, and is not somebody else's to add.
func TestAFounderAddsTheirMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection, _ := selectedFounder(t, w)
	var asked []string
	founder := func(answer bool) *personSelection {
		p := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
		p.Terminal = func() error { return nil }
		p.Confirm = func(question string) (bool, error) {
			asked = append(asked, question)
			return answer, nil
		}
		return p
	}

	absent := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := executeMachineAdd(ctx, absent, selection.Registry, resolver); err == nil {
		t.Fatalf("added with nobody at the terminal: %+v", out)
	}
	requireNoFile(t, root)

	var refused *awid.IDCertificateError
	if out, err := executeMachineAdd(ctx, founder(false), selection.Registry, resolver); !errors.As(err, &refused) || refused.Code != "human_approval_required" {
		t.Fatalf("the founder said no: %+v, %v", out, err)
	}
	declined := resolvedHome(t, root)

	out, err := executeMachineAdd(ctx, founder(true), selection.Registry, resolver)
	if err != nil || out.Status != "added" || out.HumanID != selection.ID {
		t.Fatalf("add: %+v, %v", out, err)
	}
	who, err := executeWho(ctx, declined, "", resolver)
	if err != nil || who.ID != out.ID || who.HumanID == nil || *who.HumanID != selection.ID {
		t.Fatalf("the machine declined at first is %+v (%v), want %s", who, err, out.ID)
	}
	if len(asked) != 2 || !strings.Contains(asked[1], selection.ID) {
		t.Fatalf("asked %q", asked)
	}
	again, err := executeMachineAdd(ctx, absent, selection.Registry, resolver)
	if err != nil || again.Status != "already_added" || again.ID != out.ID {
		t.Fatalf("add again: %+v, %v", again, err)
	}
	other := noKeychain(t, w.person.Person.StableID, w.person.Domain, &bytes.Buffer{})
	var not *refusal
	if _, err := executeMachineAdd(ctx, other, selection.Registry, resolver); !errors.As(err, &not) || not.code != "machine_not_yours" {
		t.Fatalf("somebody else's add: %v", err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal(err)
	}
}
